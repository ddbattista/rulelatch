"""Generate unsigned Cedar schemas from trusted, typed Python tool functions."""

from __future__ import annotations

from collections.abc import Callable, Iterable
import inspect
from pathlib import Path
import re

# Same action-name constraints as Guard and the Rust request model.
_TOOL = re.compile(r"[A-Za-z0-9._-]{1,128}", re.ASCII)
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)


def _type(annotation, label):
    # Never resolve forward references using eval/get_type_hints.
    # Recognize only exact builtins and their literal postponed annotations.
    for python_type, cedar_type in ((str, "String"), (bool, "Bool"), (int, "Long")):
        if annotation is python_type or (
            type(annotation) is str and annotation == python_type.__name__
        ):
            return python_type, cedar_type
    raise TypeError(f"{label}: expected an explicit str, bool or int annotation")


def _tool_schema(fn):
    if (
        not inspect.isfunction(fn)
        or inspect.isgeneratorfunction(fn)
        or inspect.isasyncgenfunction(fn)
    ):
        raise TypeError(
            "Only ordinary synchronous or asynchronous Python functions are supported"
        )
    name = fn.__name__
    if (
        not _TOOL.fullmatch(name)
        or name.startswith(".")
        or name.endswith(".")
        or ".." in name
    ):
        raise ValueError(f"Invalid tool name: {name!r}")

    fields = []
    signature = inspect.signature(fn, eval_str=False)
    for param in signature.parameters.values():
        label = f"{name}.{param.name}"
        if param.kind in (param.VAR_POSITIONAL, param.VAR_KEYWORD):
            raise TypeError(f"{label}: variadic parameters require a typed adapter")
        if not _FIELD.fullmatch(param.name) or param.name.startswith("__"):
            raise ValueError(f"{label}: invalid or reserved argument name")
        python_type, cedar_type = _type(param.annotation, label)
        default = param.default
        if default is not inspect.Parameter.empty:
            if type(default) is not python_type or (
                python_type is int and not -(2**63) <= default < 2**63
            ):
                raise TypeError(
                    f"{label}: default does not match the supported annotation"
                )
        # Guard fills defaults before authorization: every context field is required.
        # Quote field names even when they are Cedar keywords.
        fields.append(f'"{param.name}": {cedar_type}')

    context = "{ " + ", ".join(fields) + " }" if fields else "{}"
    return name, (
        f'action "{name}" appliesTo {{\n'
        "    principal: Agent,\n"
        "    resource: Resource,\n"
        f"    context: {context}\n"
        "};\n"
    )


def generate_schema(tools: Iterable[Callable]) -> str:
    """Return a deterministic unsigned schema. Does not grant permissions."""
    actions = {}
    for fn in tools:
        name, declaration = _tool_schema(fn)
        if name in actions:
            raise ValueError(f"Duplicate tool name: {name!r}")
        actions[name] = declaration
    if not actions:
        raise ValueError("At least one tool is required")
    return "entity Agent;\nentity Resource;\n\n" + "\n".join(
        actions[name] for name in sorted(actions)
    )


def write_schema(tools: Iterable[Callable], path: str | Path) -> Path:
    """Create a new schema file; never overwrite existing contracts."""
    content = generate_schema(tools)
    destination = Path(path)
    with destination.open("x", encoding="utf-8", newline="\n") as file:
        file.write(content)
    return destination
