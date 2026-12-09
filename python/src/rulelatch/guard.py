"""Trusted tool-dispatch adapter. Not a Python sandbox."""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import logging
import os
from pathlib import Path
import subprocess
from collections.abc import Callable, Iterable
from typing import Any
from ._binary import resolve_binary

log = logging.getLogger("rulelatch")
MAX_REQUEST_BYTES = 256 * 1024
_REASONS = frozenset(
    {
        "invalid_request",
        "forbidden",
        "no_matching_permit",
        "evaluation_error",
        "config_error",
    }
)


class Denied(PermissionError):
    """The proposed tool call was not authorized; no tool was invoked.

    ``reason`` is a coarse code such as ``no_matching_permit``,
    ``invalid_request`` or ``checker_failure``; it never carries policy text.
    """

    def __init__(self, message: str, reason: str = "denied"):
        super().__init__(message)
        self.reason = reason


class ConfigurationError(RuntimeError):
    """The Guard could not be set up: missing checker, bad key or invalid contract."""


def _valid_name(name: Any) -> bool:
    # Same rule as the Rust checker for tool names and the principal.
    return (
        type(name) is str
        and 0 < len(name) <= 128
        and not name.startswith(".")
        and not name.endswith(".")
        and ".." not in name
        and all(c.isascii() and (c.isalnum() or c in "._-") for c in name)
    )


def _plain(value: Any, depth: int = 0) -> Any:
    """Copy only losslessly representable data; reject executable/custom objects."""
    if depth > 16:
        raise Denied("Arguments nested too deeply", "invalid_request")
    if type(value) in (str, bool):
        return value
    if type(value) is int and -(2**63) <= value < 2**63:
        return value
    if type(value) is dict:
        result = {}
        for k, v in value.items():
            if type(k) is not str or k.startswith("__"):
                raise Denied("Invalid or reserved argument key", "invalid_request")
            result[k] = _plain(v, depth + 1)
        return result
    raise Denied(
        "Unsupported argument type (use string, bool, int64 or record)",
        "invalid_request",
    )


def _proposal(name: str, arguments: dict) -> tuple[bytes, dict]:
    if not _valid_name(name):
        raise Denied("Invalid tool name", "invalid_request")
    if type(arguments) is not dict:
        raise Denied("Arguments must be a plain dictionary", "invalid_request")
    snapshot = _plain(arguments)
    try:
        raw = json.dumps(
            {"tool": name, "arguments": snapshot},
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("ascii")
    except (ValueError, TypeError, UnicodeError) as exc:
        raise Denied("Invalid arguments", "invalid_request") from exc
    if len(raw) > MAX_REQUEST_BYTES:
        raise Denied("Request too large", "invalid_request")
    return raw, snapshot


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate response field")
        result[key] = value
    return result


def _deny_reason(stdout: bytes) -> str:
    try:
        response = json.loads(stdout, object_pairs_hook=_unique_object)
    except (ValueError, UnicodeError):
        return "checker_failure"
    if (
        type(response) is not dict
        or set(response) != {"decision", "reason"}
        or response["decision"] != "deny"
    ):
        return "checker_failure"
    reason = response["reason"]
    return reason if type(reason) is str and reason in _REASONS else "checker_failure"


class Guard:
    """Configure in trusted host code, never expose this object as an agent tool.

    The trusted public key is read once here and passed to the checker by
    value on every call, so replacing the key file later has no effect. The
    contract is verified once here (a bad setup raises ConfigurationError) and
    re-verified by the checker on every call, so a re-signed contract takes
    effect immediately. Each call starts the Rust checker with a timeout. The
    checker never needs the signing key.
    """

    def __init__(
        self,
        *,
        contract: str | os.PathLike,
        trusted_key: str | os.PathLike,
        principal: str = "agent",
        binary: str | os.PathLike | None = None,
        timeout: float = 5.0,
    ):
        if not _valid_name(principal):
            raise ValueError(
                "principal must be 1-128 ASCII letters, digits, '.', '_' or '-'"
            )
        if not 0 < timeout <= 120:
            raise ValueError("timeout must be in (0, 120]")
        try:
            resolved = resolve_binary(binary)
        except OSError as exc:
            raise ConfigurationError(f"Cannot resolve RuleLatch checker: {exc}") from exc
        key_path = Path(trusted_key)
        try:
            with key_path.open("rb") as file:
                key = file.read(33)
        except OSError as exc:
            raise ConfigurationError(f"Cannot read trusted key: {exc}") from exc
        if len(key) != 32:
            raise ConfigurationError(
                f"Trusted key must be exactly 32 bytes: {key_path}"
            )
        directory = str(Path(contract).resolve())
        trust = ["--trusted-key-hex", key.hex()]
        self._timeout = timeout
        try:
            verify = subprocess.run(
                [resolved, "verify", "--dir", directory, *trust],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ConfigurationError(f"RuleLatch checker failed to run: {exc}") from exc
        if verify.returncode != 0:
            detail = verify.stderr.decode("utf-8", "replace").strip()[:2000]
            raise ConfigurationError(f"Contract verification failed: {detail}")
        self._command = [
            resolved,
            "check",
            "--dir",
            directory,
            *trust,
            "--principal",
            principal,
        ]

    def _authorize(self, name: str, raw: bytes) -> None:
        proc = None
        try:
            proc = subprocess.run(
                self._command,
                input=raw,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self._timeout,
                check=False,
            )
            if len(proc.stdout) > 4096:
                raise Denied("Invalid authorization response", "checker_failure")
            if proc.returncode != 0:
                raise Denied("Tool call denied by RuleLatch", _deny_reason(proc.stdout))
            if json.loads(proc.stdout, object_pairs_hook=_unique_object) != {
                "decision": "allow"
            }:
                raise Denied("Invalid authorization response", "checker_failure")
        except Denied as exc:
            log.warning("tool=%s decision=deny reason=%s", name, exc.reason)
            if proc is not None and proc.stderr:
                log.debug(
                    "tool=%s checker: %s",
                    name,
                    proc.stderr.decode("utf-8", "replace").strip()[:2000],
                )
            raise
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as exc:
            log.warning("tool=%s decision=deny reason=checker_failure", name)
            raise Denied(
                "Authorization unavailable; execution blocked", "checker_failure"
            ) from exc
        log.info("tool=%s decision=allow", name)

    def dispatch(self, dispatch: Callable, name: str, arguments: dict) -> Any:
        """Trusted adapter helper; pass the authorized copy, not the original."""
        raw, snapshot = _proposal(name, arguments)
        self._authorize(name, raw)
        return dispatch(name, snapshot)

    async def dispatch_async(
        self, dispatch: Callable, name: str, arguments: dict
    ) -> Any:
        raw, snapshot = _proposal(name, arguments)
        await asyncio.to_thread(self._authorize, name, raw)
        return await dispatch(name, snapshot)

    def tool(self, fn: Callable | None = None, *, name: str | None = None):
        """Wrap an existing plain function, preserving its signature and metadata.

        The original function stays reachable as ``wrapped.__wrapped__``, as
        with any ``functools.wraps`` decorator. Protection depends on the agent
        being offered only the wrapped function and having no code execution.
        """
        if fn is None:
            return lambda f: self.tool(f, name=name)
        if (
            not inspect.isfunction(fn)
            or inspect.isgeneratorfunction(fn)
            or inspect.isasyncgenfunction(fn)
        ):
            raise TypeError("v0.1 supports ordinary sync/async Python functions")
        signature = inspect.signature(fn)
        if any(
            p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD)
            for p in signature.parameters.values()
        ):
            raise TypeError("Variadic tools require an explicit typed adapter")
        action = name if name is not None else fn.__name__
        if not _valid_name(action):
            raise ValueError(
                f"Invalid tool name {action!r}: use 1-128 ASCII letters, digits, '.', '_' or '-'"
            )

        def prepare(args, kwargs):
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            raw, snapshot = _proposal(action, dict(bound.arguments))
            # Reconstruct the exact call, including defaults, from the authorized copy.
            bound.arguments.clear()
            bound.arguments.update(snapshot)
            return raw, bound

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def wrapped(*args, **kwargs):
                raw, bound = prepare(args, kwargs)
                await asyncio.to_thread(self._authorize, action, raw)
                return await fn(*bound.args, **bound.kwargs)
        else:

            @functools.wraps(fn)
            def wrapped(*args, **kwargs):
                raw, bound = prepare(args, kwargs)
                self._authorize(action, raw)
                return fn(*bound.args, **bound.kwargs)

        wrapped.__signature__ = signature
        return wrapped

    def protect(self, tools: Iterable[Callable]) -> list[Callable]:
        """Protect a framework's existing list of plain Python tool functions."""
        result = []
        names = set()
        for fn in tools:
            wrapped = self.tool(fn)
            if wrapped.__name__ in names:
                raise ValueError("Duplicate tool name")
            names.add(wrapped.__name__)
            result.append(wrapped)
        return result
