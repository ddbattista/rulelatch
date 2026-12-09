"""Resolve the trusted checker from an installed wheel or an explicit path."""

import os
from pathlib import Path
import shutil
import subprocess
import sys

_NAME = "rulelatch-checker.exe" if os.name == "nt" else "rulelatch-checker"


def _executable(path: Path) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"RuleLatch checker not found: {path}")
    if not os.access(path, os.X_OK):
        raise PermissionError(f"RuleLatch checker is not executable: {path}")
    return str(path.resolve())


def resolve_binary(binary=None, *, search_path=False):
    """Return the absolute path of the checker executable.

    1. An explicit ``binary`` must be a path to an existing file. It is never
       looked up on PATH, so a writable PATH directory cannot substitute it.
    2. Otherwise the checker bundled in an installed wheel is used.
    3. Only with ``search_path=True`` (the ``rulelatch`` operator launcher)
       is ``rulelatch-checker`` looked up on PATH.
    """
    if binary is not None:
        return _executable(Path(os.fspath(binary)))
    packaged = Path(__file__).resolve().parent / "_bin" / _NAME
    if packaged.is_file():
        return _executable(packaged)
    if search_path:
        found = shutil.which("rulelatch-checker")
        if found is not None:
            return _executable(Path(found))
    raise FileNotFoundError(
        "No bundled RuleLatch checker. Install a platform wheel, or pass the "
        "path of a rulelatch-checker built from source (Guard(binary=...) or --binary)."
    )


def main():
    # Operator convenience launcher: forwards to the bundled checker, or to
    # rulelatch-checker on PATH in a source installation.
    try:
        binary = resolve_binary(search_path=True)
        return subprocess.call([binary, *sys.argv[1:]])
    except OSError as exc:
        print(f"RuleLatch: {exc}", file=sys.stderr)
        return 1
