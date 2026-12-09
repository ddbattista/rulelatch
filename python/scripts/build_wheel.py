"""Build a platform wheel from this checkout's release Rust executable."""

from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def main():
    subprocess.run(["cargo", "build", "--locked", "--release"], cwd=ROOT, check=True)
    name = "rulelatch-checker.exe" if os.name == "nt" else "rulelatch-checker"
    binary = ROOT / "target" / "release" / name
    with tempfile.TemporaryDirectory(prefix="rulelatch-wheel-") as directory:
        stage = Path(directory) / "python"
        shutil.copytree(
            ROOT / "python",
            stage,
            ignore=shutil.ignore_patterns(
                "__pycache__", "*.egg-info", "build", "dist", "_bin"
            ),
        )
        shutil.copy2(ROOT / "LICENSE", stage / "LICENSE")
        notices = stage / "NOTICE-THIRD-PARTY.txt"
        subprocess.run(
            [
                "cargo",
                "about",
                "generate",
                "--locked",
                "--fail",
                "--output-file",
                str(notices),
                "about.hbs",
            ],
            cwd=ROOT,
            check=True,
        )
        if not notices.is_file() or notices.stat().st_size == 0:
            raise RuntimeError("Missing third-party license report")
        target = stage / "src" / "rulelatch" / "_bin"
        target.mkdir()
        shutil.copy2(binary, target / name)
        if os.name != "nt":
            (target / name).chmod(0o755)
        subprocess.run(
            [
                sys.executable,
                "-m",
                "build",
                "--wheel",
                "--outdir",
                str(ROOT / "dist"),
                str(stage),
            ],
            check=True,
        )


if __name__ == "__main__":
    main()
