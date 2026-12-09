# Self-contained Python wheels

RuleLatch wheels bundle the same Rust checker used by the source installation.
The runtime and signed-contract semantics are unchanged. The SDK and MCP
gateway use an explicit `Guard(binary=...)` / `--binary` path if given, and
otherwise the checker bundled in the wheel. They never search `PATH`. Only the
`rulelatch` operator launcher falls back to `rulelatch-checker` on `PATH` in a
source installation.

Source code is the primary distribution. Wheel builds are optional; no public binary distribution is promised. The Linux tag is
native `linux_x86_64`; it is not a manylinux compatibility promise. A future
PyPI release would require compatible distribution tags.

The first build targets are Windows x64 and Linux x86-64 (Ubuntu 22.04
runner, native linux_x86_64 tag; not a manylinux compatibility promise).
No macOS or ARM wheels are provided yet.

## Build locally (maintainers only)

From the repository root, with Rust and Python installed:

```sh
python -m pip install build
cargo install cargo-about --version 0.9.3 --locked --features cli
python python/scripts/build_wheel.py
```

The script compiles using Cargo.lock, stages the Python package in a temporary
directory, generates third-party Rust license information from the locked
dependency graph for the supported targets, and creates a platform-specific
wheel in dist/. The wheel does not
contain signing keys or require Rust on the installation machine. Install the
matching wheel file in a clean virtual environment:

```sh
python -m pip install path/to/rulelatch-0.1.0-py3-none-PLATFORM.whl
rulelatch --version
```

The `rulelatch` launcher invokes the bundled `rulelatch-checker` executable,
so `rulelatch sign ...` and `rulelatch-checker sign ...` are equivalent.
The Python import is `rulelatch`. The
distribution is not published to PyPI; install only trusted wheel artifacts.
Use the normal explicit operator keygen, sign and verify commands via rulelatch.
No trust root is supplied by the wheel.

`python/LICENSE` is a copy of the repository `LICENSE` (CI checks that they
match), so any wheel or sdist built from `python/` carries the licence. The
platform wheel includes the Apache-2.0 LICENSE and generated
NOTICE-THIRD-PARTY.txt under its dist-info/licenses directory. The smoke
test checks both files and license metadata. Before publishing, review the
generated report against upstream copyright and NOTICE files, including
applicable toolchain notices. The optional MCP SDK is installed separately.
The report is not a legal compliance certification.

The RuleLatch wheels GitHub Actions workflow builds both platforms, installs
each wheel in a fresh virtual environment, and validates actual signed-policy
allow/deny behavior before uploading artifacts. Artifacts are available to
authorized repository users after successful runs. For a versioned GitHub
Release, attach only tested wheels built from the tagged commit, include
SHA-256 checksums, and document platform support. Workflow artifacts alone
are not release assets.
