# RuleLatch Python SDK (experimental)

Python adapter for RuleLatch, an experimental research prototype that checks
agent tool calls against a signed Cedar policy before they run. It is not a
production security control.

See the project README and SECURITY.md for the security model, supported
policy features and limitations:
https://github.com/ddbattista/rulelatch

Build the Rust checker and install the SDK from source as described in the
repository README. Optional wheel builds are documented in `docs/PACKAGING.md`.
The distribution is not published on PyPI. The offline example is in
`examples/quickstart.py`.
