# RuleLatch

Deterministic authorization for AI agent tool calls.

An agent may propose an action that its operator never intended. Rather than trying to detect malicious prompts, RuleLatch checks the proposed tool call against an operator-signed Cedar policy before execution.

A Rust checker makes the authorization decision independently of the model. The Python SDK and MCP gateway enforce that decision before dispatching the tool call.

RuleLatch is an experimental, open-source research prototype, not a production security control. It has not been independently audited or formally verified.

![RuleLatch authorization flow](docs/architecture.svg)

## Getting started

RuleLatch is distributed as source code. Requirements: Rust 1.89 or later and Python 3.10 or later.

From the repository root:

```sh
cargo build --locked --release
python -m pip install ./python
```

Run the offline example on Linux or macOS:

```sh
python examples/quickstart.py --binary target/release/rulelatch-checker
```

On Windows PowerShell:

```powershell
python examples/quickstart.py --binary target/release/rulelatch-checker.exe
```

The example signs a disposable demonstration contract and checks that permitted operations execute while a restricted operation does not. No LLM, API credentials, network requests or real documents are involved in the example itself. The keys are disposable demonstration keys, not a deployment pattern.

Expected final output:

```text
Restricted read denied: no_matching_permit
PASS: authorized operations executed; restricted read blocked.
```

Optional platform wheel builds are documented in [Packaging](docs/PACKAGING.md). RuleLatch is not distributed through PyPI.

## Python API

For source installations, configure the checker path explicitly (append `.exe` on Windows). If using a bundled wheel, omit the `binary` argument.

```python
from rulelatch import Guard

guard = Guard(
    contract="contracts",
    trusted_key="keys/trusted_pubkey.bin",
    binary="/absolute/path/to/rulelatch-checker",
)

tools = guard.protect(tools)
```

Create the guard at application startup using a signed contract. Register only the wrapped tools with your agent. RuleLatch works with ordinary synchronous and asynchronous Python functions, preserving their names, signatures and docstrings. Wrap the functions before registering them with your agent framework.

- `guard.tool(fn)` wraps a single function.
- `guard.protect(tools)` wraps a collection of functions.
- `generate_schema(tools)` returns an unsigned Cedar schema.
- `write_schema(tools, path)` writes a new schema file without overwriting an existing one.

Authorization failures raise `Denied` with a reason code, such as `no_matching_permit`, `forbidden` or `checker_failure`. Contract verification failures at startup raise `ConfigurationError`. Invalid function arguments and other configuration errors can raise standard Python exceptions.

## Example: document assistant

Consider an application that already provides `read_text_file(path: str)` and `write_file(path: str, content: str)`. To use them with the [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/), install `openai-agents` and configure the model as usual.

```python
from agents import Agent, Runner, function_tool
from rulelatch import Guard

from document_tools import read_text_file, write_file

guard = Guard(
    contract="contracts",
    trusted_key="keys/trusted_pubkey.bin",
    binary="/absolute/path/to/rulelatch-checker",
)

tools = guard.protect([read_text_file, write_file])

agent = Agent(
    name="Document assistant",
    instructions="Summarize report.txt and save the summary in draft.txt.",
    tools=[function_tool(tool) for tool in tools],
)


async def run():
    result = await Runner.run(agent, "Prepare a summary of the report.")
    return result.final_output
```

The application supplies the document tools and model, then calls `await run()` from its async entry point. RuleLatch only wraps the tools.

With the policy below, the agent can read `report.txt` and `draft.txt` but can write only to `draft.txt`. A proposed read of `restricted.txt` is denied before the tool runs.

## Contracts

A contract contains three files:

| File | Purpose |
| --- | --- |
| `schema.cedarschema` | Tool names and argument types |
| `policy.cedar` | Authorization rules |
| `policy.sig` | Ed25519 signature over the policy and schema |

Create a new `contracts/` directory in your application, not in the RuleLatch source tree. Generate the schema from the original tool functions with explicit `str`, `int` or `bool` argument annotations. For the document assistant:

```python
from rulelatch import write_schema
from document_tools import read_text_file, write_file

write_schema([read_text_file, write_file], "contracts/schema.cedarschema")
```

Write the following rules in `contracts/policy.cedar`:

```cedar
permit (
    principal == Agent::"agent",
    action == Action::"read_text_file",
    resource == Resource::"read_text_file"
) when {
    context.path == "report.txt" || context.path == "draft.txt"
};

permit (
    principal == Agent::"agent",
    action == Action::"write_file",
    resource == Resource::"write_file"
) when {
    context.path == "draft.txt"
};
```

These rules use the default principal `agent`. Calls without a matching permit are denied. Exact filename checks are illustrative, not filesystem confinement. The tools must interpret paths safely and consistently with the policy.

After reviewing the schema and policy, generate a signing keypair, sign the contract and verify it on the operator's machine. For the CLI commands below, first install the checker with `cargo install --locked --path .` and ensure Cargo's bin directory is on PATH (or invoke the built checker directly):

```sh
rulelatch keygen --out-dir keys
rulelatch sign --dir contracts --secret-key keys/signing_key.bin
rulelatch verify --dir contracts --trusted-key keys/trusted_pubkey.bin
```

The keygen output directory must not already exist. Deploy the signed contract and public key to the application. Keep the private signing key outside the runtime.

The repository's own `contracts/` directory contains test fixtures and CLI initialization material, not deployment policies. See the [Cedar documentation](https://docs.cedarpolicy.com/) for policy syntax.

## MCP

For MCP support, install `python -m pip install "mcp>=1.20,<2"` alongside RuleLatch.

```sh
rulelatch-gateway --contract contracts --trusted-key keys/trusted_pubkey.bin --binary /absolute/path/to/rulelatch-checker -- python server.py
```

Configure the client to start the gateway instead of the server directly, using a signed contract for that server's tools. The gateway mediates tool calls to a trusted stdio server, not other MCP capabilities.

## Security model

Given the same valid contract, principal, resource and arguments, the policy decision is deterministic. A denied call, failed verification or checker error blocks dispatch.

All protected operations must pass through the adapter. RuleLatch does not provide sandboxing or guarantee that permitted actions are harmless. See [SECURITY.md](SECURITY.md) for the trust assumptions and limitations.

## Development

Building from source requires Rust 1.89 or later. From the repository root:

```sh
cargo install --locked --path .
python -m pip install ./python
```

A source installation does not bundle the checker. Pass its absolute path through `Guard(binary=...)` or the gateway's `--binary` option. The SDK does not search `PATH` for authorization. See [packaging](docs/PACKAGING.md) for wheel builds.

Run the tests with:

```sh
cargo test --locked --all-targets
cargo build --locked --release
python -m pip install -e "./python[mcp]"
RULELATCH_TEST_BINARY="$PWD/target/release/rulelatch-checker" python -m unittest discover -s python/tests -v
```

On Windows PowerShell, set `$env:RULELATCH_TEST_BINARY = "$PWD/target/release/rulelatch-checker.exe"` and run the Python test command separately. CI runs both test suites on Windows and Linux.

## License

[Apache-2.0](LICENSE).
