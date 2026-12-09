# Security model

RuleLatch treats tool calls proposed by the language model as untrusted. It does not attempt to detect prompt injection.

The intended security property is that a protected tool executes only after the checker has authorized the exact argument snapshot used for dispatch, under a valid contract signed by the trusted operator key.

## Trust assumptions

This property depends on the surrounding application:

- **Exclusive mediation.** All protected operations must be reachable only through RuleLatch. The Python wrapper is not a sandbox, and the original function remains accessible through `__wrapped__`. An agent with arbitrary code execution is outside the threat model.
- **Trusted host.** The application, adapter, checker, tool implementations and operating system are trusted.
- **File integrity.** The agent must not be able to modify the checker, contract directory or provisioned trust root.
- **Key management.** The operator reviews and signs the policy and schema. The signing key stays outside the runtime. Only the trusted public key is provisioned to the application.
- **Policy correctness.** The policy must reflect the actual effects of each tool. RuleLatch compares values as supplied. It does not normalize paths or URLs.

## Enforcement

At startup, the adapter pins the trusted public key in memory and verifies the signed contract. An invalid contract prevents initialization.

For each proposed call:

1. The adapter snapshots the arguments and submits the request to the Rust checker. The Python function wrapper also fills in default argument values before authorization.
2. The checker loads and verifies the signed contract, validates the request and evaluates the Cedar policy. The principal comes from host configuration. The action and resource are derived from the tool name.
3. The adapter dispatches the authorized snapshot only on an explicit allow.

A matching permit is required, a matching forbid takes precedence, and any Cedar evaluation error blocks the call. Invalid requests, verification failures, timeouts, checker crashes and unexpected responses also block dispatch. The Python SDK reports authorization failures through `Denied` with a reason code. The MCP gateway returns an error result for denied calls.

The SDK uses the checker bundled in the wheel or an explicitly configured executable. It never searches `PATH` for authorization. Because the contract is checked on each call, a valid contract update signed with the same trusted key can take effect without restarting the adapter.

## Supported request model

The checker's JSON request contains exactly two fields, `tool` and `arguments`. Supported argument values are strings, booleans, signed 64-bit integers and nested records. Arrays, floats, nulls and keys beginning with `__` are rejected. The checker also rejects duplicate JSON keys, unknown request fields and invalid UTF-8. Requests are limited to 256 KiB and argument nesting depth 16.

Schemas use the top-level `Agent` and `Resource` entity types, named actions, action groups and typed context. RuleLatch does not populate entity attributes or parent relationships for agents and resources. Namespaces, additional entity types, enumerated entity types, required entity attributes and external declarations are rejected during contract validation. Calls requiring unsupported context values cannot be authorized.

Ed25519 signatures cover the exact policy and schema bytes, including their length prefixes and a fixed domain prefix. The policy and schema are each limited to 1 MiB when loaded from disk. Key files are 32 bytes and signatures are 64 bytes.

## Limitations

RuleLatch does not protect against:

- Host compromise, arbitrary code execution or access to tools outside the adapter.
- Harmful calls that satisfy the policy, including effects not represented by arguments.
- Signing-key compromise or rollback to an older valid contract.
- Cumulative effects of individually permitted calls. There are no rate limits, budgets or cross-call constraints.
- Downtime or tampering with logs. Logging is best effort.
- MCP capabilities other than tool calls to the configured stdio server.

On Windows, key generation does not configure restrictive ACLs on the private key file. The operator must protect it separately.

## Verification

Rust and Python unit tests, CLI tests and integration tests against the compiled checker cover signature verification, request validation, authorization decisions, failure handling and the Python and MCP adapters. CI requires the integration tests to run.

RuleLatch is an experimental prototype, not a production security control. It has not been independently audited or formally verified.

## Reporting security issues

Please use GitHub private vulnerability reporting if it is available under the repository Security tab. If it is unavailable, open a GitHub issue requesting a private contact channel without including sensitive details. Include the affected version, environment, expected behavior and a minimal safe reproduction when communicating privately. This experimental project has no guaranteed response time or support commitment.
