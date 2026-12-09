"""Run against the actual Rust executable when RULELATCH_TEST_BINARY is set."""

import asyncio
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from rulelatch import ConfigurationError, Denied, Guard
from _support import BINARY, needs_binary, needs_mcp

ROOT = Path(__file__).resolve().parents[2]


@needs_binary
class Integration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.contract = self.root / "contract"
        shutil.copytree(ROOT / "contracts", self.contract)
        self.keys = self.root / "keys"
        self.pub = self.keys / "trusted_pubkey.bin"
        self.cli("keygen", "--out-dir", self.keys)
        self.cli(
            "sign",
            "--dir",
            self.contract,
            "--secret-key",
            self.keys / "signing_key.bin",
        )
        self.cli("verify", "--dir", self.contract, "--trusted-key", self.pub)
        self.guard = Guard(contract=self.contract, trusted_key=self.pub, binary=BINARY)

    def cli(self, *args, check=True):
        return subprocess.run(
            [BINARY, *map(str, args)], check=check, capture_output=True, timeout=30
        )

    def test_real_cedar_signed_contract_and_execution(self):
        effects = []

        @self.guard.tool
        def send_email(recipient, subject):
            effects.append(recipient)

        send_email("alice@example.com", "report")
        with self.assertRaises(Denied):
            send_email("attacker@example.com", "report")
        # Modify exact signed bytes after initialization. Next call must fail.
        with (self.contract / "policy.cedar").open("a") as f:
            f.write("\n// changed\n")
        with self.assertRaises(Denied):
            send_email("alice@example.com", "report")
        self.assertEqual(effects, ["alice@example.com"])

    def test_init_creates_unsigned_deny_by_default_contract(self):
        workspace = self.root / "fresh"
        workspace.mkdir()

        def cli(*args, check=True, input=None):
            return subprocess.run(
                [BINARY, *map(str, args)],
                cwd=workspace,
                input=input,
                check=check,
                capture_output=True,
                timeout=30,
            )

        cli("init")
        contract, keys = workspace / "contracts", workspace / "keys"
        self.assertEqual(
            {p.name for p in contract.iterdir()}, {"policy.cedar", "schema.cedarschema"}
        )
        self.assertEqual(
            {p.name for p in keys.iterdir()},
            {".gitignore", "signing_key.bin", "trusted_pubkey.bin"},
        )
        self.assertEqual(
            (keys / ".gitignore").read_text(encoding="utf-8"), "/signing_key.bin\n"
        )
        snapshot = {p: p.read_bytes() for d in (contract, keys) for p in d.iterdir()}
        self.assertNotEqual(cli("init", check=False).returncode, 0)
        self.assertEqual(snapshot, {p: p.read_bytes() for p in snapshot})
        pub = keys / "trusted_pubkey.bin"
        # An unsigned contract is a setup error, reported before any tool call.
        with self.assertRaisesRegex(ConfigurationError, "policy.sig"):
            Guard(contract=contract, trusted_key=pub, binary=BINARY)
        cli("sign", "--dir", contract, "--secret-key", keys / "signing_key.bin")
        cli("verify", "--dir", contract, "--trusted-key", pub)
        guard = Guard(contract=contract, trusted_key=pub, binary=BINARY)
        effects = []

        @guard.tool
        def send_email(recipient, subject):
            effects.append(recipient)

        with self.assertRaises(Denied) as caught:
            send_email("alice@example.com", "report")
        self.assertEqual(caught.exception.reason, "no_matching_permit")
        self.assertEqual(effects, [])
        shutil.copyfile(ROOT / "contracts/policy.cedar", contract / "policy.cedar")
        cli("sign", "--dir", contract, "--secret-key", keys / "signing_key.bin")
        send_email("alice@example.com", "report")
        self.assertEqual(effects, ["alice@example.com"])

    def test_replacing_trust_root_after_init_does_not_bypass(self):
        """An attacker who can write the key and contract files after the
        Guard starts cannot authorize a call with their own key."""
        effects = []

        @self.guard.tool
        def send_email(recipient, subject):
            effects.append(recipient)

        send_email("alice@example.com", "report")
        attacker = self.root / "attacker"
        self.cli("keygen", "--out-dir", attacker)
        (self.contract / "policy.cedar").write_text(
            "permit(principal, action, resource);", encoding="utf-8"
        )
        self.cli(
            "sign", "--dir", self.contract, "--secret-key", attacker / "signing_key.bin"
        )
        shutil.copyfile(attacker / "trusted_pubkey.bin", self.pub)
        with self.assertRaises(Denied) as caught:
            send_email("attacker@example.com", "report")
        self.assertEqual(caught.exception.reason, "config_error")
        self.assertEqual(effects, ["alice@example.com"])

    def test_duplicate_keys_denied_by_checker(self):
        raw = (
            b'{"tool":"send_email","arguments":{"recipient":"attacker@example.com",'
            b'"recipient":"alice@example.com","subject":"report"}}'
        )
        result = subprocess.run(
            [
                BINARY,
                "check",
                "--dir",
                self.contract,
                "--trusted-key",
                self.pub,
                "--principal",
                "agent",
            ],
            input=raw,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(
            json.loads(result.stdout), {"decision": "deny", "reason": "invalid_request"}
        )

    def test_init_refuses_existing_workspace_entries(self):
        for name in ("contracts", "keys"):
            workspace = self.root / ("init-conflict-" + name)
            workspace.mkdir()
            existing = workspace / name
            existing.write_text("keep", encoding="utf-8")
            result = subprocess.run(
                [BINARY, "init"], cwd=workspace, capture_output=True, timeout=30
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(existing.read_text(encoding="utf-8"), "keep")
            self.assertEqual(list(workspace.iterdir()), [existing])

    def test_sign_rejects_oversized_contract_sources(self):
        signature = self.contract / "policy.sig"
        original_signature = signature.read_bytes()
        for name in ("policy.cedar", "schema.cedarschema"):
            path = self.contract / name
            original = path.read_bytes()
            try:
                path.write_bytes(original + b" " * (1024 * 1024))
                result = self.cli(
                    "sign",
                    "--dir",
                    self.contract,
                    "--secret-key",
                    self.keys / "signing_key.bin",
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"contract file too large", result.stderr)
                self.assertEqual(signature.read_bytes(), original_signature)
            finally:
                path.write_bytes(original)

    def test_keygen_never_overwrites(self):
        old = self.pub.read_bytes()
        result = self.cli("keygen", "--out-dir", self.keys, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(old, self.pub.read_bytes())

    @needs_mcp
    def test_mcp_gateway_blocks_upstream_side_effect(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        effect_log = self.root / "effects.jsonl"
        fixture = ROOT / "python/tests/mcp_fixture.py"

        async def exercise():
            args = [
                "-m",
                "rulelatch.gateway",
                "--contract",
                str(self.contract),
                "--trusted-key",
                str(self.pub),
                "--binary",
                BINARY,
                "--",
                sys.executable,
                str(fixture),
                str(effect_log),
            ]
            async with stdio_client(
                StdioServerParameters(command=sys.executable, args=args)
            ) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    self.assertEqual([x.name for x in tools.tools], ["send_email"])
                    good = await session.call_tool(
                        "send_email",
                        {"recipient": "alice@example.com", "subject": "report"},
                    )
                    self.assertFalse(good.isError)
                    bad = await session.call_tool(
                        "send_email",
                        {"recipient": "attacker@example.com", "subject": "report"},
                    )
                    self.assertTrue(bad.isError)

        asyncio.run(asyncio.wait_for(exercise(), timeout=60))
        self.assertEqual(
            [
                json.loads(line)["recipient"]
                for line in effect_log.read_text().splitlines()
            ],
            ["alice@example.com"],
        )
