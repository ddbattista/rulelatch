import asyncio
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from rulelatch import ConfigurationError, Denied, Guard
from rulelatch._binary import resolve_binary

KEY = bytes(range(32))


def response(code=0, data=b'{"decision":"allow"}'):
    return subprocess.CompletedProcess([], code, data, b"")


class GuardTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.key = Path(temp.name) / "trusted_pubkey.bin"
        self.key.write_bytes(KEY)
        self.guard = self.make_guard()
        self.effects = []

    def make_guard(self, verify=None, **kwargs):
        # Guard verifies the contract once at construction; mock that call.
        with patch("rulelatch.guard.subprocess.run") as run:
            run.return_value = verify or response(0, b"Contract verified.\n")
            guard = Guard(
                contract="contracts",
                trusted_key=self.key,
                binary=sys.executable,
                **kwargs,
            )
        self.verify_command = run.call_args.args[0]
        return guard

    def tool(self, recipient: str, subject: str = "report"):
        self.effects.append((recipient, subject))
        return "ok"

    def wrap(self):
        def send_email(recipient: str, subject: str = "report"):
            return self.tool(recipient, subject)

        return send_email, self.guard.protect([send_email])[0]

    @patch("rulelatch.guard.subprocess.run")
    def test_allowed_uses_defaults_and_metadata(self, run):
        run.return_value = response()
        original, wrapped = self.wrap()
        self.assertEqual(inspect.signature(original), inspect.signature(wrapped))
        self.assertEqual(original.__name__, wrapped.__name__)
        self.assertEqual(wrapped("alice@example.com"), "ok")
        wire = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(
            wire,
            {
                "tool": "send_email",
                "arguments": {"recipient": "alice@example.com", "subject": "report"},
            },
        )
        self.assertEqual(self.effects, [("alice@example.com", "report")])

    @patch("rulelatch.guard.subprocess.run")
    def test_denied_never_executes(self, run):
        _, wrapped = self.wrap()
        for reply in [
            response(2, b'{"decision":"deny"}'),
            response(1),
            response(0, b"not-json"),
            response(0, b'{"decision":"allow","extra":true}'),
            response(0, b'{"decision":"deny"}'),
            response(0, b'{"decision":"allow","decision":"allow"}'),
        ]:
            run.return_value = reply
            with self.assertRaises(Denied):
                wrapped("attacker@example.com")
        self.assertEqual(self.effects, [])

    @patch("rulelatch.guard.subprocess.run")
    def test_timeout_and_unavailable(self, run):
        _, wrapped = self.wrap()
        for error in (
            subprocess.TimeoutExpired("rulelatch", 5),
            FileNotFoundError("missing"),
        ):
            run.side_effect = error
            with self.assertRaises(Denied):
                wrapped("alice@example.com")
        self.assertEqual(self.effects, [])

    @patch("rulelatch.guard.subprocess.run")
    def test_unsupported_values_fail_before_checker(self, run):
        _, wrapped = self.wrap()
        for value in (None, 1.5, [], 2**63, {"__extn": {}}, object(), "a" * 300000):
            with self.assertRaises(Denied):
                wrapped(value)
        run.assert_not_called()
        self.assertEqual(self.effects, [])

    @patch("rulelatch.guard.subprocess.run")
    def test_invalid_signature_binding(self, run):
        _, wrapped = self.wrap()
        with self.assertRaises(TypeError):
            wrapped()
        with self.assertRaises(TypeError):
            wrapped("a", unexpected="x")
        run.assert_not_called()

    @patch("rulelatch.guard.subprocess.run")
    def test_snapshot_not_original(self, run):
        original = {"recipient": "alice@example.com"}

        def mutate(*args, **kwargs):
            original["recipient"] = "attacker@example.com"
            return response()

        run.side_effect = mutate

        def dispatch(name, args):
            self.effects.append((name, args))

        self.guard.dispatch(dispatch, "send_email", original)
        self.assertEqual(
            self.effects, [("send_email", {"recipient": "alice@example.com"})]
        )

    @patch("rulelatch.guard.subprocess.run")
    def test_nested_snapshot_for_python_function(self, run):
        original = {"to": "alice"}

        def mutate(*args, **kwargs):
            original["to"] = "attacker"
            return response()

        run.side_effect = mutate

        @self.guard.tool
        def send(data):
            self.effects.append(data)

        send(original)
        self.assertEqual(self.effects, [{"to": "alice"}])

    @patch("rulelatch.guard.subprocess.run")
    def test_async_tool(self, run):
        run.return_value = response()

        @self.guard.tool
        async def send(recipient: str):
            self.effects.append(recipient)
            return "ok"

        self.assertTrue(inspect.iscoroutinefunction(send))
        self.assertEqual(asyncio.run(send("alice")), "ok")
        run.return_value = response(2, b'{"decision":"deny"}')
        with self.assertRaises(Denied):
            asyncio.run(send("attacker"))
        self.assertEqual(self.effects, ["alice"])

    @patch("rulelatch.guard.subprocess.run")
    def test_async_gateway_dispatch(self, run):
        run.return_value = response()

        async def upstream(name, args):
            self.effects.append((name, args))
            return "ok"

        self.assertEqual(
            asyncio.run(
                self.guard.dispatch_async(
                    upstream, "send_email", {"recipient": "alice"}
                )
            ),
            "ok",
        )
        run.return_value = response(2, b'{"decision":"deny"}')
        with self.assertRaises(Denied):
            asyncio.run(
                self.guard.dispatch_async(
                    upstream, "send_email", {"recipient": "attacker"}
                )
            )
        self.assertEqual(len(self.effects), 1)

    def test_duplicate_and_variadic_tools_rejected(self):
        def tool(x):
            pass

        with self.assertRaises(ValueError):
            self.guard.protect([tool, tool])

        def variadic(*args):
            pass

        with self.assertRaises(TypeError):
            self.guard.tool(variadic)

    @patch("rulelatch.guard.subprocess.run")
    def test_trusted_config_not_in_wire(self, run):
        run.return_value = response()
        _, wrapped = self.wrap()
        wrapped("alice")
        cmd = run.call_args.args[0]
        self.assertIn("--principal", cmd)
        self.assertNotIn("--trusted-key", cmd)
        self.assertEqual(
            set(json.loads(run.call_args.kwargs["input"])), {"tool", "arguments"}
        )

    @patch("rulelatch.guard.subprocess.run")
    def test_trust_root_pinned_by_value_at_init(self, run):
        run.return_value = response()
        _, wrapped = self.wrap()
        self.key.write_bytes(bytes(32))  # Replacing the file later has no effect.
        wrapped("alice")
        for cmd in (self.verify_command, run.call_args.args[0]):
            index = cmd.index("--trusted-key-hex")
            self.assertEqual(cmd[index + 1], KEY.hex())
        self.assertEqual(self.verify_command[1], "verify")

    def test_startup_verification_failure_raises(self):
        failed = subprocess.CompletedProcess(
            [], 1, b"", b"RuleLatch: invalid signature"
        )
        with self.assertRaisesRegex(ConfigurationError, "invalid signature"):
            self.make_guard(verify=failed)

    def test_missing_checker_raises_configuration_error(self):
        with self.assertRaises(ConfigurationError):
            Guard(
                contract="contracts",
                trusted_key=self.key,
                binary=self.key.parent / "missing-checker",
            )

    def test_bad_configuration_rejected_at_init(self):
        self.key.write_bytes(KEY + b"\n")
        with self.assertRaises(ConfigurationError):
            self.make_guard()
        self.key.unlink()
        with self.assertRaises(ConfigurationError):
            self.make_guard()
        self.key.write_bytes(KEY)
        with self.assertRaises(ValueError):
            self.make_guard(principal="bad name")

    @patch("rulelatch.guard.subprocess.run")
    def test_deny_reason_is_reported(self, run):
        _, wrapped = self.wrap()
        for stdout, reason in (
            (
                b'{"decision":"deny","reason":"no_matching_permit"}',
                "no_matching_permit",
            ),
            (b'{"decision":"deny","reason":"config_error"}', "config_error"),
            (b'{"decision":"deny","reason":"made-up"}', "checker_failure"),
            (b"not-json", "checker_failure"),
            (b'{"decision":"deny","reason":[]}', "checker_failure"),
            (b'{"decision":"deny","reason":{}}', "checker_failure"),
        ):
            run.return_value = response(2, stdout)
            with self.assertRaises(Denied) as caught:
                wrapped("attacker@example.com")
            self.assertEqual(caught.exception.reason, reason)
        with self.assertRaises(Denied) as caught:
            wrapped(1.5)
        self.assertEqual(caught.exception.reason, "invalid_request")
        self.assertEqual(self.effects, [])

    def test_invalid_tool_name_rejected_at_decoration(self):
        with self.assertRaises(ValueError):
            self.guard.tool(lambda x: x)
        with self.assertRaises(ValueError):
            self.guard.tool(name="send email")(self.tool.__func__)


@unittest.skipIf(os.name == "nt", "POSIX executable stub")
class BinaryResolutionTests(unittest.TestCase):
    def test_checker_is_never_taken_from_path_implicitly(self):
        with tempfile.TemporaryDirectory() as directory:
            stub = Path(directory) / "rulelatch-checker"
            stub.write_text('#!/bin/sh\necho \'{"decision":"allow"}\'\n')
            stub.chmod(0o755)
            env = {"PATH": directory + os.pathsep + os.environ.get("PATH", "")}
            with patch.dict(os.environ, env):
                cwd = os.getcwd()
                os.chdir(tempfile.gettempdir())
                try:
                    with self.assertRaises(FileNotFoundError):
                        resolve_binary("rulelatch-checker")
                finally:
                    os.chdir(cwd)
                # The operator launcher may still search PATH explicitly.
                self.assertEqual(resolve_binary(search_path=True), str(stub.resolve()))
                self.assertEqual(resolve_binary(stub), str(stub.resolve()))


if __name__ == "__main__":
    unittest.main()
