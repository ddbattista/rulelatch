from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

from rulelatch import Guard, Denied, generate_schema, write_schema

from _support import BINARY, needs_binary


def send_email(recipient: str, subject: str = "Report"):
    return recipient, subject


async def read_document(name: str, limit: int, preview: bool):
    return name, limit, preview


def ping():
    return "pong"


def reserved_argument_tool(__extn: str):
    """Module scope prevents Python class-private name mangling."""
    return __extn


class SchemaTests(unittest.TestCase):
    def test_exact_scalar_schema_and_default_required(self):
        actual = generate_schema([send_email, read_document, ping])
        expected = (
            "entity Agent;\nentity Resource;\n\n"
            'action "ping" appliesTo {\n'
            "    principal: Agent,\n    resource: Resource,\n    context: {}\n};\n\n"
            'action "read_document" appliesTo {\n'
            "    principal: Agent,\n    resource: Resource,\n"
            '    context: { "name": String, "limit": Long, "preview": Bool }\n};\n\n'
            'action "send_email" appliesTo {\n'
            "    principal: Agent,\n    resource: Resource,\n"
            '    context: { "recipient": String, "subject": String }\n};\n'
        )
        self.assertEqual(actual, expected)
        self.assertEqual(actual, generate_schema([ping, read_document, send_email]))

    def test_real_annotations_and_keyword_only(self):
        def tool(*, count):
            return count

        tool.__annotations__["count"] = int
        self.assertIn('"count": Long', generate_schema([tool]))

    def test_unknown_annotations_fail_without_evaluation(self):
        def tool(value):
            return value

        for annotation in (
            float,
            list[str],
            dict,
            str | None,
            "unknown()",
            "typing.Any",
            ["str"],
        ):
            tool.__annotations__["value"] = annotation
            with self.subTest(annotation=annotation), self.assertRaises(TypeError):
                generate_schema([tool])
        tool.__annotations__.clear()
        with self.assertRaises(TypeError):
            generate_schema([tool])

    def test_variadic_generator_and_non_function_rejected(self):
        def variadic(*args: str):
            pass

        def generator(value: str):
            yield value

        async def async_generator(value: str):
            yield value

        for fn in (variadic, generator, async_generator, object()):
            with self.subTest(fn=fn), self.assertRaises(TypeError):
                generate_schema([fn])

    def test_invalid_defaults_rejected(self):
        def wrong(value: int = True):
            pass

        def huge(value: int = 2**63):
            pass

        def nullable(value: str = None):
            pass

        for fn in (wrong, huge, nullable):
            with self.assertRaises(TypeError):
                generate_schema([fn])

    def test_duplicates_empty_and_unsafe_names(self):
        for tools in ([], [send_email, send_email]):
            with self.assertRaises(ValueError):
                generate_schema(tools)
        with self.assertRaisesRegex(ValueError, "reserved argument name"):
            generate_schema([reserved_argument_tool])

        def tool(x: str):
            pass

        tool.__name__ = 'evil"'
        with self.assertRaises(ValueError):
            generate_schema([tool])

    def test_quoted_keyword_field(self):
        def tool(context: str, action: str):
            pass

        self.assertIn('"context": String, "action": String', generate_schema([tool]))

    def test_create_only_and_failed_generation_no_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema.cedarschema"
            with self.assertRaises(ValueError):
                write_schema([], path)
            self.assertFalse(path.exists())
            self.assertEqual(write_schema([send_email], path), path)
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                write_schema([read_document], path)
            self.assertEqual(path.read_bytes(), original)


@needs_binary
class SchemaIntegration(unittest.TestCase):
    def test_generated_schema_real_signing_and_authorization(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contract, keys = root / "contract", root / "keys"
            contract.mkdir()
            effects = []

            def send(recipient: str, amount: int = 10, urgent: bool = False):
                effects.append((recipient, amount, urgent))
                return "ok"

            write_schema([send, ping], contract / "schema.cedarschema")
            (contract / "policy.cedar").write_text(
                'permit (principal == Agent::"agent", action == Action::"send", '
                'resource == Resource::"send") when { context.recipient == "alice@example.com" '
                "&& context.amount <= 10 && !context.urgent };\n"
                'permit (principal == Agent::"agent", action == Action::"ping", '
                'resource == Resource::"ping");\n',
                encoding="utf-8",
            )

            def cli(*args):
                subprocess.run(
                    [BINARY, *map(str, args)],
                    check=True,
                    capture_output=True,
                    timeout=30,
                )

            cli("keygen", "--out-dir", keys)
            cli("sign", "--dir", contract, "--secret-key", keys / "signing_key.bin")
            cli(
                "verify",
                "--dir",
                contract,
                "--trusted-key",
                keys / "trusted_pubkey.bin",
            )
            guard = Guard(
                contract=contract,
                trusted_key=keys / "trusted_pubkey.bin",
                binary=BINARY,
            )
            protected, protected_ping = guard.protect([send, ping])
            self.assertEqual(protected("alice@example.com"), "ok")
            self.assertEqual(protected_ping(), "pong")
            for args in (
                ("other@example.com", 10, False),
                ("alice@example.com", 11, False),
                ("alice@example.com", 10, True),
                ("alice@example.com", "10", False),
                ("alice@example.com", True, False),
            ):
                with self.assertRaises(Denied):
                    protected(*args)
            self.assertEqual(effects, [("alice@example.com", 10, False)])
            # Schema replacement invalidates the signed contract.
            with (contract / "schema.cedarschema").open("a", encoding="utf-8") as file:
                file.write("\n// modified after signing\n")
            with self.assertRaises(Denied):
                protected("alice@example.com")
            self.assertEqual(len(effects), 1)
