"""Run from outside the source checkout using a freshly installed wheel."""

from importlib.metadata import distribution
from pathlib import Path
import subprocess
import tempfile
from rulelatch import Guard, Denied
from rulelatch._binary import resolve_binary


def main():
    dist = distribution("rulelatch")
    assert dist.metadata["License-Expression"] == "Apache-2.0"
    for name in ("LICENSE", "NOTICE-THIRD-PARTY.txt"):
        matches = [
            p
            for p in (dist.files or [])
            if p.name == name and ".dist-info/licenses/" in p.as_posix()
        ]
        assert len(matches) == 1, (name, matches)
        assert dist.locate_file(matches[0]).stat().st_size > 0
    binary = Path(resolve_binary())
    assert binary.parent.name == "_bin", binary
    assert binary.is_file()
    subprocess.run([str(binary), "--version"], check=True)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        contract, keys = root / "contracts", root / "keys"
        subprocess.run([str(binary), "init"], cwd=root, check=True)
        assert (keys / ".gitignore").read_text(encoding="utf-8") == "/signing_key.bin\n"
        assert not (contract / "policy.sig").exists()
        (contract / "schema.cedarschema").write_text(
            'entity Agent; entity Resource; action "send" appliesTo { '
            "principal: Agent, resource: Resource, context: { recipient: String } };",
            encoding="utf-8",
        )
        (contract / "policy.cedar").write_text(
            'permit(principal == Agent::"agent", action == Action::"send", '
            'resource == Resource::"send") when { context.recipient == "alice" };',
            encoding="utf-8",
        )

        def cli(*args):
            subprocess.run([str(binary), *map(str, args)], check=True)

        cli("sign", "--dir", contract, "--secret-key", keys / "signing_key.bin")
        cli("verify", "--dir", contract, "--trusted-key", keys / "trusted_pubkey.bin")
        guard = Guard(contract=contract, trusted_key=keys / "trusted_pubkey.bin")
        effects = []

        @guard.tool
        def send(recipient: str):
            effects.append(recipient)

        send("alice")
        try:
            send("other")
        except Denied as exc:
            assert exc.reason == "no_matching_permit", exc.reason
        else:
            raise AssertionError("Unauthorized operation executed")
        assert effects == ["alice"]
    print("PASS: installed wheel, bundled checker, signed contract and enforcement")


if __name__ == "__main__":
    main()
