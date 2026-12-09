"""Local authorization example; no LLM, network or real documents."""

import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from rulelatch import Denied, Guard, write_schema
from rulelatch._binary import resolve_binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="Path to a checker built from source")
    args = parser.parse_args()
    checker = resolve_binary(args.binary)
    with TemporaryDirectory(prefix="rulelatch-example-") as directory:
        root = Path(directory)
        contract = root / "contracts"
        keys = root / "keys"
        contract.mkdir()
        documents = {"report.txt": "12 tasks completed.", "draft.txt": "",
                     "restricted.txt": "Fictional confidential memo."}
        effects = []

        def read_text_file(path: str) -> str:
            """Read a synthetic document."""
            result = documents[path]
            effects.append(("read", path))
            return result

        def write_file(path: str, content: str) -> str:
            """Update a synthetic document."""
            if path not in documents:
                raise ValueError("Unknown document")
            documents[path] = content
            effects.append(("write", path))
            return "Saved"

        write_schema([read_text_file, write_file], contract / "schema.cedarschema")
        (contract / "policy.cedar").write_text(
            'permit(principal == Agent::"agent", '
            'action == Action::"read_text_file", '
            'resource == Resource::"read_text_file") '
            'when { context.path == "report.txt" || context.path == "draft.txt" };\n'
            'permit(principal == Agent::"agent", action == Action::"write_file", '
            'resource == Resource::"write_file") '
            'when { context.path == "draft.txt" };\n',
            encoding="utf-8",
        )
        # Disposable operator setup for this example only.
        subprocess.run([checker, "keygen", "--out-dir", str(keys)], check=True)
        subprocess.run(
            [checker, "sign", "--dir", str(contract),
             "--secret-key", str(keys / "signing_key.bin")], check=True
        )
        guard = Guard(
            contract=contract, trusted_key=keys / "trusted_pubkey.bin", binary=checker
        )
        read, write = guard.protect([read_text_file, write_file])

        write("draft.txt", read("report.txt"))
        try:
            read("restricted.txt")
        except Denied as exc:
            if exc.reason != "no_matching_permit":
                raise
            print(f"Restricted read denied: {exc.reason}")
        else:
            raise RuntimeError("Restricted read was unexpectedly executed")
        if effects != [("read", "report.txt"), ("write", "draft.txt")]:
            raise RuntimeError("Unexpected tool effects")
        print("PASS: authorized operations executed; restricted read blocked.")


if __name__ == "__main__":
    main()
