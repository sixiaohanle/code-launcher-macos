"""Reconstruct the pinned upstream modules with the project's local changes."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "ecf78f386c1af8b3a409355281a8c56e31d7a0f3"


def assemble(checkout):
    manifest = json.loads((ROOT / "upstream/manifest.json").read_text())
    with tempfile.TemporaryDirectory(dir=ROOT / "src") as folder:
        for name, hashes in manifest.items():
            data = subprocess.check_output(["git", "-C", checkout, "show", f"{COMMIT}:scripts/{name}"])
            if hashlib.sha256(data).hexdigest() != hashes["upstream_sha256"]:
                raise ValueError(f"Upstream hash mismatch for {name}")
            output = Path(folder) / name
            output.write_bytes(data)
            if "result_sha256" in hashes:
                changes = (ROOT / "upstream" / (name + ".ed")).read_bytes()
                subprocess.run(["/bin/ed", "-s", name], input=changes + b"w\nq\n", cwd=folder, check=True)
                if hashlib.sha256(output.read_bytes()).hexdigest() != hashes["result_sha256"]:
                    raise ValueError(f"Patched hash mismatch for {name}")
        for name in manifest:
            (Path(folder) / name).replace(ROOT / "src" / name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="Local clone of xnydl/claude-code-guard")
    assemble(parser.parse_args().checkout.resolve())
