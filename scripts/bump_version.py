"""Set the shared Rust and Python release version."""

import argparse
import pathlib
import re
import subprocess
from typing import Final

_MANIFESTS: Final = (
    (pathlib.Path("Cargo.toml"), "package"),
    (pathlib.Path("bindings/python/Cargo.toml"), "package"),
    (pathlib.Path("pyproject.toml"), "project"),
)
_CARGO_MANIFESTS: Final = tuple(path for path, table in _MANIFESTS if table == "package")


def main() -> None:
    """Update release metadata without upgrading registry dependencies."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="release version (MAJOR.MINOR.PATCH)")
    version = parser.parse_args().version
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version):
        parser.error("expected MAJOR.MINOR.PATCH with no leading zeros")

    originals = {path: path.read_bytes() for path, _ in _MANIFESTS}
    for path in _CARGO_MANIFESTS:
        lockfile = path.with_name("Cargo.lock")
        originals[lockfile] = lockfile.read_bytes()

    updates = {}
    for path, table in _MANIFESTS:
        pattern = rf'(?m)^(\[{table}\]\r?\n(?:(?!\[).*\n)*?version = ")[^"]+("[ \t]*\r?$)'
        updated, count = re.subn(pattern, rf"\g<1>{version}\g<2>", originals[path].decode())
        if count != 1:
            parser.error(f"expected one version in [{table}] in {path}")
        updates[path] = updated.encode()

    try:
        for path, updated in updates.items():
            path.write_bytes(updated)
        for path in _CARGO_MANIFESTS:
            subprocess.run(
                ["cargo", "update", "--workspace", "--manifest-path", str(path)], check=True
            )
    except (OSError, subprocess.CalledProcessError) as error:
        for path, original in originals.items():
            if not path.exists() or path.read_bytes() != original:
                path.write_bytes(original)
        raise SystemExit(f"Version bump failed: {error}") from None


if __name__ == "__main__":
    main()
