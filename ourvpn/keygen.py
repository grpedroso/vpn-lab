"""Generate the pre-shared key used by client.py and server.py.

Usage:
    python ourvpn/keygen.py secrets/vpn.key
    python ourvpn/keygen.py secrets/vpn.key --force   # overwrite an existing key
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from crypto import encode_key, generate_key


def write_key(path: Path, force: bool = False) -> None:
    """Write a new base64 key to `path`, readable only by the owner (on POSIX)."""
    if path.exists() and not force:
        raise FileExistsError(f"{path} already exists (use --force to overwrite)")
    path.parent.mkdir(parents=True, exist_ok=True)

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
        f.write(encode_key(generate_key()) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a VPN pre-shared key.")
    parser.add_argument("path", type=Path, help="where to write the key file")
    parser.add_argument("--force", action="store_true", help="overwrite an existing key")
    args = parser.parse_args(argv)

    try:
        write_key(args.path, force=args.force)
    except FileExistsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"Key written to {args.path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
