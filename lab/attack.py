"""Play an attacker on the path: send datagrams the VPN server must reject.

Three attacks, one datagram each:
  garbage    random bytes shaped like a tunnel datagram
  wrong-key  a well-formed datagram sealed with a key the server doesn't have
  tampered   a real sealed packet with one bit flipped "in transit"

Every one of them should show up in the server log as
"dropped datagram ... authentication failed", and the tunnel must keep working.

    python /lab/attack.py --server vpn-server --key-file /run/secrets/vpn.key
"""

from __future__ import annotations

import argparse
import os
import socket

from crypto import NONCE_SIZE, PacketCipher, generate_key, load_key

# An IPv4 ICMP echo request from 10.0.0.2 to 10.0.0.1 (checksums not needed:
# the server rejects the datagram long before anyone looks at the packet).
PACKET = (
    bytes.fromhex("4500002000004000400100000a0000020a000001")
    + bytes.fromhex("0800000000010001")
    + b"attack"
)


def forge(kind: str, key: bytes) -> bytes:
    if kind == "garbage":
        return os.urandom(NONCE_SIZE + len(PACKET) + 16)
    if kind == "wrong-key":
        return PacketCipher(generate_key()).seal(PACKET)
    if kind == "tampered":
        sealed = bytearray(PacketCipher(key).seal(PACKET))
        sealed[NONCE_SIZE + 9] ^= 0x01  # the byte that holds the protocol number
        return bytes(sealed)
    raise ValueError(kind)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", type=int, default=51821)
    parser.add_argument("--key-file", required=True, help="used only to build the tampered packet")
    parser.add_argument(
        "--attack", action="append", choices=["garbage", "wrong-key", "tampered"],
        help="which attacks to run (default: all)",
    )
    args = parser.parse_args()

    key = load_key(args.key_file)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for kind in args.attack or ["garbage", "wrong-key", "tampered"]:
            sock.sendto(forge(kind, key), (args.server, args.port))
            print(f"sent {kind} datagram to {args.server}:{args.port}")


if __name__ == "__main__":
    main()
