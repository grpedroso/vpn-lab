"""VPN server: the "trusted friend" that unlocks packets and delivers them.

Listens for encrypted UDP datagrams, decrypts them and writes the original
IP packets to its own tun0, where the OS answers them (e.g. ping 10.0.0.1)
or, with --nat, forwards them to the internet using the server's own IP.

    python server.py --key-file /run/secrets/vpn.key
    python server.py --key-file /run/secrets/vpn.key --nat --verbose
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import socket
import subprocess
import sys
from pathlib import Path
from typing import Callable

from crypto import load_key, PacketCipher
from tun import DEFAULT_MTU, TunDevice
from tunnel import DEFAULT_PORT, Tunnel, setup_logging, stop_on_sigterm

log = logging.getLogger("server")

IP_FORWARD = Path("/proc/sys/net/ipv4/ip_forward")


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Our VPN: server side.")
    parser.add_argument("--key-file", required=True, help="pre-shared key created by keygen.py")
    parser.add_argument("--listen", default="0.0.0.0", help="IPv4 address to bind (default: all)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"UDP port (default: {DEFAULT_PORT})")
    parser.add_argument("--tun-name", default="tun0", help="TUN interface name (default: tun0)")
    parser.add_argument("--address", default="10.0.0.1/24", help="tunnel address (default: 10.0.0.1/24)")
    parser.add_argument("--mtu", type=int, default=DEFAULT_MTU, help=f"tunnel MTU (default: {DEFAULT_MTU})")
    parser.add_argument("--nat", action="store_true", help="forward client traffic to the internet (NAT)")
    parser.add_argument("--verbose", action="store_true", help="log every packet")
    return parser.parse_args(argv)


def enable_nat(address: str, tun_name: str) -> Callable[[], None]:
    """Let tunnel clients reach other networks behind the server's IP.

    Returns a function that removes the iptables rule again.
    """
    subnet = str(ipaddress.ip_interface(address).network)

    # 1. The kernel must be allowed to route packets between interfaces.
    if IP_FORWARD.read_text().strip() != "1":
        try:
            IP_FORWARD.write_text("1\n")
            log.info("enabled IPv4 forwarding")
        except OSError:
            log.warning(
                "IPv4 forwarding is off and could not be turned on; NAT will not work. "
                "In Docker, start the container with --sysctl net.ipv4.ip_forward=1"
            )

    # 2. Rewrite the source address of tunnel traffic leaving through any other
    #    interface: the "swap the sender" step from the explainer.
    rule = ["POSTROUTING", "-s", subnet, "!", "-o", tun_name, "-j", "MASQUERADE"]
    exists = subprocess.run(["iptables", "-t", "nat", "-C", *rule], capture_output=True).returncode == 0
    if not exists:
        subprocess.run(["iptables", "-t", "nat", "-A", *rule], check=True, capture_output=True)
    log.info("NAT enabled for %s", subnet)

    def disable() -> None:
        if not exists:  # only remove what we added
            subprocess.run(["iptables", "-t", "nat", "-D", *rule], capture_output=True)
            log.info("NAT rule removed")

    return disable


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    setup_logging(args.verbose)
    stop_on_sigterm()

    cipher = PacketCipher(load_key(args.key_file))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.listen, args.port))

    disable_nat: Callable[[], None] | None = None
    with sock, TunDevice.open(args.tun_name) as tun:
        tun.configure(args.address, args.mtu)
        if args.nat:
            disable_nat = enable_nat(args.address, tun.name)

        tunnel = Tunnel(tun, sock, cipher, learn_peer=True)
        log.info("listening on udp %s:%d, %s is %s", args.listen, args.port, tun.name, args.address)
        try:
            tunnel.run()
        except KeyboardInterrupt:
            log.info("shutting down")
        finally:
            if disable_nat:
                disable_nat()
            log.info("stats: %s", tunnel.summary())
    return 0


if __name__ == "__main__":
    sys.exit(main())
