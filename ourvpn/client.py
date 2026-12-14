"""VPN client: locks every packet sent to tun0 and ships it to the server.

    python client.py --server vpn-server --key-file /run/secrets/vpn.key
    ping 10.0.0.1   # answered by the server, through the tunnel

Only the tunnel subnet (10.0.0.0/24 by default) is routed through the VPN,
plus any destination given with --route, e.g. a website whose traffic should
leave through the server:

    python client.py --server vpn-server --key-file ... --route 172.30.0.100/32

Sending all traffic through the VPN comes in a later phase.
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import socket
import sys

from crypto import load_key, PacketCipher
from tun import DEFAULT_MTU, TunDevice
from tunnel import DEFAULT_PORT, Tunnel, format_address, setup_logging, stop_on_sigterm

log = logging.getLogger("client")


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Our VPN: client side.")
    parser.add_argument("--server", required=True, help="server hostname or IPv4 address")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"server UDP port (default: {DEFAULT_PORT})")
    parser.add_argument("--key-file", required=True, help="pre-shared key created by keygen.py")
    parser.add_argument("--tun-name", default="tun0", help="TUN interface name (default: tun0)")
    parser.add_argument("--address", default="10.0.0.2/24", help="tunnel address (default: 10.0.0.2/24)")
    parser.add_argument("--mtu", type=int, default=DEFAULT_MTU, help=f"tunnel MTU (default: {DEFAULT_MTU})")
    parser.add_argument(
        "--keepalive", type=float, default=25,
        help="seconds of silence before sending a keepalive; 0 disables (default: 25)",
    )
    parser.add_argument(
        "--route", action="append", default=[], metavar="CIDR",
        help="also send traffic for this destination through the VPN (repeatable)",
    )
    parser.add_argument("--verbose", action="store_true", help="log every packet")
    return parser.parse_args(argv)


def resolve(host: str, port: int) -> tuple[str, int]:
    """Turn a hostname into the (IPv4, port) pair that recvfrom() will report."""
    info = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    ip, port = info[0][4][:2]
    return ip, port


def route_covering(routes: list[str], ip: str) -> str | None:
    """Return the first route that contains ip, or None.

    Routing the server's own address into the tunnel makes every encrypted
    datagram re-enter tun0, so nothing would ever reach the server.
    """
    address = ipaddress.ip_address(ip)
    for route in routes:
        if address in ipaddress.ip_network(route, strict=False):
            return route
    return None


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    setup_logging(args.verbose)
    stop_on_sigterm()

    cipher = PacketCipher(load_key(args.key_file))
    server = resolve(args.server, args.port)
    bad_route = route_covering(args.route, server[0])
    if bad_route:
        log.error("--route %s covers the server address %s; it would loop through the tunnel",
                  bad_route, server[0])
        return 2
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))  # any free local port

    with sock, TunDevice.open(args.tun_name) as tun:
        tun.configure(args.address, args.mtu)
        for destination in args.route:
            tun.add_route(destination)
            log.info("routing %s through %s", destination, tun.name)
        tunnel = Tunnel(tun, sock, cipher, peer=server, keepalive=args.keepalive or None)
        log.info("%s is %s, tunneling to %s", tun.name, args.address, format_address(server))
        try:
            tunnel.run()
        except KeyboardInterrupt:
            log.info("shutting down")
        finally:
            log.info("stats: %s", tunnel.summary())
    return 0


if __name__ == "__main__":
    sys.exit(main())
