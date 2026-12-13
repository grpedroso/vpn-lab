"""Linux TUN device: the "fake mailbox" that hands OS packets to our program.

When a TUN interface exists, the kernel treats it like any other network card.
Packets routed to it are not sent anywhere: they are handed to whichever
process holds the device's file descriptor, one raw IP packet per read().
Writing an IP packet to the descriptor injects it back into the kernel as if
it had arrived from the network.

Requires Linux and the CAP_NET_ADMIN capability (root, or a container started
with `--cap-add NET_ADMIN --device /dev/net/tun`).

Run directly to create a device and print every packet that reaches it:

    python tun.py --name tun0 --address 10.0.0.2/24
    # in another shell: ping 10.0.0.99   (any address in the subnet but our own)
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import struct
import subprocess
import sys

from crypto import OVERHEAD

# Constants from <linux/if_tun.h> and <linux/if.h>.
TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001  # layer 3 device: raw IP packets, no Ethernet header
IFF_NO_PI = 0x1000  # no extra 4-byte "packet information" prefix on each packet
IFNAMSIZ = 16  # max interface name length, including the trailing NUL

# Each tunneled packet travels inside: outer IPv4 header (20 B) + UDP header (8 B)
# + our nonce and tag (OVERHEAD = 28 B). On a standard 1500-byte link that leaves
# 1444 bytes for the inner packet; 1400 keeps a safety margin for links with
# extra encapsulation (PPPoE, cloud overlays, etc.).
LINK_MTU = 1500
MAX_MTU = LINK_MTU - 20 - 8 - OVERHEAD
DEFAULT_MTU = 1400

# Largest packet we ever expect to read from the device.
READ_SIZE = 65535

IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}


class TunDevice:
    """An open TUN interface. Use `TunDevice.open()` to create one."""

    def __init__(self, name: str, fd: int) -> None:
        self.name = name
        self._fd = fd

    @classmethod
    def open(cls, name: str = "tun0") -> "TunDevice":
        """Create (or attach to) the TUN interface `name`.

        The interface lives as long as the returned object stays open: closing
        it, or the process exiting, makes the kernel remove the interface.
        """
        if not name or len(name.encode()) >= IFNAMSIZ:
            raise ValueError(f"interface name must be 1-{IFNAMSIZ - 1} bytes: {name!r}")

        import fcntl  # Linux-only; imported here so the module loads on any OS

        fd = os.open("/dev/net/tun", os.O_RDWR)
        try:
            # struct ifreq: char ifr_name[16]; short ifr_flags; padding.
            ifreq = struct.pack(f"{IFNAMSIZ}sH", name.encode(), IFF_TUN | IFF_NO_PI)
            result = fcntl.ioctl(fd, TUNSETIFF, ifreq)
        except OSError:
            os.close(fd)
            raise
        # The kernel may have adjusted the name (e.g. a "tun%d" pattern).
        actual = result[:IFNAMSIZ].rstrip(b"\0").decode()
        return cls(actual, fd)

    def configure(self, address: str, mtu: int = DEFAULT_MTU) -> None:
        """Assign an address such as "10.0.0.2/24", set the MTU and bring the link up."""
        interface = ipaddress.ip_interface(address)  # validates the CIDR string
        if not 576 <= mtu <= MAX_MTU:
            raise ValueError(f"mtu must be between 576 and {MAX_MTU}, got {mtu}")
        _ip("addr", "add", str(interface), "dev", self.name)
        _ip("link", "set", "dev", self.name, "mtu", str(mtu))
        _ip("link", "set", "dev", self.name, "up")

    def add_route(self, destination: str) -> None:
        """Send traffic for `destination` (e.g. "203.0.113.7/32") through this interface."""
        network = ipaddress.ip_network(destination)  # validates the CIDR string
        _ip("route", "add", str(network), "dev", self.name)

    def read(self) -> bytes:
        """Block until the kernel routes a packet to this interface and return it."""
        return os.read(self._fd, READ_SIZE)

    def write(self, packet: bytes) -> None:
        """Inject a raw IP packet into the kernel, as if it arrived on this interface."""
        os.write(self._fd, packet)

    def fileno(self) -> int:
        """Lets the device be passed to select()."""
        return self._fd

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1

    def __enter__(self) -> "TunDevice":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


def _ip(*args: str) -> None:
    """Run an `ip` (iproute2) command, raising with its error output on failure."""
    result = subprocess.run(["ip", *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"`ip {' '.join(args)}` failed: {result.stderr.strip()}")


def describe_packet(packet: bytes) -> str:
    """One-line human-readable summary of a raw IP packet, for logs."""
    if not packet:
        return "empty packet"
    version = packet[0] >> 4
    if version == 4 and len(packet) >= 20:
        protocol = IP_PROTOCOLS.get(packet[9], f"proto={packet[9]}")
        src = ipaddress.IPv4Address(packet[12:16])
        dst = ipaddress.IPv4Address(packet[16:20])
        return f"IPv4 {src} -> {dst} {protocol} {len(packet)} bytes"
    if version == 6 and len(packet) >= 40:
        protocol = IP_PROTOCOLS.get(packet[6], f"next-header={packet[6]}")
        src = ipaddress.IPv6Address(packet[8:24])
        dst = ipaddress.IPv6Address(packet[24:40])
        return f"IPv6 {src} -> {dst} {protocol} {len(packet)} bytes"
    return f"unknown packet (version={version}) {len(packet)} bytes"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create a TUN interface and print every packet routed to it."
    )
    parser.add_argument("--name", default="tun0", help="interface name (default: tun0)")
    parser.add_argument("--address", required=True, help="address in CIDR form, e.g. 10.0.0.2/24")
    parser.add_argument("--mtu", type=int, default=DEFAULT_MTU, help=f"default: {DEFAULT_MTU}")
    args = parser.parse_args(argv)

    with TunDevice.open(args.name) as tun:
        tun.configure(args.address, args.mtu)
        print(f"{tun.name} is up at {args.address} (mtu {args.mtu}); press Ctrl+C to stop")
        try:
            while True:
                print(describe_packet(tun.read()))
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
