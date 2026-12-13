"""The forwarding loop shared by client.py and server.py.

Both ends of the VPN do the same two things, forever:

    TUN  --read-->  seal()  --sendto-->  UDP      (packet leaving this machine)
    UDP  --recv-->  open()  --write--->  TUN      (packet arriving from the peer)

The only differences are who the peer is:
  * the client knows the server's address up front and ignores everyone else;
  * the server learns the client's address from the last datagram that
    decrypted successfully (`learn_peer=True`), so it also keeps working
    when the client's IP or port changes (Wi-Fi to 4G, NAT rebinding...).

An empty sealed packet is a keepalive: it carries no IP packet, but it lets
the server learn the client's address right away and keeps NAT mappings
on the path open. WireGuard uses the same idea.

IPv4 only, one peer at a time: this is a lab, not a product.
"""

from __future__ import annotations

import logging
import select
import signal
import socket
import time
from collections import Counter
from typing import Protocol

from crypto import DecryptionError, PacketCipher
from tun import describe_packet

log = logging.getLogger("tunnel")

DEFAULT_PORT = 51821
UDP_READ_SIZE = 65535

Address = tuple[str, int]


class PacketDevice(Protocol):
    """What the tunnel needs from a TUN device (tests use a fake one)."""

    def read(self) -> bytes: ...
    def write(self, packet: bytes) -> None: ...
    def fileno(self) -> int: ...


def format_address(address: Address | None) -> str:
    return "nobody" if address is None else f"{address[0]}:{address[1]}"


class Tunnel:
    """Moves packets between a TUN device and a UDP socket, encrypting on the way out."""

    def __init__(
        self,
        tun: PacketDevice,
        sock: socket.socket,
        cipher: PacketCipher,
        peer: Address | None = None,
        *,
        learn_peer: bool = False,
        keepalive: float | None = None,
    ) -> None:
        self.tun = tun
        self.sock = sock
        self.cipher = cipher
        self.peer = peer
        self.learn_peer = learn_peer
        self.keepalive = keepalive
        self.stats: Counter[str] = Counter()
        self._last_sent: float | None = None  # monotonic time of the last datagram sent

    # -- outbound: TUN -> UDP ------------------------------------------------------

    def handle_tun(self) -> None:
        """Read one packet from the TUN device, encrypt it and send it to the peer."""
        packet = self.tun.read()
        if self.peer is None:
            self.stats["dropped_no_peer"] += 1
            log.debug("no peer yet, dropping %s", describe_packet(packet))
            return
        if self._send(packet):
            self.stats["tun_to_udp"] += 1
            log.debug("tun -> udp %s: %s", format_address(self.peer), describe_packet(packet))

    def send_keepalive_if_due(self) -> None:
        """Send an empty sealed packet if nothing was sent for `keepalive` seconds."""
        if not self.keepalive or self.peer is None:
            return
        now = time.monotonic()
        if self._last_sent is None or now - self._last_sent >= self.keepalive:
            if self._send(b""):
                self.stats["keepalives_sent"] += 1
                log.debug("keepalive -> %s", format_address(self.peer))

    def _send(self, packet: bytes) -> bool:
        assert self.peer is not None
        try:
            self.sock.sendto(self.cipher.seal(packet), self.peer)
        except OSError as exc:
            self.stats["send_errors"] += 1
            log.warning("send to %s failed: %s", format_address(self.peer), exc)
            return False
        self._last_sent = time.monotonic()
        return True

    # -- inbound: UDP -> TUN -------------------------------------------------------

    def handle_udp(self) -> None:
        """Receive one datagram, decrypt it and hand the inner packet to the OS."""
        try:
            datagram, source = self.sock.recvfrom(UDP_READ_SIZE)
        except OSError as exc:
            # e.g. ICMP "port unreachable" from an earlier send, reported on Windows.
            self.stats["receive_errors"] += 1
            log.debug("receive failed: %s", exc)
            return

        if not self.learn_peer and source != self.peer:
            self.stats["dropped_unknown_source"] += 1
            log.warning("dropped datagram from unexpected source %s", format_address(source))
            return

        try:
            packet = self.cipher.open(datagram)
        except DecryptionError as exc:
            self.stats["dropped_invalid"] += 1
            log.warning("dropped datagram from %s: %s", format_address(source), exc)
            return

        # Only an authenticated datagram may change who we talk to.
        if self.learn_peer and source != self.peer:
            log.info("peer is now %s (was %s)", format_address(source), format_address(self.peer))
            self.peer = source

        if not packet:
            self.stats["keepalives_received"] += 1
            log.debug("keepalive <- %s", format_address(source))
            return

        try:
            self.tun.write(packet)
        except OSError as exc:
            self.stats["tun_write_errors"] += 1
            log.warning("could not write %s to TUN: %s", describe_packet(packet), exc)
            return
        self.stats["udp_to_tun"] += 1
        log.debug("udp %s -> tun: %s", format_address(source), describe_packet(packet))

    # -- main loop -----------------------------------------------------------------

    def run(self) -> None:
        """Forward packets until interrupted (Ctrl+C or SIGTERM)."""
        # Wake up regularly when keepalives are on, so they go out even when idle.
        timeout = 1.0 if self.keepalive else None
        while True:
            self.send_keepalive_if_due()
            readable, _, _ = select.select([self.tun, self.sock], [], [], timeout)
            if self.tun in readable:
                self.handle_tun()
            if self.sock in readable:
                self.handle_udp()

    def summary(self) -> str:
        if not self.stats:
            return "no traffic"
        return ", ".join(f"{name}={count}" for name, count in sorted(self.stats.items()))


def setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )


def stop_on_sigterm() -> None:
    """Make `docker stop` (SIGTERM) shut down as cleanly as Ctrl+C (SIGINT)."""

    def handler(signum: int, frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, handler)
