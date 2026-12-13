"""Tests for the forwarding loop, using real UDP sockets on localhost.

A FakeTun replaces the TUN device so these tests run on any OS: it is a pair
of connected UDP sockets, one used by the tunnel (the "device") and one used
by the test to play the kernel (inject packets, read what the tunnel wrote).
"""

import select
import socket

import pytest

from crypto import OVERHEAD, PacketCipher, generate_key
from tunnel import Tunnel

PACKET = b"\x45\x00\x00\x54" + b"request through the tunnel" * 2
REPLY = b"\x45\x00\x00\x54" + b"reply through the tunnel" * 2
TIMEOUT = 2.0


def udp_socket() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(TIMEOUT)
    return sock


class FakeTun:
    def __init__(self) -> None:
        self.device, self.kernel = udp_socket(), udp_socket()
        self.device.connect(self.kernel.getsockname())
        self.kernel.connect(self.device.getsockname())

    def read(self) -> bytes:
        return self.device.recv(65535)

    def write(self, packet: bytes) -> None:
        self.device.send(packet)

    def fileno(self) -> int:
        return self.device.fileno()

    def kernel_receives_nothing(self) -> bool:
        return not select.select([self.kernel], [], [], 0.2)[0]

    def close(self) -> None:
        self.device.close()
        self.kernel.close()


def wait_readable(source) -> None:
    assert select.select([source], [], [], TIMEOUT)[0], "timed out waiting for data"


def forward_from_tun(tunnel: Tunnel) -> None:
    wait_readable(tunnel.tun)
    tunnel.handle_tun()


def forward_from_udp(tunnel: Tunnel) -> None:
    wait_readable(tunnel.sock)
    tunnel.handle_udp()


@pytest.fixture
def key() -> bytes:
    return generate_key()


@pytest.fixture
def pair(key):
    """A connected client/server pair, like the real deployment."""
    server_tun, client_tun = FakeTun(), FakeTun()
    server_sock, client_sock = udp_socket(), udp_socket()
    server = Tunnel(server_tun, server_sock, PacketCipher(key), learn_peer=True)
    client = Tunnel(client_tun, client_sock, PacketCipher(key), peer=server_sock.getsockname())
    yield client, server
    for resource in (server_tun, client_tun, server_sock, client_sock):
        resource.close()


def test_packet_goes_through_the_tunnel_and_reply_comes_back(pair):
    client, server = pair

    client.tun.kernel.send(PACKET)
    forward_from_tun(client)
    forward_from_udp(server)
    assert server.tun.kernel.recv(65535) == PACKET
    assert server.peer == client.sock.getsockname()

    server.tun.kernel.send(REPLY)
    forward_from_tun(server)
    forward_from_udp(client)
    assert client.tun.kernel.recv(65535) == REPLY

    assert client.stats["tun_to_udp"] == client.stats["udp_to_tun"] == 1
    assert server.stats["tun_to_udp"] == server.stats["udp_to_tun"] == 1


def test_what_travels_on_the_wire_is_encrypted(key):
    tun, sniffer = FakeTun(), udp_socket()
    client = Tunnel(tun, udp_socket(), PacketCipher(key), peer=sniffer.getsockname())

    tun.kernel.send(PACKET)
    forward_from_tun(client)
    on_the_wire = sniffer.recv(65535)

    assert b"request through the tunnel" not in on_the_wire
    assert len(on_the_wire) == len(PACKET) + OVERHEAD


def test_server_drops_outbound_packets_until_it_knows_the_client(pair):
    _, server = pair
    server.tun.kernel.send(REPLY)
    forward_from_tun(server)
    assert server.stats["dropped_no_peer"] == 1
    assert server.stats["tun_to_udp"] == 0


def test_forged_datagram_is_dropped_and_cannot_hijack_the_server(pair):
    client, server = pair
    client.tun.kernel.send(PACKET)
    forward_from_tun(client)
    forward_from_udp(server)
    server.tun.kernel.recv(65535)
    legit_peer = server.peer

    attacker = udp_socket()
    attacker.sendto(b"\x00" * 12 + b"garbage pretending to be a packet", server.sock.getsockname())
    forward_from_udp(server)

    assert server.stats["dropped_invalid"] == 1
    assert server.peer == legit_peer
    assert server.tun.kernel_receives_nothing()


def test_datagram_sealed_with_another_key_is_dropped(pair):
    _, server = pair
    intruder = udp_socket()
    intruder.sendto(PacketCipher(generate_key()).seal(PACKET), server.sock.getsockname())
    forward_from_udp(server)
    assert server.stats["dropped_invalid"] == 1
    assert server.peer is None


def test_replayed_datagram_is_accepted_known_limitation(pair):
    """Documents a weakness on purpose: there is no replay protection.

    An attacker who records one valid datagram can resend it: the server
    accepts it again and even starts sending replies to the attacker
    (still encrypted, so they stay unreadable, but the real client stops
    getting them). WireGuard rejects this with a per-packet counter.
    """
    client, server = pair
    sniffer = udp_socket()
    client.peer = sniffer.getsockname()  # attacker records the client's traffic
    client.tun.kernel.send(PACKET)
    forward_from_tun(client)
    recorded = sniffer.recv(65535)

    sniffer.sendto(recorded, server.sock.getsockname())
    forward_from_udp(server)
    sniffer.sendto(recorded, server.sock.getsockname())
    forward_from_udp(server)

    assert server.stats["udp_to_tun"] == 2
    assert server.peer == sniffer.getsockname()


def test_client_ignores_datagrams_from_unknown_sources(pair, key):
    client, _ = pair
    stranger = udp_socket()
    stranger.sendto(PacketCipher(key).seal(PACKET), client.sock.getsockname())
    forward_from_udp(client)
    assert client.stats["dropped_unknown_source"] == 1
    assert client.tun.kernel_receives_nothing()


def test_keepalive_introduces_the_client_without_touching_tun(pair):
    client, server = pair
    client.keepalive = 25

    client.send_keepalive_if_due()  # never sent anything yet: due immediately
    forward_from_udp(server)

    assert server.peer == client.sock.getsockname()
    assert server.stats["keepalives_received"] == 1
    assert server.tun.kernel_receives_nothing()

    client.send_keepalive_if_due()  # just sent one: not due again
    assert client.stats["keepalives_sent"] == 1


def test_keepalive_is_off_by_default(pair):
    client, _ = pair
    client.send_keepalive_if_due()
    assert client.stats["keepalives_sent"] == 0
