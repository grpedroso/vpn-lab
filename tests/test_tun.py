import os
import select
import subprocess
import sys

import pytest

from tun import DEFAULT_MTU, MAX_MTU, TunDevice, describe_packet


def ipv4_packet(src: bytes, dst: bytes, protocol: int, payload: bytes = b"") -> bytes:
    header = bytes([0x45, 0, 0, 20 + len(payload), 0, 0, 0, 0, 64, protocol, 0, 0]) + src + dst
    return header + payload


# --- Pure helpers: run on any OS -------------------------------------------------


def test_default_mtu_fits_inside_link_mtu():
    assert DEFAULT_MTU <= MAX_MTU == 1444


def test_describe_ipv4_icmp():
    packet = ipv4_packet(bytes([10, 0, 0, 2]), bytes([10, 0, 0, 1]), 1, b"x" * 64)
    assert describe_packet(packet) == "IPv4 10.0.0.2 -> 10.0.0.1 ICMP 84 bytes"


def test_describe_ipv4_unknown_protocol():
    packet = ipv4_packet(bytes([1, 2, 3, 4]), bytes([5, 6, 7, 8]), 47)
    assert describe_packet(packet) == "IPv4 1.2.3.4 -> 5.6.7.8 proto=47 20 bytes"


def test_describe_ipv6():
    packet = bytes([0x60, 0, 0, 0, 0, 0, 58, 64]) + bytes(15) + b"\x01" + bytes(15) + b"\x02"
    assert describe_packet(packet) == "IPv6 ::1 -> ::2 next-header=58 40 bytes"


@pytest.mark.parametrize(
    "packet, expected",
    [(b"", "empty packet"), (b"\x45\x00", "unknown packet (version=4) 2 bytes")],
)
def test_describe_malformed(packet, expected):
    assert describe_packet(packet) == expected


def test_rejects_too_long_interface_name():
    with pytest.raises(ValueError):
        TunDevice.open("a" * 16)


# --- Real TUN device: needs Linux with CAP_NET_ADMIN (run inside the container) --

needs_tun = pytest.mark.skipif(
    sys.platform != "linux" or not os.access("/dev/net/tun", os.R_OK | os.W_OK),
    reason="needs Linux with /dev/net/tun and CAP_NET_ADMIN",
)


@needs_tun
def test_interface_is_created_configured_and_removed():
    with TunDevice.open("tuntest0") as tun:
        tun.configure("10.99.0.2/24", mtu=1400)
        show = subprocess.run(
            ["ip", "addr", "show", "dev", "tuntest0"], capture_output=True, text=True, check=True
        ).stdout
        assert "10.99.0.2/24" in show
        assert "mtu 1400" in show
        assert ",UP" in show
    # Closing the descriptor makes the kernel delete the interface.
    gone = subprocess.run(["ip", "link", "show", "dev", "tuntest0"], capture_output=True)
    assert gone.returncode != 0


@needs_tun
def test_packets_routed_to_the_subnet_reach_our_program():
    with TunDevice.open("tuntest1") as tun:
        tun.configure("10.98.0.2/24")
        # Nobody answers on 10.98.0.1, so ping fails; we only care that the
        # kernel hands its echo request to us.
        subprocess.run(["ping", "-c", "1", "-W", "1", "10.98.0.1"], capture_output=True)
        # The kernel may also emit unrelated packets (e.g. IPv6 router
        # solicitations) when the link comes up, so look for ours.
        seen = []
        while select.select([tun], [], [], 2)[0]:
            seen.append(describe_packet(tun.read()))
            if seen[-1].startswith("IPv4 10.98.0.2 -> 10.98.0.1 ICMP"):
                return
    pytest.fail(f"echo request never reached the TUN device; saw: {seen}")


@needs_tun
def test_route_sends_traffic_through_the_interface():
    with TunDevice.open("tuntest3") as tun:
        tun.configure("10.96.0.2/24")
        tun.add_route("192.0.2.7/32")
        route = subprocess.run(
            ["ip", "route", "get", "192.0.2.7"], capture_output=True, text=True, check=True
        ).stdout
    assert "dev tuntest3" in route


@needs_tun
def test_mtu_outside_range_is_rejected():
    with TunDevice.open("tuntest2") as tun, pytest.raises(ValueError):
        tun.configure("10.97.0.2/24", mtu=MAX_MTU + 1)
