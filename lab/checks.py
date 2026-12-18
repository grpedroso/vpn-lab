"""Phase 1 checks: start the Docker lab and prove the VPN works.

One source of truth for the four tests, used by the dashboard (lab/dashboard.py)
and from the command line:

    python lab/checks.py            # start the lab, run every test, stop the lab
    python lab/checks.py --keep     # same, but leave the containers running

Each test returns a plain dict: {"name", "passed", "summary", "evidence"}, where
"evidence" holds the raw readings the dashboard draws (ping times, the IPs the
website saw, both packet captures, the server's drop log). Only the Python
standard library is used, so the host needs no packages; everything that
touches the network runs inside the containers through `docker compose`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY_FILE = ROOT / "secrets" / "vpn.key"
SERVICES = ("vpn-server", "vpn-client", "site")

SERVER_IP = "172.30.0.10"
CLIENT_IP = "172.30.0.20"
SITE_IP = "172.30.0.100"
TUNNEL_SERVER_IP = "10.0.0.1"
SECRET = "my-password-123"
PACKET_START = re.compile(r"\d\d:\d\d:\d\d\.\d+ ")


class LabError(Exception):
    """A docker command failed; the message says which one and why."""


# --- docker helpers ----------------------------------------------------------------


def run(*args: str, timeout: float = 60, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run a command from the repo root and capture its output as text."""
    try:
        result = subprocess.run(
            list(args), cwd=ROOT, capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
        )
    except FileNotFoundError as exc:
        raise LabError(f"{args[0]} is not installed or not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"`{' '.join(args)}` took longer than {timeout:.0f} s") from exc
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        raise LabError(f"`{' '.join(args)}` failed: {detail[-1] if detail else 'no output'}")
    return result


def compose(*args: str, timeout: float = 60, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run("docker", "compose", *args, timeout=timeout, check=check)


def in_service(service: str, *command: str, timeout: float = 30, check: bool = False):
    return compose("exec", "-T", service, *command, timeout=timeout, check=check)


def server_log() -> str:
    return compose("logs", "--no-log-prefix", "vpn-server", check=False).stdout


# --- environment -------------------------------------------------------------------


def status() -> dict:
    """State of each lab container, or why Docker could not be asked."""
    try:
        result = compose("ps", "--all", "--format", "json", timeout=20)
    except LabError as exc:
        return {"docker": False, "error": str(exc), "services": {}}
    services = {name: "not created" for name in SERVICES}
    text = result.stdout.strip()
    # Newer Compose prints one JSON object per line, older versions one JSON array.
    rows = json.loads(text) if text.startswith("[") else [json.loads(line) for line in text.splitlines() if line]
    for row in rows:
        if row.get("Service") in services:
            services[row["Service"]] = row.get("State", "unknown")
    running = all(state == "running" for state in services.values())
    return {"docker": True, "running": running, "services": services}


def ensure_key() -> bool:
    """Create secrets/vpn.key inside the image if it is missing. Returns True if created."""
    if KEY_FILE.exists():
        return False
    compose("build", "--quiet", timeout=600)
    user = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    run("docker", "run", "--rm", *user, "-v", f"{KEY_FILE.parent}:/out", "ourvpn",
        "python", "keygen.py", "/out/vpn.key", timeout=120)
    return True


def up() -> dict:
    """Build the image, create the key if needed and start the three containers."""
    created = ensure_key()
    compose("up", "-d", "--build", "--force-recreate", "--wait", timeout=600)
    # The client's first keepalive introduces it to the server; give it a moment.
    for _ in range(20):
        if "peer is now" in server_log():
            break
        time.sleep(0.5)
    return {"key_created": created, **status()}


def down() -> dict:
    compose("down", "--remove-orphans", timeout=120)
    return status()


# --- the four tests ----------------------------------------------------------------


def result(name: str, passed: bool, summary: str, evidence: dict) -> dict:
    return {"name": name, "passed": passed, "summary": summary, "evidence": evidence}


def check_tunnel() -> dict:
    """Test 1: the client pings the server's tunnel address through the tunnel."""
    out = in_service("vpn-client", "ping", "-c", "3", "-W", "2", TUNNEL_SERVER_IP).stdout
    replies = [
        {"seq": int(seq), "ms": float(ms)}
        for seq, ms in re.findall(r"icmp_seq=(\d+) .*?time=([\d.]+) ms", out)
    ]
    passed = len(replies) == 3
    summary = (
        f"{TUNNEL_SERVER_IP} answered 3 of 3 pings through the tunnel"
        if passed else f"{TUNNEL_SERVER_IP} answered {len(replies)} of 3 pings"
    )
    return result("tunnel", passed, summary, {"target": TUNNEL_SERVER_IP, "replies": replies})


def check_ip_change() -> dict:
    """Test 2: what the website sees without the VPN and through it."""
    url = f"http://{SITE_IP}/"
    direct = in_service("vpn-client", "curl", "-s", "--max-time", "5", "--interface", "eth0", url).stdout.strip()
    via_vpn = in_service("vpn-client", "curl", "-s", "--max-time", "5", url).stdout.strip()
    passed = direct == CLIENT_IP and via_vpn == SERVER_IP
    summary = (
        f"the website sees the server ({SERVER_IP}) instead of the client ({CLIENT_IP})"
        if passed else f"expected {CLIENT_IP} without and {SERVER_IP} with the VPN"
    )
    return result("ip", passed, summary, {
        "direct": direct or None, "via_vpn": via_vpn or None,
        "client_ip": CLIENT_IP, "server_ip": SERVER_IP,
    })


def _packets(tcpdump_text: str) -> list[list[str]]:
    """Split `tcpdump -r` output into packets: a header line plus its dump lines.

    Every packet starts with a timestamp (e.g. `22:45:12.897308 IP ...`); with -A
    the payload lines are not indented, so the timestamp is the only safe marker.
    """
    packets: list[list[str]] = []
    for line in tcpdump_text.splitlines():
        if PACKET_START.match(line):
            packets.append([line])
        elif packets:
            packets[-1].append(line)
    return packets


def check_encryption() -> dict:
    """Test 3: one HTTP request with a secret header, captured inside and outside the tunnel."""
    in_service("vpn-server", "rm", "-f", "/tmp/wire.pcap", "/tmp/tun.pcap")
    compose("exec", "-d", "vpn-server", "timeout", "5", "tcpdump", "-i", "eth0", "-U",
            "-w", "/tmp/wire.pcap", "udp", "port", "51821")
    compose("exec", "-d", "vpn-server", "timeout", "5", "tcpdump", "-i", "tun0", "-U",
            "-w", "/tmp/tun.pcap", "tcp", "port", "80")
    time.sleep(1.5)
    in_service("vpn-client", "curl", "-s", "--max-time", "3", "-H", f"X-Secret: {SECRET}", f"http://{SITE_IP}/")
    time.sleep(4)  # let both captures time out and flush

    tun_text = in_service("vpn-server", "tcpdump", "-r", "/tmp/tun.pcap", "-A").stdout
    wire_text = in_service("vpn-server", "tcpdump", "-r", "/tmp/wire.pcap", "-X").stdout
    wire_ascii = in_service("vpn-server", "tcpdump", "-r", "/tmp/wire.pcap", "-A").stdout
    return judge_encryption(tun_text, wire_text, wire_ascii, port=51821)


def judge_encryption(tun_text: str, wire_text: str, wire_ascii: str, port: int, **labels: str) -> dict:
    """Compare a capture inside the tunnel with one on the wire (shared by both phases).

    tun_text is `tcpdump -A` of the decrypted side, wire_text and wire_ascii are
    `tcpdump -X` and `-A` of the encrypted datagrams on UDP `port`. Extra
    keyword labels are passed to the dashboard as they are.
    """
    tun_packets, wire_packets = _packets(tun_text), _packets(wire_text)

    # The request as the server's OS sees it after decryption.
    request = []
    for pattern in (r"GET / HTTP/1\.1", r"^Host: .*$", r"^X-Secret: .*$", r"^User-Agent: .*$"):
        match = re.search(pattern, tun_text, re.MULTILINE)
        if match:
            request.append(match.group(0).strip())

    # The datagram that carried the request: the largest one sent by the client.
    def length(packet: list[str]) -> int:
        found = re.search(r"length (\d+)", packet[0])
        return int(found.group(1)) if found else 0

    from_client = [p for p in wire_packets if re.search(rf"> \S+\.{port}:", p[0])]
    carrier = max(from_client, key=length, default=None)

    in_tun = SECRET in tun_text
    on_wire = SECRET in wire_ascii
    captured_all = len(wire_packets) >= len(tun_packets) > 0
    passed = in_tun and not on_wire and captured_all
    if passed:
        summary = f"the secret is readable in the tunnel and in none of the {len(wire_packets)} datagrams on the wire"
    elif on_wire:
        summary = "the secret was found on the wire"
    else:
        summary = (f"captures incomplete: {len(tun_packets)} packets in the tunnel, "
                   f"{len(wire_packets)} datagrams on the wire")
    return result("encryption", passed, summary, {
        "secret": SECRET,
        "port": port,
        **labels,
        "tun_request": request,
        "tun_packets": len(tun_packets),
        "wire_packets": len(wire_packets),
        "wire_header": carrier[0] if carrier else None,
        "wire_length": length(carrier) if carrier else None,
        "wire_hex": [line.strip() for line in carrier[1:9]] if carrier else [],
    })


def check_tamper() -> dict:
    """Test 4: forged datagrams sent to the server are dropped; the tunnel survives."""
    before = server_log().count("dropped datagram")
    sent = in_service(
        "vpn-client", "python", "/lab/attack.py", "--server", "vpn-server",
        "--key-file", "/run/secrets/vpn.key", check=True,
    ).stdout.splitlines()
    time.sleep(1)
    drops = [line for line in server_log().splitlines() if "dropped datagram" in line][before:]
    alive = in_service("vpn-client", "ping", "-c", "1", "-W", "2", TUNNEL_SERVER_IP).returncode == 0
    passed = len(drops) == len(sent) == 3 and alive
    summary = (
        "all 3 forged datagrams were dropped and the tunnel still works"
        if passed else f"{len(drops)} of {len(sent)} forged datagrams dropped, tunnel {'up' if alive else 'down'}"
    )
    return result("tamper", passed, summary, {"sent": sent, "drops": drops, "tunnel_alive": alive})


CHECKS = {
    "tunnel": check_tunnel,
    "ip": check_ip_change,
    "encryption": check_encryption,
    "tamper": check_tamper,
}


LOG_SERVICES = ("vpn-server", "vpn-client")


def log_command(service: str) -> list[str]:
    """The command whose output the dashboard streams as the live log."""
    return ["docker", "compose", "logs", "--follow", "--no-log-prefix", "--tail", "200", service]


def run_check(name: str) -> dict:
    """Run one test by name; a docker failure becomes a failed result, not a crash."""
    try:
        return CHECKS[name]()
    except LabError as exc:
        return result(name, False, str(exc), {})


# --- command line ------------------------------------------------------------------


def cli(description: str, start, stop, checks: dict, stop_hint: str) -> int:
    """Start an environment, run every check, print PASS/FAIL, stop it (shared by both phases)."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--keep", action="store_true", help="leave it running afterwards")
    args = parser.parse_args()

    use_color = sys.stdout.isatty()
    mark = {True: "\033[32mPASS\033[0m" if use_color else "PASS",
            False: "\033[31mFAIL\033[0m" if use_color else "FAIL"}
    results = []
    try:
        print("Starting...", flush=True)
        start()
        for name, check in checks.items():
            try:
                outcome = check()
            except LabError as exc:
                outcome = result(name, False, str(exc), {})
            results.append(outcome)
            print(f"{mark[outcome['passed']]} {name}: {outcome['summary']}", flush=True)
    except LabError as exc:
        print(f"{mark[False]} {exc}", file=sys.stderr)
        return 1
    finally:
        if not args.keep:
            try:
                stop()
            except LabError as exc:
                print(f"could not stop: {exc}", file=sys.stderr)
    failures = sum(not r["passed"] for r in results)
    print(f"{mark[failures == 0]} {len(results) - failures} of {len(results)} tests passed")
    if args.keep:
        print(f"Still running. Stop it with: {stop_hint}")
    return 1 if failures else 0


def main() -> int:
    return cli("Start the phase 1 lab and run its four tests.", up, down, CHECKS, "docker compose down")


if __name__ == "__main__":
    sys.exit(main())
