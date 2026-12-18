"""Phase 2 checks: WireGuard on the VPS, seen from a client container on this machine.

    python lab/checks_phase2.py          # start the client, run every test, stop the client
    python lab/checks_phase2.py --keep   # same, but leave the client running

The VPS is created by scripts/terraform.sh and set up by scripts/ansible.sh;
nothing here creates or deletes cloud resources. These checks start a local
WireGuard client container (vpn-lab-wg) and look at both ends: the client
directly, the VPS over SSH from inside that container. Results have the same
shape as the phase 1 ones, so the dashboard draws both.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time

from checks import ROOT, SECRET, LabError, cli, judge_encryption, result, run

STATE_FILE = ROOT / "infra" / "terraform" / "terraform.tfstate"
WG_CONF = ROOT / "secrets" / "wireguard" / "client.conf"
SSH_DIR = ROOT / "secrets" / "ssh"
CLIENT = "vpn-lab-wg"  # container and image name
TUNNEL_SERVER_IP = "10.8.0.1"
PORT = 51820


# --- helpers -----------------------------------------------------------------------


def vps_ip() -> str | None:
    """The VPS address from Terraform's state, or None if there is no VPS."""
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))["outputs"]["public_ip"]["value"]
    except (OSError, KeyError, ValueError):
        return None


def in_client(*command: str, timeout: float = 30, check: bool = False):
    return run("docker", "exec", CLIENT, *command, timeout=timeout, check=check)


def ssh_command(command: str) -> list[str]:
    """Run a shell command on the VPS, over SSH from the client container."""
    return ["docker", "exec", CLIENT, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=accept-new", f"ubuntu@{vps_ip()}", command]


def on_vps(command: str, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    return run(*ssh_command(command), timeout=timeout, check=False)


def handshake_age() -> int | None:
    """Seconds since the last WireGuard handshake, or None if there was none."""
    out = in_client("sh", "-c", 't=$(wg show wg0 latest-handshakes | cut -f2); '
                                '[ "${t:-0}" -gt 0 ] && echo $(( $(date +%s) - t ))').stdout.strip()
    return int(out) if out.isdigit() else None


# --- environment -------------------------------------------------------------------


def status() -> dict:
    try:
        inspect = run("docker", "inspect", "-f", "{{.State.Status}}", CLIENT, timeout=20, check=False)
    except LabError as exc:
        return {"docker": False, "error": str(exc), "services": {}}
    if inspect.returncode != 0 and "No such" not in inspect.stderr:
        return {"docker": False, "error": inspect.stderr.strip() or "docker did not answer", "services": {}}
    ip = vps_ip()
    services = {
        "vps": "running" if ip else "not created",
        "wireguard-client": inspect.stdout.strip() if inspect.returncode == 0 else "not created",
    }
    return {
        "docker": True,
        "running": all(state == "running" for state in services.values()),
        "services": services,
        "labels": {"vps": f"VPS {ip}" if ip else "no VPS"},
    }


def up() -> dict:
    """Build the client image and connect it to the VPS."""
    if not vps_ip():
        raise LabError("there is no VPS: run scripts/terraform.sh apply, then scripts/ansible.sh")
    if not WG_CONF.exists():
        raise LabError("secrets/wireguard/client.conf is missing: run scripts/ansible.sh")
    run("docker", "build", "-q", "-t", CLIENT, str(ROOT / "lab" / "wg-client"), timeout=600)
    run("docker", "rm", "-f", CLIENT, check=False)
    run("docker", "run", "-d", "--name", CLIENT, "--cap-add", "NET_ADMIN",
        "--dns", "1.1.1.1",  # DNS through the tunnel too, as the phone app does
        "-v", f"{WG_CONF}:/etc/wireguard/client.conf:ro", "-v", f"{SSH_DIR}:/ssh:ro",
        CLIENT, timeout=60)
    for _ in range(20):
        if handshake_age() is not None:
            break
        time.sleep(0.5)
    return status()


def down() -> dict:
    run("docker", "rm", "-f", CLIENT, check=False)
    return status()


# --- the three tests ---------------------------------------------------------------


def check_tunnel() -> dict:
    """Test 1: a fresh handshake, and the VPS's tunnel address answers pings."""
    out = in_client("ping", "-c", "3", "-W", "3", TUNNEL_SERVER_IP).stdout
    replies = [{"seq": int(seq), "ms": float(ms)} for seq, ms in re.findall(r"seq=(\d+) .*?time=([\d.]+) ms", out)]
    age = handshake_age()
    passed = len(replies) == 3 and age is not None and age < 180  # WireGuard re-handshakes every 2 minutes
    summary = (
        f"handshake {age} s ago and {TUNNEL_SERVER_IP} answered 3 of 3 pings"
        if passed else f"handshake: {'none' if age is None else f'{age} s ago'}, {len(replies)} of 3 pings answered"
    )
    return result("tunnel", passed, summary, {"target": TUNNEL_SERVER_IP, "replies": replies, "handshake_age": age})


def check_ip_change() -> dict:
    """Test 2: the address a public website sees, around the VPN and through it."""
    ip = vps_ip()
    direct = run("docker", "run", "--rm", "--entrypoint", "curl", CLIENT,
                 "-4s", "--max-time", "10", "ifconfig.me", timeout=60, check=False).stdout.strip()
    via_vpn = in_client("curl", "-4s", "--max-time", "10", "ifconfig.me").stdout.strip()
    passed = bool(direct) and via_vpn == ip and direct != ip
    summary = (
        f"ifconfig.me sees the VPS ({ip}) instead of this machine ({direct})"
        if passed else f"expected {ip} through the VPN, got {via_vpn or 'no answer'}"
    )
    return result("ip", passed, summary, {
        "direct": direct or None, "via_vpn": via_vpn or None,
        "client_ip": direct, "server_ip": ip,
        "labels": ["Around the VPN, from this machine", "Through WireGuard, into wg0"],
        "names": ["you", "the VPS"],
    })


def check_encryption() -> dict:
    """Test 3: one request with a secret header, captured on the VPS inside wg0 and on the wire."""
    if on_vps("true").returncode != 0:
        raise LabError("cannot SSH to the VPS. If your public IP changed, put the new one in "
                       "infra/terraform/terraform.tfvars and run scripts/terraform.sh apply")
    capture =subprocess.Popen(ssh_command(
        "sudo rm -f /tmp/wire.pcap /tmp/tun.pcap; "
        f"sudo timeout 8 tcpdump -i any -U -w /tmp/wire.pcap udp port {PORT} 2>/dev/null & "
        "sudo timeout 8 tcpdump -i wg0 -U -w /tmp/tun.pcap tcp port 80 2>/dev/null & wait"),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(3)  # SSH login and both tcpdumps starting
        in_client("curl", "-s", "--max-time", "4", "-H", f"X-Secret: {SECRET}", "http://ifconfig.me/")
        capture.wait(timeout=30)
    finally:
        capture.kill()

    read = lambda flag, file: on_vps(f"sudo tcpdump -n -r /tmp/{file}.pcap {flag} 2>/dev/null").stdout
    return judge_encryption(
        read("-A", "tun"), read("-X", "wire"), read("-A", "wire"), port=PORT,
        inside="wg0 on the VPS, after WireGuard decrypted it",
        outside="the VPS network card, as anyone on the path sees it",
    )


CHECKS = {
    "tunnel": check_tunnel,
    "ip": check_ip_change,
    "encryption": check_encryption,
}

LOG_SERVICES = ("vps", "wireguard-client")


def log_command(service: str) -> list[str]:
    """Live packets: encrypted on the VPS's wire, or plain inside the client's wg0."""
    # shortcut: when the browser leaves, the docker CLI is killed but tcpdump runs
    # on until its timeout; fine for one person watching, bounded at 2 minutes.
    if service == "vps":
        return ssh_command(f"sudo timeout 120 tcpdump -l -n -i any udp port {PORT} 2>/dev/null")
    return ["docker", "exec", CLIENT, "timeout", "120", "tcpdump", "-l", "-n", "-i", "wg0"]


def run_check(name: str) -> dict:
    try:
        return CHECKS[name]()
    except LabError as exc:
        return result(name, False, str(exc), {})


if __name__ == "__main__":
    sys.exit(cli("Connect a WireGuard client to the VPS and run the phase 2 tests.",
                 up, down, CHECKS, f"docker rm -f {CLIENT}"))
