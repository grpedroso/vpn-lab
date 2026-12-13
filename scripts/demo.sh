#!/usr/bin/env bash
# Phase 1 demo: start our VPN in Docker and prove, one test at a time, that
#   1. the tunnel is up            (ping 10.0.0.1 through it)
#   2. the website sees another IP (the server's, thanks to NAT)
#   3. the traffic is encrypted    (tcpdump inside vs. outside the tunnel)
#   4. tampered packets are dropped (forged datagrams sent to the server)
#
# Usage: scripts/demo.sh [--keep]
#   --keep  leave the containers running afterwards (stop with: docker compose down)
#
# Works on Linux, macOS and Git Bash on Windows. Exits non-zero if any test fails.

set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash: don't rewrite /paths passed to docker
cd "$(dirname "$0")/.."

SERVER_IP=172.30.0.10
CLIENT_IP=172.30.0.20
SITE_IP=172.30.0.100
SECRET="my-password-123"

KEEP=0
[[ "${1:-}" == "--keep" ]] && KEEP=1
FAILURES=0

title() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
pass()  { printf '\033[32mPASS\033[0m %s\n' "$*"; }
fail()  { printf '\033[31mFAIL\033[0m %s\n' "$*"; FAILURES=$((FAILURES + 1)); }
client() { docker compose exec -T vpn-client "$@"; }
server() { docker compose exec -T vpn-server "$@"; }
server_log() { docker compose logs --no-log-prefix vpn-server 2>&1; }

cleanup() {
  if (( KEEP == 0 )); then
    docker compose down --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# --- setup ---------------------------------------------------------------------

title "Setup: building the image and the shared key"
docker compose build --quiet
if [[ ! -f secrets/vpn.key ]]; then
  # Generate the key inside the image, so the host needs no Python packages.
  docker run --rm --user "$(id -u):$(id -g)" \
    -v "$(pwd -W 2>/dev/null || pwd)/secrets:/out" ourvpn python keygen.py /out/vpn.key
else
  echo "Using existing secrets/vpn.key"
fi

title "Setup: starting vpn-server, vpn-client and the fake website"
docker compose up -d --force-recreate --wait
for _ in $(seq 1 20); do  # the client's first keepalive introduces it to the server
  server_log | grep -q "peer is now" && break
  sleep 0.5
done
server_log | grep "peer is now" || echo "(server has not heard from the client yet)"

# --- test 1 --------------------------------------------------------------------

title "Test 1: is the tunnel up? (client pings the server's tunnel address)"
if client ping -c 3 -W 2 10.0.0.1; then
  pass "10.0.0.1 answered through the tunnel"
else
  fail "no answer from 10.0.0.1"
fi

# --- test 2 --------------------------------------------------------------------

title "Test 2: did the IP change? (what the website sees)"
direct=$(client curl -s --max-time 5 --interface eth0 "http://$SITE_IP/" || true)
via_vpn=$(client curl -s --max-time 5 "http://$SITE_IP/" || true)
echo "without the VPN (forced out of eth0): website sees ${direct:-nothing}"
echo "with the VPN    (routed into tun0):   website sees ${via_vpn:-nothing}"
if [[ "$direct" == "$CLIENT_IP" && "$via_vpn" == "$SERVER_IP" ]]; then
  pass "the website sees the server ($SERVER_IP) instead of the client ($CLIENT_IP)"
else
  fail "expected $CLIENT_IP without and $SERVER_IP with the VPN"
fi

# --- test 3 --------------------------------------------------------------------

title "Test 3: is the traffic encrypted? (tcpdump on the server)"
# Capture the same HTTP request twice on the server: on eth0 (what anyone on the
# path sees) and on tun0 (the original packet after decryption).
docker compose exec -d vpn-server timeout 5 tcpdump -i eth0 -U -w /tmp/wire.pcap udp port 51821
docker compose exec -d vpn-server timeout 5 tcpdump -i tun0 -U -w /tmp/tun.pcap tcp port 80
sleep 1.5
client curl -s --max-time 3 -H "X-Secret: $SECRET" "http://$SITE_IP/" >/dev/null || true
sleep 4  # let both captures time out and flush

echo "-- tun0, inside the tunnel: the request in plain text"
server sh -c 'tcpdump -r /tmp/tun.pcap -A 2>/dev/null | grep -a -o -E "GET / HTTP/1.1|^Host: .*|^X-Secret: .*" | awk "!seen[\$0]++"' || true
echo "-- eth0, on the wire: the same request as the outside world sees it"
server sh -c 'tcpdump -r /tmp/wire.pcap -X 2>/dev/null | awk "/length/ {n++} n==4" | head -8' || true

wire_packets=$(server sh -c 'tcpdump -r /tmp/wire.pcap 2>/dev/null | wc -l')
if server sh -c "tcpdump -r /tmp/tun.pcap -A 2>/dev/null | grep -qa '$SECRET'" \
  && ! server sh -c "tcpdump -r /tmp/wire.pcap -A 2>/dev/null | grep -qa '$SECRET'" \
  && (( wire_packets > 0 )); then
  pass "the secret header is readable in tun0 but not in any of the $wire_packets datagrams on the wire"
else
  fail "expected the secret in tun0 only (datagrams captured on the wire: $wire_packets)"
fi

# --- test 4 --------------------------------------------------------------------

title "Test 4: are tampered packets rejected? (forged datagrams sent to the server)"
before=$(server_log | grep -c "dropped datagram" || true)
client python /lab/attack.py --server vpn-server --key-file /run/secrets/vpn.key
sleep 1
server_log | grep "dropped datagram" | tail -3
dropped=$(( $(server_log | grep -c "dropped datagram" || true) - before ))
if (( dropped == 3 )) && client ping -c 1 -W 2 10.0.0.1 >/dev/null; then
  pass "all 3 forged datagrams were dropped and the tunnel still works"
else
  fail "expected 3 dropped datagrams and a working tunnel (dropped: $dropped)"
fi

# --- summary -------------------------------------------------------------------

title "Summary"
if (( FAILURES == 0 )); then
  pass "all tests passed"
else
  fail "$FAILURES test(s) failed"
fi
if (( KEEP == 1 )); then
  echo "Containers are still running. Try: docker compose logs -f vpn-server"
  echo "Stop them with: docker compose down"
fi
exit $(( FAILURES > 0 ))
