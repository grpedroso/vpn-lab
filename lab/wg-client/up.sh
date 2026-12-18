#!/bin/sh
# Brings up WireGuard by hand: wg-quick wants to set sysctls, which are
# read-only inside a container. Mounts: /etc/wireguard/client.conf, /ssh.
set -eu

conf=/etc/wireguard/client.conf
server=$(sed -n 's/^Endpoint = \(.*\):.*/\1/p' "$conf")
address=$(sed -n 's/^Address = //p' "$conf")
grep -vE '^(Address|DNS) =' "$conf" > /tmp/wg0.conf   # keys wg(8) does not know

ip link add wg0 type wireguard
wg setconf wg0 /tmp/wg0.conf
ip address add "$address" dev wg0
ip link set wg0 mtu 1420 up

# Everything goes through wg0, except the encrypted datagrams themselves (and
# SSH to the VPS), which must still leave through eth0.
ip route add "$server/32" via "$(ip route show default | cut -d' ' -f3)"
ip route replace default dev wg0

# Windows bind mounts show files as mode 777, and ssh refuses such a key.
install -D -m 600 /ssh/vpn-lab /root/.ssh/id_ed25519
cp /ssh/known_hosts /root/.ssh/known_hosts 2>/dev/null || true

ping -c 1 -W 3 10.8.0.1 >/dev/null || true   # the first packet starts the handshake
echo "wg0 up, tunneling everything to $server"
exec sleep infinity
