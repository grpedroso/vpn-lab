# VPN Lab

A VPN built from scratch in Python, compared side by side with WireGuard.

> **Educational project.** Our VPN exists to learn and demonstrate the concepts.
> Do not use it to protect real data.

## How it works

Two programs: `client.py` on your machine and `server.py` on the server. Each one
creates a virtual network interface (`tun0`), reads the IP packets the OS sends
to it, encrypts them with ChaCha20-Poly1305 and ships them to the other side
inside UDP datagrams on port **51821**.

```
app (e.g. ping) -> tun0 10.0.0.2 -> client.py --[encrypted UDP]--> server.py -> tun0 10.0.0.1 -> OS / NAT -> website
```

The reply takes exactly the reverse path. Wire format of every datagram:

```
| UDP header (visible) | nonce (12 B) | encrypted IP packet + tag (16 B) |
```

The 16-byte tag authenticates the datagram: if anyone changes a single bit on
the way, or uses a different key, the receiver drops it.

## Roadmap

1. **Our VPN in Docker**: client and server containers on one machine. Proves the tunnel and the encryption work. *(done)*
2. **VPS with WireGuard**: Terraform creates the cloud machine, Ansible installs WireGuard and the firewall.
3. **Our VPN on the VPS**: the same Ansible playbook also deploys `server.py`. Now the public IP really changes.
4. **Comparison**: throughput, latency and CPU usage of both VPNs.

## Phase 1: our VPN in Docker

Requirements: Docker with a Linux engine (Docker Desktop or Rancher Desktop on
Windows/macOS) and Python 3 on the host (standard library only).

### Dashboard

```bash
python lab/dashboard.py      # then open http://127.0.0.1:8080
```

Start and stop the lab, run each check and see the evidence it was judged on:
the ping times, the IP the website saw with and without the VPN, the same
request captured inside the tunnel and on the wire side by side, and every
forged packet next to the line the server logged when it dropped it. A live
log of the server or the client runs beside the checks.

The dashboard listens on 127.0.0.1 only and refuses requests from other web
pages, because its endpoints start and stop containers.

### Command line

```bash
python lab/checks.py         # build, start, run the four checks, tear down
python lab/checks.py --keep  # same, but leave the containers running
scripts/demo.sh              # the same thing, from bash
```

Both the dashboard and the command line run the checks in [lab/checks.py](lab/checks.py).

The demo starts three containers on one Docker network that plays the internet:

```
vpn-client 172.30.0.20 ==== encrypted UDP 51821 ====> vpn-server 172.30.0.10
   tun0 10.0.0.2                                          tun0 10.0.0.1 + NAT
site 172.30.0.100: a fake website that answers with the caller's IP
```

The client sends only `10.0.0.0/24` and the site's address through the tunnel.

### What the demo proves

Output from a real run, trimmed:

**1. The tunnel is up**: the client pings the server's tunnel address.

```
64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.943 ms
3 packets transmitted, 3 received, 0% packet loss
PASS 10.0.0.1 answered through the tunnel
```

**2. The website sees another IP**: the same request, forced out of the normal
interface and then sent through the VPN (the local stand-in for `curl ifconfig.me`).

```
without the VPN (forced out of eth0): website sees 172.30.0.20
with the VPN    (routed into tun0):   website sees 172.30.0.10
PASS the website sees the server (172.30.0.10) instead of the client (172.30.0.20)
```

**3. The traffic is encrypted**: one HTTP request with a secret header, captured
on the server inside the tunnel (`tun0`) and on the wire (`eth0`).

```
-- tun0, inside the tunnel: the request in plain text
GET / HTTP/1.1
Host: 172.30.0.100
X-Secret: my-password-123
-- eth0, on the wire: the same request as the outside world sees it
IP vpn-lab-vpn-client-1.vpn-lab_internet.52796 > a2f06674b46e.51821: UDP, length 183
	0x0010:  ac1e 000a ce3c ca6d 00bf 592b 04a4 99e0  .....<.m..Y+....
	0x0020:  ec79 a06d 0068 4ddd 0e46 d41b cde9 297d  .y.m.hM..F....)}
	0x0030:  22b6 9f27 fb7c 1199 8ccf fad9 9d4b 76d8  "..'.|.......Kv.
PASS the secret header is readable in tun0 but not in any of the 10 datagrams on the wire
```

Anyone on the path only learns that the client talks to the server over UDP.
The datagram is 28 bytes longer than the packet inside it: the nonce plus the tag.

**4. Tampered packets are dropped**: [lab/attack.py](lab/attack.py) sends random
bytes, a datagram sealed with another key, and a real datagram with one bit flipped.

```
WARNING dropped datagram from 172.30.0.20:36119: authentication failed
WARNING dropped datagram from 172.30.0.20:36119: authentication failed
WARNING dropped datagram from 172.30.0.20:36119: authentication failed
PASS all 3 forged datagrams were dropped and the tunnel still works
```

### Exploring by hand

```bash
python ourvpn/keygen.py secrets/vpn.key      # once; checks.py does this if missing
docker compose up -d --build
docker compose logs -f vpn-server            # every packet is logged (--verbose)
docker compose exec vpn-client ping 10.0.0.1
docker compose exec vpn-client curl http://172.30.0.100/
docker compose exec vpn-server tcpdump -i eth0 -X udp port 51821
docker compose down
```

### Known limitations (on purpose)

- **Fixed pre-shared key** read from a file: no handshake, no key rotation, no forward secrecy.
- **No replay protection**: a recorded datagram sent again is accepted, and the server
  even starts answering the attacker (the replies stay encrypted). See
  `test_replayed_datagram_is_accepted_known_limitation` in [tests/test_tunnel.py](tests/test_tunnel.py).
- **Random nonces** instead of counters: fine for a lab, not for heavy long-lived traffic.
- **One client, IPv4 only, user-space Python**: slow next to a kernel implementation.
- **Inside Docker the public IP does not change**: the "friend" lives in your own house.
  That arrives with the VPS in phase 3.

## Repository layout

```
ourvpn/            our VPN (Python) and its Docker image
  crypto.py        packet encryption (ChaCha20-Poly1305)
  keygen.py        generates the pre-shared key
  tun.py           creates and drives the TUN interface (Linux only)
  tunnel.py        forwarding loop shared by client and server
  client.py        client entry point (--route sends extra destinations through the VPN)
  server.py        server entry point (--nat lets clients reach other networks)
  Dockerfile
lab/               the Docker lab: checks, dashboard and helpers
  whoami.py        fake website that answers with the caller's IP
  attack.py        sends forged datagrams the server must reject
  checks.py        the four phase 1 checks (command line and dashboard)
  dashboard.py     local dashboard server (standard library only)
  dashboard/       the dashboard page
scripts/demo.sh    runs lab/checks.py from bash
docker-compose.yml phase 1 topology: client, server and website
tests/             unit tests (pytest)
secrets/           generated keys (git-ignored)
```

## Development

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

Tests that touch a real TUN device are skipped outside Linux. Run the full
suite inside the container, which has the required privileges:

```bash
docker build -t ourvpn ourvpn
docker run --rm --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$PWD:/src:ro" -w /src -e PYTHONDONTWRITEBYTECODE=1 ourvpn \
  sh -c "pip install -q pytest && python -m pytest -p no:cacheprovider"
```

See a bare TUN interface in action: every packet the OS routes to `tun0` is printed.

```bash
docker run --rm -it --cap-add NET_ADMIN --device /dev/net/tun ourvpn \
  sh -c "python tun.py --address 10.0.0.2/24 & sleep 1; ping -c 3 10.0.0.1"
```

## Our VPN vs WireGuard

|                               | Our VPN                    | WireGuard                          |
|-------------------------------|----------------------------|------------------------------------|
| Secret key                    | Fixed, read from a file    | Negotiated per session (handshake) |
| Replayed packet from attacker | Accepted (no replay check) | Rejected                           |
| Clients                       | One                        | Many                               |
| Runs in                       | Python, user space         | Linux kernel                       |
| Speed                         | Low                        | Very high                          |
