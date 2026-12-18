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
2. **VPS with WireGuard**: Terraform creates the cloud machine, Ansible installs WireGuard and the firewall. *(done)*
3. **Our VPN on the VPS**: the same Ansible playbook also deploys `server.py`. Now the public IP really changes.
4. **Comparison**: throughput, latency and CPU usage of both VPNs.

## Phase 1: our VPN in Docker

Requirements: Docker with a Linux engine (Docker Desktop or Rancher Desktop on
Windows/macOS) and Python 3 on the host (standard library only).

### Dashboard

```bash
python lab/dashboard.py      # then open http://127.0.0.1:8080 (phase 2: /phase2.html)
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

## Phase 2: WireGuard on a VPS

The reference VPN on a real cloud machine: an AWS VM in Ohio (`us-east-2`),
created by Terraform and set up by Ansible. Both run in containers, so the host
needs only Docker and the AWS CLI.

```
this machine ========== WireGuard, UDP 51820 ====> VPS (wg0 10.8.0.1 + NAT) ----> internet
                                                         websites see the VPS address
```

### Set it up

```bash
aws login --profile vpn-lab --region us-east-2   # a personal account; lasts 12 hours
ssh-keygen -t ed25519 -N "" -C vpn-lab -f secrets/ssh/vpn-lab   # once
cp infra/terraform/terraform.tfvars.example infra/terraform/terraform.tfvars
#   then set admin_cidr to your public IP: curl -4 ifconfig.me

scripts/terraform.sh init
scripts/terraform.sh plan      # review: 3 to add (VM, firewall, SSH key)
scripts/terraform.sh apply
scripts/ansible.sh             # WireGuard, forwarding, NAT; writes secrets/wireguard/
```

- **Terraform** ([infra/terraform/](infra/terraform/)) uses the account's default VPC
  and creates one Ubuntu 24.04 `t3.micro`, its SSH key and a security group: SSH
  from `admin_cidr` only, UDP 51820 (WireGuard) and 51821 (our VPN, phase 3) from
  anywhere. [scripts/terraform.sh](scripts/terraform.sh) always uses the `vpn-lab`
  profile and ignores AWS keys already in the shell, so a work account is never used
  by mistake.
- **Ansible** ([infra/ansible/wireguard.yml](infra/ansible/wireguard.yml)) installs
  WireGuard, turns on forwarding and NAT, generates the keys on the VPS once (the
  server key never leaves it) and writes `secrets/wireguard/client.conf` plus
  `client.png`, a QR code for the WireGuard phone app. Safe to run again.

The client config sends **all** traffic through the VPS. Use it on a phone; on a
work laptop it would fight the company's own network rules.

`scripts/terraform.sh destroy` removes everything; `apply` and `ansible.sh`
bring it back in about two minutes (with a new IP and new keys).

### Check it

```bash
python lab/checks_phase2.py         # start a WireGuard client container, run three checks, stop it
python lab/checks_phase2.py --keep  # same, but leave the client connected
```

or open the dashboard's phase 2 page. The client container
([lab/wg-client/](lab/wg-client/)) brings the tunnel up by hand (`wg-quick` needs
sysctls that are read-only in a container) and reaches the VPS over SSH to look at
the other end. From a real run:

```
PASS tunnel: handshake 3 s ago and 10.8.0.1 answered 3 of 3 pings
PASS ip: ifconfig.me sees the VPS (13.58.30.182) instead of this machine (203.0.113.7, redacted)
PASS encryption: the secret is readable in the tunnel and in none of the 14 datagrams on the wire
```

The round trip to Ohio is about 150 ms. The AWS account was created in the new
"projects" experience, which allows only one region; São Paulo was refused.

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
  checks_phase2.py the three phase 2 checks, against the VPS
  wg-client/       WireGuard client container used by the phase 2 checks
  dashboard.py     local dashboard server (standard library only)
  dashboard/       the dashboard pages, one per phase
infra/terraform/   phase 2 cloud machine (AWS)
infra/ansible/     phase 2 WireGuard setup, plus the image Ansible runs in
scripts/demo.sh    runs lab/checks.py from bash
scripts/terraform.sh, scripts/ansible.sh   run both tools in Docker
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
