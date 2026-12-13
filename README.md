# VPN Lab

A VPN built from scratch in Python, compared side by side with WireGuard.

> **Educational project.** Our VPN exists to learn and demonstrate the concepts.
> Do not use it to protect real data.

## How it works

Two programs: `client.py` on your machine and `server.py` on the server. Each one
creates a virtual network interface (`tun0`), reads the IP packets the OS sends
to it, encrypts them with ChaCha20-Poly1305 and ships them to the other side
inside UDP datagrams on port **51821**.

Wire format of every datagram:

```
| UDP header (visible) | nonce (12 B) | encrypted IP packet + tag (16 B) |
```

## Roadmap

1. **Our VPN in Docker**: client and server containers on one machine. Proves the tunnel and the encryption work. *(in progress)*
2. **VPS with WireGuard**: Terraform creates the cloud machine, Ansible installs WireGuard and the firewall.
3. **Our VPN on the VPS**: the same Ansible playbook also deploys `server.py`. Now the public IP really changes.
4. **Comparison**: throughput, latency and CPU usage of both VPNs.

## Repository layout

```
ourvpn/            our VPN (Python) and its Docker image
  crypto.py        packet encryption (ChaCha20-Poly1305)
  keygen.py        generates the pre-shared key
  tun.py           creates and drives the TUN interface (Linux only)
  tunnel.py        forwarding loop shared by client and server
  client.py        client entry point
  server.py        server entry point (optional NAT)
  Dockerfile
tests/             unit tests (pytest)
secrets/           generated keys (git-ignored)
```

## Development

Requirements: Python 3.12+ and Docker (Docker Desktop / Rancher Desktop with a Linux engine).

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

Generate the shared key used by both client and server:

```bash
python ourvpn/keygen.py secrets/vpn.key
```

Build the image:

```bash
docker build -t ourvpn ourvpn
```

Tests that touch a real TUN device are skipped outside Linux. Run the full
suite inside the container, which has the required privileges:

```bash
docker run --rm --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$PWD:/src:ro" -w /src -e PYTHONDONTWRITEBYTECODE=1 ourvpn \
  sh -c "pip install -q pytest && python -m pytest -p no:cacheprovider"
```

See a TUN interface in action: every packet the OS routes to `tun0` is printed.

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
