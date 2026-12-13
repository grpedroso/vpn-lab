FROM python:3.12-slim

# Networking tools used to configure the TUN device and to demo/debug the tunnel:
#   iproute2      -> `ip addr`, `ip link`, `ip route`
#   iputils-ping  -> `ping` through the tunnel
#   tcpdump       -> show that traffic on the wire is encrypted
#   iptables      -> NAT (MASQUERADE) on the server side
#   curl          -> check the public IP (`curl ifconfig.me`)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping tcpdump iptables curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./

# Unbuffered output so logs show up immediately in `docker compose logs`.
ENV PYTHONUNBUFFERED=1

# The command (client.py or server.py) is chosen per service in docker-compose.yml.
CMD ["python", "--version"]
