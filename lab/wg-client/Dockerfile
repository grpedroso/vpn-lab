# A WireGuard client for the phase 2 checks: tunnels this container's traffic
# through the VPS, and can SSH to the VPS to look at the other side.
FROM alpine:3.20

RUN apk add --no-cache wireguard-tools-wg iproute2 curl tcpdump openssh-client

COPY up.sh /up.sh
ENTRYPOINT ["sh", "/up.sh"]
