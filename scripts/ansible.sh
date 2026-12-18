#!/usr/bin/env bash
# Runs Ansible from a small local image against the VPS that Terraform created,
# so nothing is installed on the host.
#   scripts/ansible.sh             # extra arguments go to ansible-playbook, e.g. --check
set -euo pipefail

cd "$(dirname "$0")/.."
root=$(pwd -W 2>/dev/null || pwd)   # Windows path under Git Bash
ip=$(bash scripts/terraform.sh output -raw public_ip 2>/dev/null | tr -d '\r')
[ -n "$ip" ] || { echo "no VPS found: run scripts/terraform.sh apply first" >&2; exit 1; }

docker build -q -t vpn-lab-ansible infra/ansible >/dev/null
mkdir -p secrets/wireguard

# Windows bind mounts show every file as mode 777, and ssh refuses such a key: copy it first.
MSYS_NO_PATHCONV=1 exec docker run --rm -i \
  -v "$root:/work" -w /work/infra/ansible \
  vpn-lab-ansible sh -c '
    install -D -m 600 /work/secrets/ssh/vpn-lab /root/.ssh/id_ed25519
    exec ansible-playbook -i "$0," wireguard.yml "$@"' "$ip" "$@"
