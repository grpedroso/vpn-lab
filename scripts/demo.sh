#!/usr/bin/env bash
# Phase 1 demo: start our VPN in Docker and run the four checks
# (tunnel up, IP change, encryption, tamper). The checks live in lab/checks.py,
# shared with the dashboard (python lab/dashboard.py).
#
# Usage: scripts/demo.sh [--keep]
#   --keep  leave the containers running afterwards (stop with: docker compose down)

set -euo pipefail
cd "$(dirname "$0")/.."

# The first Python that really runs (on Windows, `python3` may be a Store stub).
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null && "$candidate" -c "import sys" 2>/dev/null; then
    exec "$candidate" lab/checks.py "$@"
  fi
done
echo "error: Python 3 is required to run the checks" >&2
exit 1
