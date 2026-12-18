#!/usr/bin/env bash
# Runs Terraform from its official image, so nothing is installed on the host.
#   aws login --profile vpn-lab --region us-east-2    # once every 12 hours
#   scripts/terraform.sh init | plan | apply | destroy | output
set -euo pipefail

cd "$(dirname "$0")/.."
root=$(pwd -W 2>/dev/null || pwd)   # Windows path under Git Bash
tty=""; [ -t 0 ] && tty="-t"        # apply/destroy ask for "yes" when run by hand

# Hand the container the short-lived keys of the lab profile, never a work profile.
# AWS_PROFILE and any keys already in the shell are ignored on purpose: they may be work ones.
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
profile=${VPN_LAB_AWS_PROFILE:-vpn-lab}
if creds=$(aws configure export-credentials --profile "$profile" --format env 2>/dev/null); then
  eval "$(tr -d '\r' <<<"$creds")"
else
  echo "no credentials for profile '$profile': run aws login --profile $profile (init and validate still work)" >&2
fi

MSYS_NO_PATHCONV=1 exec docker run --rm -i $tty \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$root:/work" -w /work/infra/terraform \
  hashicorp/terraform:1.10.5 "$@"
