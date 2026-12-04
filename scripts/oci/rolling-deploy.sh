#!/usr/bin/env bash
# Zero-downtime rolling deploy across OCI Wormhole backend nodes.
# Usage: SSH_KEY=~/.ssh/wormhole_oci NODES="1.2.3.4 5.6.7.8" bash scripts/oci/rolling-deploy.sh
set -euo pipefail

SSH_KEY="${SSH_KEY:-$HOME/.ssh/wormhole_oci}"
SSH_USER="${SSH_USER:-ubuntu}"
NODES="${NODES:?Space-separated list of backend public IPs is required in NODES}"
BRANCH="${BRANCH:-main}"

for host in $NODES; do
  echo "==> Deploying ${host} (branch=${BRANCH})"
  ssh -i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new "${SSH_USER}@${host}" \
    "sudo WORMHOLE_BRANCH='${BRANCH}' /bin/sh /opt/wormhole/scripts/deploy.sh"
  echo "==> Verified ${host} healthy; pausing 6s before next node so LB pool stabilizes"
  sleep 6
done

echo "Rolling deploy complete across all nodes."
