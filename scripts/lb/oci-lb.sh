#!/usr/bin/env bash
# Creates an Oracle Always Free flexible load balancer (10 Mbps) in front of Wormhole backends.
# Usage: scripts/lb/oci-lb.sh <compartment-ocid> <public-subnet-ocid> <backend-ip> [<backend-ip>...]
# Set SHARED_DB=1 when every backend uses the same hosted PostgreSQL: all backends are then active with
# ROUND_ROBIN by default because the ledger, sessions, balances, and cookie jar are all shared (set
# LB_POLICY=IP_HASH if you prefer sticky affinity for local per-session in-flight/RPM caps). Otherwise
# the first backend is active and the rest are "backup", because each host owns a private SQLite ledger.
# Configure --trust-proxy <vcn-subnet-cidr> on each backend so OCI LB forwarded headers are honored.
# Health check: GET /status must return 200.
set -euo pipefail
C=$1; SUBNET=$2; shift 2
FIRST=$1
POLICY=${LB_POLICY:-ROUND_ROBIN}
BACKENDS=$(python3 - "$@" <<'P'
import json, os, sys
shared = os.environ.get('SHARED_DB') == '1'
print(json.dumps([{"ipAddress": ip, "port": 8080, "weight": 1, "backup": (i > 0 and not shared)} for i, ip in enumerate(sys.argv[1:])]))
P
)
LB=$(oci lb load-balancer create -c "$C" --display-name wormhole-lb --shape-name flexible \
  --shape-details '{"minimumBandwidthInMbps":10,"maximumBandwidthInMbps":10}' \
  --subnet-ids "[\"$SUBNET\"]" --is-private false \
  --backend-sets "{\"wormhole\":{\"policy\":\"$POLICY\",\"healthChecker\":{\"protocol\":\"HTTP\",\"port\":8080,\"urlPath\":\"/status\",\"returnCode\":200,\"intervalInMillis\":5000,\"timeoutInMillis\":2000,\"retries\":2},\"backends\":$BACKENDS}}" \
  --listeners '{"http":{"defaultBackendSetName":"wormhole","port":80,"protocol":"HTTP"}}' \
  --wait-for-state SUCCEEDED --query 'data.id' --raw-output)
oci lb load-balancer get --load-balancer-id "$LB" --query 'data."ip-addresses"[0]."ip-address"' --raw-output
