#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
REPO_ROOT="$( cd "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd )"
cd "$REPO_ROOT"

if [[ -f "$REPO_ROOT/lab.env" ]]; then
  # shellcheck disable=SC1091
  source "$REPO_ROOT/lab.env"
fi

NAMESPACE="${WAZUH_NAMESPACE:-wazuh-v5}"
CONFIGS_DIR="$REPO_ROOT/k8s/configs"

echo "=== Applying ConfigMaps to namespace $NAMESPACE ==="

kubectl -n "$NAMESPACE" create configmap wazuh-indexer-config \
  --from-file="$CONFIGS_DIR/indexer" \
  -o yaml --dry-run=client | kubectl apply -f -

kubectl -n "$NAMESPACE" create configmap wazuh-manager-master-config \
  --from-file="$CONFIGS_DIR/manager" \
  -o yaml --dry-run=client | kubectl apply -f -

kubectl -n "$NAMESPACE" create configmap wazuh-dashboard-config \
  --from-file="$CONFIGS_DIR/dashboard" \
  -o yaml --dry-run=client | kubectl apply -f -

kubectl -n "$NAMESPACE" create configmap wazuh-syslog-relay-config \
  --from-file="$CONFIGS_DIR/syslog-relay" \
  -o yaml --dry-run=client | kubectl apply -f -

echo "=== ConfigMaps applied successfully in namespace $NAMESPACE ==="
