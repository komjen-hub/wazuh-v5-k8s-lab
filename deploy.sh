#!/usr/bin/env bash
set -euo pipefail

# ============================================================================
# Wazuh 5.0 SIEM Kubernetes Stack — Single-Command Lifecycle Orchestrator
#
# Deploys the complete stack end-to-end in dependency order:
#   Namespace -> PKI Certs & Secrets -> ConfigMaps -> Wazuh Indexer (OpenSearch 3.6)
#   -> Wazuh Manager 5.0 -> Wazuh Dashboard -> Auto-Minted Relay Token
#   -> Zero-Disk Syslog Relay (Vector + Wazuh Agent 5.0)
#   -> GitOps RBAC -> Lab 1 (SIEM-as-Code) -> Lab 2 (Health Sentinel CronJob)
#
# Usage:
#   ./deploy.sh up [--core] [--show-passwords]
#   ./deploy.sh status
#   ./deploy.sh verify
#   ./deploy.sh mint-token [ADDRESS] [PORT] [DESCRIPTION]
#   ./deploy.sh down [--purge] [--yes]
# ============================================================================

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
cd "$DIR"

if [[ -f "$DIR/lab.env" ]]; then
  # shellcheck disable=SC1091
  source "$DIR/lab.env"
fi

NAMESPACE="${WAZUH_NAMESPACE:-wazuh-v5}"
WAIT_TIMEOUT="${WAIT_TIMEOUT:-900s}"
ENABLE_SIEM_AS_CODE="${ENABLE_SIEM_AS_CODE:-true}"
ENABLE_SENTINEL="${ENABLE_SENTINEL:-true}"
ENABLE_GITOPS_RBAC="${ENABLE_GITOPS_RBAC:-true}"

# Track ephemeral port-forward PIDs for automatic cleanup on exit
PF_PIDS=()
cleanup() {
  for pid in "${PF_PIDS[@]:-}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
}
trap cleanup EXIT

log()  { printf '\033[1;34m[wazuh-v5]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[OK]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; }

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "Missing required command: $1"
    exit 1
  fi
}

preflight() {
  require_cmd kubectl
  require_cmd openssl
  require_cmd curl
  require_cmd python3
  if ! kubectl cluster-info >/dev/null 2>&1; then
    err "Cannot reach Kubernetes cluster via current kubectl context."
    exit 1
  fi
  ok "Preflight passed (context: $(kubectl config current-context 2>/dev/null || echo 'default'))"
}

read_secret_val() {
  local file="$1" key="$2"
  if [[ -f "$file" ]]; then
    grep "^${key}=" "$file" | head -n 1 | cut -d= -f2- || true
  fi
}

get_node_ip() {
  if [[ -n "${WAZUH_NODE_IP:-}" ]]; then
    printf '%s' "$WAZUH_NODE_IP"
  else
    kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' 2>/dev/null || printf '127.0.0.1'
  fi
}

# Mint an enrollment token directly from inside wazuh-manager-master-0 (works both on-node and remotely)
mint_enrollment_token() {
  local target_addr="$1"
  local target_port="$2"
  local desc="$3"

  local api_pass
  api_pass="$(kubectl -n "$NAMESPACE" get secret wazuh-api-cred -o jsonpath='{.data.api_password}' | base64 -d)"

  local jwt
  jwt="$(kubectl -n "$NAMESPACE" exec wazuh-manager-master-0 -c wazuh-manager -- \
    curl -sS --cacert /etc/wazuh-manager/certs/root-ca.pem \
    -u "wazuh:${api_pass}" \
    -X POST "https://localhost:55000/security/user/authenticate?raw=true")"

  if [[ -z "$jwt" ]]; then
    err "Failed to authenticate to Wazuh Manager API (port 55000)."
    return 1
  fi

  local payload resp token
  payload="$(python3 -c 'import json,sys; print(json.dumps({"address":sys.argv[1],"port":int(sys.argv[2]),"ttl":"365d","max_uses":0,"description":sys.argv[3]}))' \
    "$target_addr" "$target_port" "$desc")"

  resp="$(kubectl -n "$NAMESPACE" exec wazuh-manager-master-0 -c wazuh-manager -- \
    curl -sS --cacert /etc/wazuh-manager/certs/root-ca.pem \
    -X POST "https://localhost:55000/agents/enrollment-tokens" \
    -H "Authorization: Bearer ${jwt}" \
    -H "Content-Type: application/json" \
    -d "$payload")"

  token="$(printf '%s' "$resp" | python3 -c '
import json, sys
d = json.load(sys.stdin)
tok = (
    d.get("data", {}).get("token")
    or (d.get("data", {}).get("affected_items") or [{}])[0].get("token")
    or d.get("token")
    or ""
)
print(tok)
' 2>/dev/null || true)"

  if [[ -z "$token" ]]; then
    err "Failed to extract enrollment token from Manager API response:"
    echo "$resp" >&2
    return 1
  fi
  printf '%s' "$token"
}

# Run reconciler using ClusterIP when routable, or automatic ephemeral kubectl port-forward when remote
run_reconciler() {
  local mode="$1" # --apply or --dry-run
  local idx_ip dash_ip idx_url dash_url admin_pass

  admin_pass="$(kubectl -n "$NAMESPACE" get secret indexer-cred -o jsonpath='{.data.password}' | base64 -d)"
  idx_ip="$(kubectl -n "$NAMESPACE" get svc wazuh-indexer -o jsonpath='{.spec.clusterIP}')"
  dash_ip="$(kubectl -n "$NAMESPACE" get svc wazuh-dashboard -o jsonpath='{.spec.clusterIP}')"

  if python3 -c "import socket,sys; s=socket.create_connection((sys.argv[1], 9200), timeout=2); s.close()" "$idx_ip" 2>/dev/null; then
    idx_url="https://${idx_ip}:9200"
    dash_url="https://${dash_ip}:5601"
  else
    log "ClusterIPs not directly routable from this host; starting ephemeral kubectl port-forwards..."
    kubectl -n "$NAMESPACE" port-forward svc/wazuh-indexer 19200:9200 >/dev/null 2>&1 &
    PF_PIDS+=($!)
    kubectl -n "$NAMESPACE" port-forward svc/wazuh-dashboard 15601:5601 >/dev/null 2>&1 &
    PF_PIDS+=($!)
    sleep 3
    idx_url="https://127.0.0.1:19200"
    dash_url="https://127.0.0.1:15601"
  fi

  INDEXER_URL="$idx_url" \
  DASHBOARD_URL="$dash_url" \
  WAZUH_INDEXER_ADMIN_PASSWORD="$admin_pass" \
    python3 "$DIR/siem-as-code/reconcile.py" "$mode"
}

cmd_up() {
  local core_only=false
  local show_pw=false

  for arg in "$@"; do
    case "$arg" in
      --core) core_only=true ;;
      --show-passwords) show_pw=true ;;
      *) err "Unknown option for up: $arg"; exit 1 ;;
    esac
  done

  preflight

  log "Step 1/9 — Applying namespace (${NAMESPACE})..."
  kubectl apply -f "$DIR/k8s/00-namespace.yaml"

  log "Step 2/9 — Bootstrapping PKI certificates and Kubernetes Secrets..."
  chmod +x "$DIR/k8s/scripts/update-secrets.sh" "$DIR/k8s/scripts/update-configmap.sh"
  if [[ "$show_pw" == "true" ]]; then
    "$DIR/k8s/scripts/update-secrets.sh" --show-passwords
  else
    "$DIR/k8s/scripts/update-secrets.sh"
  fi

  log "Step 3/9 — Applying ConfigMaps..."
  "$DIR/k8s/scripts/update-configmap.sh"

  log "Step 4/9 — Deploying Wazuh Indexer (OpenSearch 3.6) and waiting for Ready..."
  kubectl apply -f "$DIR/k8s/wazuh-indexer-svc.yaml" -f "$DIR/k8s/wazuh-indexer.yaml"
  kubectl -n "$NAMESPACE" wait --for=condition=Ready pod/wazuh-indexer-0 --timeout="$WAIT_TIMEOUT"
  ok "Wazuh Indexer is Ready."

  log "Step 5/9 — Deploying Wazuh Manager 5.0 and waiting for Ready..."
  kubectl apply -f "$DIR/k8s/wazuh-svc.yaml" -f "$DIR/k8s/wazuh-master.yaml"
  kubectl -n "$NAMESPACE" wait --for=condition=Ready pod/wazuh-manager-master-0 --timeout="$WAIT_TIMEOUT"
  ok "Wazuh Manager Master is Ready."

  log "Step 6/9 — Deploying Wazuh Dashboard and waiting for Available..."
  kubectl apply -f "$DIR/k8s/wazuh-dashboard-svc.yaml" -f "$DIR/k8s/wazuh-dashboard.yaml"
  kubectl -n "$NAMESPACE" wait --for=condition=Available deployment/wazuh-dashboard --timeout="$WAIT_TIMEOUT"
  ok "Wazuh Dashboard is Available."

  log "Step 7/9 — Ensuring internal Syslog Relay enrollment token & deploying Zero-Disk Relay..."
  if ! kubectl -n "$NAMESPACE" get secret wazuh-syslog-relay-token >/dev/null 2>&1; then
    local relay_token
    log "  Minting internal enrollment token (wazuh-manager:1517)..."
    relay_token="$(mint_enrollment_token "wazuh-manager" 1517 "wazuh-syslog-relay-internal")"
    kubectl -n "$NAMESPACE" create secret generic wazuh-syslog-relay-token \
      --from-literal=WAZUH_ENROLLMENT_TOKEN="$relay_token" \
      -o yaml --dry-run=client | kubectl apply -f -
    ok "  Created Secret/wazuh-syslog-relay-token."
  else
    ok "  Reusing existing Secret/wazuh-syslog-relay-token."
  fi
  kubectl apply -f "$DIR/k8s/wazuh-syslog-relay-svc.yaml" -f "$DIR/k8s/wazuh-syslog-relay.yaml"
  kubectl -n "$NAMESPACE" rollout status deployment/wazuh-syslog-relay --timeout=180s
  ok "Zero-Disk Syslog Relay (Vector + Wazuh Agent 5.0) is Ready."

  if [[ "$core_only" == "false" && "$ENABLE_GITOPS_RBAC" == "true" ]]; then
    log "Step 8a/9 — Applying GitOps Least-Privilege RBAC..."
    kubectl apply -f "$DIR/k8s/rbac-gitops.yaml"
    ok "GitOps RBAC applied."
  fi

  if [[ "$core_only" == "false" && "$ENABLE_SIEM_AS_CODE" == "true" ]]; then
    log "Step 8b/9 — Reconciling SIEM-as-Code (Pipelines, ISM, RBAC, Index Patterns, Integrations)..."
    run_reconciler --apply
    ok "SIEM-as-Code converged."
  else
    log "Step 8b/9 — Skipping SIEM-as-Code (--core or ENABLE_SIEM_AS_CODE=false)."
  fi

  if [[ "$core_only" == "false" && "$ENABLE_SENTINEL" == "true" ]]; then
    log "Step 9/9 — Deploying Wazuh Health Sentinel CronJob..."
    kubectl -n "$NAMESPACE" create configmap wazuh-health-sentinel-script \
      --from-file=sentinel.py="$DIR/health-sentinel/sentinel.py" \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl apply -f "$DIR/health-sentinel/cronjob.yaml"
    ok "Wazuh Health Sentinel CronJob deployed."
  else
    log "Step 9/9 — Skipping Health Sentinel (--core or ENABLE_SENTINEL=false)."
  fi

  local node_ip
  node_ip="$(get_node_ip)"

  echo ""
  echo "========================================================================"
  echo " Wazuh 5.0 SIEM Cluster Deployment Complete! (namespace: ${NAMESPACE})"
  echo "========================================================================"
  echo "  Wazuh Dashboard    : https://${node_ip}:32601  (user: admin)"
  echo "  Agent 5.x HTTPS    : ${WAZUH_EXTERNAL_IP:-${node_ip}}:32517/TCP"
  echo "  Syslog Relay       : ${WAZUH_EXTERNAL_IP:-${node_ip}}:32513/UDP+TCP"
  echo "  Credentials File   : ./secrets/credentials/indexer.env (mode 0600)"
  echo "  Root CA Cert       : ./certs/root-ca.pem"
  echo "------------------------------------------------------------------------"
  echo "  Next commands:"
  echo "    ./deploy.sh status                                  # Inspect cluster"
  echo "    ./deploy.sh verify                                  # Run smoke tests"
  echo "    ./deploy.sh mint-token ${WAZUH_EXTERNAL_IP:-${node_ip}} 32517 lab-hosts"
  echo "========================================================================"
}

cmd_status() {
  preflight
  log "Workloads, Services, PVCs & CronJobs in ${NAMESPACE}:"
  kubectl -n "$NAMESPACE" get pods,svc,pvc,cronjobs -o wide

  echo ""
  log "Wazuh Indexer cluster health:"
  local admin_pass
  admin_pass="$(kubectl -n "$NAMESPACE" get secret indexer-cred -o jsonpath='{.data.password}' 2>/dev/null | base64 -d || true)"
  if [[ -n "$admin_pass" ]]; then
    kubectl -n "$NAMESPACE" exec wazuh-indexer-0 -c wazuh-indexer -- \
      curl -sS --cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \
      -u "admin:${admin_pass}" "https://localhost:9200/_cluster/health?pretty" || true
  fi
}

cmd_verify() {
  preflight
  log "[1/4] Verifying Wazuh Indexer security & cluster health..."
  local admin_pass
  admin_pass="$(kubectl -n "$NAMESPACE" get secret indexer-cred -o jsonpath='{.data.password}' | base64 -d)"
  kubectl -n "$NAMESPACE" exec wazuh-indexer-0 -c wazuh-indexer -- \
    curl -fsS --cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \
    -u "admin:${admin_pass}" "https://localhost:9200/_cluster/health" | grep -qE '"status":"(green|yellow)"'
  ok "Indexer cluster health is green/yellow."

  log "[2/4] Verifying Wazuh Manager daemons..."
  kubectl -n "$NAMESPACE" exec wazuh-manager-master-0 -c wazuh-manager -- \
    /var/wazuh-manager/bin/wazuh-manager-control status
  ok "Manager daemons checked."

  log "[3/4] Verifying Zero-Disk Syslog Relay agent status..."
  kubectl -n "$NAMESPACE" exec deploy/wazuh-syslog-relay -c wazuh-agent -- \
    /var/ossec/bin/wazuh-control status | grep -q "wazuh-agentd is running"
  ok "Syslog Relay wazuh-agentd is running."

  log "[4/4] Checking SIEM-as-Code drift (read-only --dry-run)..."
  set +e
  run_reconciler --dry-run
  local rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    ok "SIEM-as-Code reports 0 drift."
  elif [[ "$rc" -eq 2 ]]; then
    warn "SIEM-as-Code detected drift (exit 2). Run 'python3 siem-as-code/reconcile.py --apply' to converge."
  else
    err "SIEM-as-Code verification failed (exit $rc)."
    exit 1
  fi
}

cmd_mint_token() {
  preflight
  local addr="${1:-${WAZUH_EXTERNAL_IP:-$(get_node_ip)}}"
  local port="${2:-32517}"
  local desc="${3:-lab-endpoints}"

  log "Minting Wazuh 5.0 enrollment token for ${addr}:${port} (${desc})..."
  local tok
  tok="$(mint_enrollment_token "$addr" "$port" "$desc")"
  echo ""
  echo "WAZUH_ENROLLMENT_TOKEN='${tok}'"
  echo ""
  echo "Install example (Debian/Ubuntu):"
  echo "  sudo WAZUH_ENROLLMENT_TOKEN='${tok}' dpkg -i ./wazuh-agent_5.0.0-1_amd64.deb && sudo systemctl enable --now wazuh-agent"
}

cmd_down() {
  local purge=false
  local yes=false
  for arg in "$@"; do
    case "$arg" in
      --purge) purge=true ;;
      --yes|-y) yes=true ;;
      *) err "Unknown option for down: $arg"; exit 1 ;;
    esac
  done

  preflight

  if [[ "$purge" == "true" ]]; then
    if [[ "$yes" != "true" ]]; then
      read -r -p "This will DELETE namespace '${NAMESPACE}', ALL PVCs/data, and local certs/secrets. Continue? [y/N] " ans
      if [[ ! "$ans" =~ ^[Yy]$ ]]; then
        log "Aborted."
        exit 0
      fi
    fi
    log "Purging namespace ${NAMESPACE} (including PVCs & Secrets)..."
    kubectl delete namespace "$NAMESPACE" --ignore-not-found=true
    rm -rf "$DIR/certs" "$DIR/secrets"
    ok "Purge complete."
  else
    log "Stopping workloads in ${NAMESPACE} (preserving all PVCs and Secrets)..."
    kubectl -n "$NAMESPACE" delete \
      cronjob/wazuh-health-sentinel \
      deployment/wazuh-syslog-relay \
      deployment/wazuh-dashboard \
      statefulset/wazuh-manager-master \
      statefulset/wazuh-indexer \
      svc/wazuh-syslog-relay \
      svc/wazuh-dashboard \
      svc/wazuh-manager \
      svc/wazuh-cluster \
      svc/wazuh-registration \
      svc/wazuh \
      svc/wazuh-indexer \
      svc/wazuh-indexer-headless \
      --ignore-not-found=true
    ok "Workloads removed. All PVCs & Secrets preserved (use './deploy.sh down --purge' to wipe all data)."
  fi
}

usage() {
  cat <<'EOF'
Wazuh 5.0 SIEM Kubernetes Stack — Single-Command Orchestrator

Usage:
  ./deploy.sh up [--core] [--show-passwords]     Deploy entire SIEM stack (default)
  ./deploy.sh status                             Show pods, services, PVCs & Indexer health
  ./deploy.sh verify                             Run end-to-end health & GitOps drift checks
  ./deploy.sh mint-token [IP/HOST] [PORT] [DESC] Mint a Wazuh 5.0 agent enrollment token
  ./deploy.sh down [--purge] [--yes]             Tear down stack (--purge removes PVCs & certs)
  ./deploy.sh help                               Show this help
EOF
}

ACTION="${1:-up}"
shift || true

case "$ACTION" in
  up)         cmd_up "$@" ;;
  status)     cmd_status "$@" ;;
  verify)     cmd_verify "$@" ;;
  mint-token) cmd_mint_token "$@" ;;
  down)       cmd_down "$@" ;;
  help|-h|--help) usage ;;
  *)
    err "Unknown command: $ACTION"
    usage
    exit 1
    ;;
esac
