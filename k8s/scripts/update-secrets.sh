#!/usr/bin/env bash
set -euo pipefail

# ============================================================================
# Wazuh 5.0 PKI Certificate & Credential Bootstrap (Idempotent)
#
# Usage:
#   ./k8s/scripts/update-secrets.sh                   # Generate if missing, reuse existing
#   ./k8s/scripts/update-secrets.sh --rotate          # Regenerate all leaf certs & creds
#   ./k8s/scripts/update-secrets.sh --show-passwords  # Print generated passwords at end
#
# Optional environment variables (or set in ./lab.env):
#   WAZUH_NAMESPACE    (default: wazuh-v5)
#   WAZUH_NODE_IP      (auto-detected from kubectl get nodes if unset)
#   WAZUH_EXTERNAL_IP  (optional external NAT / LB IP to include in SANs)
#   WAZUH_EXTRA_SANS   (optional extra OpenSSL SANs, e.g. "DNS:siem.example.com")
# ============================================================================

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
DIR="$( cd "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd )"
cd "$DIR"

# Load optional local overrides (gitignored)
if [[ -f "$DIR/lab.env" ]]; then
  # shellcheck disable=SC1091
  source "$DIR/lab.env"
fi

ROTATE=false
SHOW_PASSWORDS=false
for arg in "$@"; do
  case "$arg" in
    --rotate) ROTATE=true ;;
    --show-passwords) SHOW_PASSWORDS=true ;;
    -h|--help)
      sed -n '3,16p' "$0"
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $arg" >&2
      exit 1
      ;;
  esac
done

NAMESPACE="${WAZUH_NAMESPACE:-wazuh-v5}"
CERTS_DIR="$DIR/certs"
SECRETS_DIR="$DIR/secrets"
CREDS_DIR="$DIR/secrets/credentials"

mkdir -p "$CERTS_DIR" "$SECRETS_DIR" "$CREDS_DIR"
chmod 700 "$CERTS_DIR" "$SECRETS_DIR" "$CREDS_DIR"

# Auto-detect first Kubernetes node InternalIP when WAZUH_NODE_IP is not provided
NODE_IP="${WAZUH_NODE_IP:-}"
if [[ -z "$NODE_IP" ]]; then
  NODE_IP="$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' 2>/dev/null || true)"
fi
EXTERNAL_IP="${WAZUH_EXTERNAL_IP:-}"
EXTRA_SANS="${WAZUH_EXTRA_SANS:-}"

append_extra_sans() {
  local base="$1"
  if [[ -n "$NODE_IP" ]]; then
    base="${base},IP:${NODE_IP}"
  fi
  if [[ -n "$EXTERNAL_IP" && "$EXTERNAL_IP" != "$NODE_IP" ]]; then
    base="${base},IP:${EXTERNAL_IP}"
  fi
  if [[ -n "$EXTRA_SANS" ]]; then
    base="${base},${EXTRA_SANS}"
  fi
  printf '%s' "$base"
}

# Generate Wazuh 5.0 policy-compliant password:
# 12-64 chars from A-Z a-z 0-9 . , _ + : @ % ^ = ~ - with at least one of each class.
gen_wazuh_password() {
  local pw=""
  while true; do
    pw="$(LC_ALL=C tr -dc 'A-Za-z0-9.,_+:@%^=~-' < /dev/urandom | head -c 24 || true)"
    if [[ "$pw" =~ [a-z] ]] && [[ "$pw" =~ [A-Z] ]] && [[ "$pw" =~ [0-9] ]] && [[ "$pw" =~ [.,_+:@%^=~-] ]]; then
      printf '%s' "$pw"
      return 0
    fi
  done
}

read_env_val() {
  local file="$1"
  local key="$2"
  if [[ -f "$file" ]]; then
    grep "^${key}=" "$file" | head -n 1 | cut -d= -f2- || true
  fi
}

echo "=== [1/3] Ensuring Root CA and TLS certificates with SANs in $CERTS_DIR ==="

# 1. Root CA (PKCS#8) — preserved unless --rotate or missing
if [[ "$ROTATE" == "true" || ! -f "$CERTS_DIR/root-ca.pem" || ! -f "$CERTS_DIR/root-ca-key.pem" ]]; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$CERTS_DIR/root-ca-key.pem" >/dev/null 2>&1
  cat > "$CERTS_DIR/root-ca.ext" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
C = ID
L = Lab
O = Wazuh
OU = Wazuh
CN = wazuh-v5-root-ca

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
EOF
  openssl req -x509 -new -nodes -key "$CERTS_DIR/root-ca-key.pem" -sha256 -days 3650 \
    -out "$CERTS_DIR/root-ca.pem" -config "$CERTS_DIR/root-ca.ext"
  echo "  [+] Generated Root CA"
else
  echo "  [=] Reusing existing Root CA"
fi

sign_cert() {
  local name="$1"
  local subj="$2"
  local san="$3"

  if [[ "$ROTATE" != "true" && -f "$CERTS_DIR/${name}.pem" && -f "$CERTS_DIR/${name}-key.pem" ]]; then
    echo "  [=] Reusing existing cert: ${name}"
    return 0
  fi

  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$CERTS_DIR/${name}-key.pem" >/dev/null 2>&1
  openssl req -new -key "$CERTS_DIR/${name}-key.pem" -subj "$subj" -out "$CERTS_DIR/${name}.csr"

  cat > "$CERTS_DIR/${name}.ext" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = ${san}
EOF

  openssl x509 -req -in "$CERTS_DIR/${name}.csr" \
    -CA "$CERTS_DIR/root-ca.pem" -CAkey "$CERTS_DIR/root-ca-key.pem" -CAcreateserial \
    -out "$CERTS_DIR/${name}.pem" -days 3650 -sha256 -extfile "$CERTS_DIR/${name}.ext" >/dev/null 2>&1

  rm -f "$CERTS_DIR/${name}.csr" "$CERTS_DIR/${name}.ext"
  echo "  [+] Signed cert: ${name} (SANs: ${san})"
}

# 2. Admin cert (DN must match opensearch.yml plugins.security.authcz.admin_dn)
sign_cert "admin" \
  "/C=ID/L=Lab/O=Wazuh/OU=Wazuh/CN=admin" \
  "DNS:admin,DNS:localhost,IP:127.0.0.1"

# 3. Indexer node-1 cert (DN must match opensearch.yml plugins.security.nodes_dn)
sign_cert "node-1" \
  "/C=ID/L=Lab/O=Wazuh/OU=Wazuh/CN=wazuh-indexer" \
  "DNS:wazuh-indexer,DNS:wazuh-indexer-0,DNS:wazuh-indexer-0.wazuh-indexer-headless,DNS:wazuh-indexer-headless,DNS:wazuh-indexer.${NAMESPACE}.svc.cluster.local,DNS:wazuh-indexer-0.wazuh-indexer-headless.${NAMESPACE}.svc.cluster.local,DNS:localhost,IP:127.0.0.1"

# 4. Manager certs (generic manager, remoted, apid for Wazuh 5.0)
MANAGER_SANS="$(append_extra_sans "DNS:wazuh-manager,DNS:wazuh-manager-master-0,DNS:wazuh-manager-master-0.wazuh-cluster,DNS:wazuh-api,DNS:wazuh-agents,DNS:wazuh-manager.${NAMESPACE}.svc.cluster.local,DNS:localhost,IP:127.0.0.1")"
sign_cert "manager" \
  "/C=ID/L=Lab/O=Wazuh/OU=Wazuh/CN=wazuh-manager" \
  "$MANAGER_SANS"
sign_cert "manager-remoted" \
  "/C=ID/L=Lab/O=Wazuh/OU=Wazuh/CN=wazuh-manager-remoted" \
  "$MANAGER_SANS"
sign_cert "manager-apid" \
  "/C=ID/L=Lab/O=Wazuh/OU=Wazuh/CN=wazuh-manager" \
  "$MANAGER_SANS"

# 5. Dashboard cert
DASHBOARD_SANS="$(append_extra_sans "DNS:wazuh-dashboard,DNS:wazuh-dashboard.${NAMESPACE}.svc.cluster.local,DNS:localhost,IP:127.0.0.1")"
sign_cert "dashboard" \
  "/C=ID/L=Lab/O=Wazuh/OU=Wazuh/CN=wazuh-dashboard" \
  "$DASHBOARD_SANS"

chmod 600 "$CERTS_DIR"/*-key.pem
chmod 644 "$CERTS_DIR"/*.pem

echo "=== [2/3] Ensuring Wazuh 5.0 credentials (reusing existing unless --rotate) ==="

if [[ "$ROTATE" != "true" ]]; then
  EXISTING_ADMIN="$(read_env_val "$CREDS_DIR/indexer.env" WAZUH_INDEXER_ADMIN_PASSWORD)"
  EXISTING_KIBANA="$(read_env_val "$CREDS_DIR/indexer.env" WAZUH_INDEXER_KIBANASERVER_PASSWORD)"
  EXISTING_IDX_MGR="$(read_env_val "$CREDS_DIR/indexer.env" WAZUH_INDEXER_MANAGER_PASSWORD)"
  EXISTING_API="$(read_env_val "$CREDS_DIR/manager.env" WAZUH_MANAGER_API_PASSWORD)"
  EXISTING_WUI="$(read_env_val "$CREDS_DIR/manager.env" WAZUH_MANAGER_WUI_PASSWORD)"
  EXISTING_AUTHD="$([[ -f "$CREDS_DIR/authd.pass" ]] && cat "$CREDS_DIR/authd.pass" || true)"
  EXISTING_CKEY="$([[ -f "$CREDS_DIR/cluster.key" ]] && cat "$CREDS_DIR/cluster.key" || true)"
else
  EXISTING_ADMIN="" EXISTING_KIBANA="" EXISTING_IDX_MGR="" EXISTING_API="" EXISTING_WUI="" EXISTING_AUTHD="" EXISTING_CKEY=""
fi

ADMIN_PASS="${WAZUH_INDEXER_ADMIN_PASSWORD:-${EXISTING_ADMIN:-$(gen_wazuh_password)}}"
KIBANASERVER_PASS="${WAZUH_INDEXER_KIBANASERVER_PASSWORD:-${EXISTING_KIBANA:-$(gen_wazuh_password)}}"
INDEXER_MANAGER_PASS="${WAZUH_INDEXER_MANAGER_PASSWORD:-${EXISTING_IDX_MGR:-$(gen_wazuh_password)}}"
MANAGER_API_PASS="${WAZUH_MANAGER_API_PASSWORD:-${EXISTING_API:-$(gen_wazuh_password)}}"
MANAGER_WUI_PASS="${WAZUH_MANAGER_WUI_PASSWORD:-${EXISTING_WUI:-$(gen_wazuh_password)}}"
AUTHD_PASS="${WAZUH_AUTHD_PASS:-${EXISTING_AUTHD:-$(openssl rand -hex 24)}}"
CLUSTER_KEY="${WAZUH_CLUSTER_KEY:-${EXISTING_CKEY:-$(openssl rand -hex 16)}}"

umask 077

cat > "$CREDS_DIR/indexer.env" <<EOF
WAZUH_INDEXER_ADMIN_PASSWORD=${ADMIN_PASS}
WAZUH_INDEXER_KIBANASERVER_PASSWORD=${KIBANASERVER_PASS}
WAZUH_INDEXER_MANAGER_PASSWORD=${INDEXER_MANAGER_PASS}
EOF

cat > "$CREDS_DIR/manager.env" <<EOF
WAZUH_INDEXER_MANAGER_PASSWORD=${INDEXER_MANAGER_PASS}
WAZUH_MANAGER_API_PASSWORD=${MANAGER_API_PASS}
WAZUH_MANAGER_WUI_PASSWORD=${MANAGER_WUI_PASS}
EOF

cat > "$CREDS_DIR/dashboard.env" <<EOF
WAZUH_INDEXER_KIBANASERVER_PASSWORD=${KIBANASERVER_PASS}
WAZUH_MANAGER_WUI_PASSWORD=${MANAGER_WUI_PASS}
EOF

printf '%s' "$AUTHD_PASS" > "$CREDS_DIR/authd.pass"
printf '%s' "$CLUSTER_KEY" > "$CREDS_DIR/cluster.key"

cat > "$CREDS_DIR/wazuh.yml" <<EOF
hosts:
  - default:
      url: https://wazuh-manager
      port: 55000
      username: wazuh-internal-client
      password: ${MANAGER_WUI_PASS}
      run_as: true
EOF

chmod 600 "$CREDS_DIR"/*.env "$CREDS_DIR/authd.pass" "$CREDS_DIR/cluster.key" "$CREDS_DIR/wazuh.yml"

echo "=== [3/3] Creating and applying Kubernetes Secrets in namespace $NAMESPACE ==="

kubectl -n "$NAMESPACE" create secret generic indexer-certs \
  --from-file=root-ca.pem="$CERTS_DIR/root-ca.pem" \
  --from-file=indexer.pem="$CERTS_DIR/node-1.pem" \
  --from-file=indexer-key.pem="$CERTS_DIR/node-1-key.pem" \
  --from-file=admin.pem="$CERTS_DIR/admin.pem" \
  --from-file=admin-key.pem="$CERTS_DIR/admin-key.pem" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/indexer-certs.yaml" | kubectl apply -f -

kubectl -n "$NAMESPACE" create secret generic manager-certs \
  --from-file=root-ca.pem="$CERTS_DIR/root-ca.pem" \
  --from-file=manager.pem="$CERTS_DIR/manager.pem" \
  --from-file=manager-key.pem="$CERTS_DIR/manager-key.pem" \
  --from-file=manager-remoted.pem="$CERTS_DIR/manager-remoted.pem" \
  --from-file=manager-remoted-key.pem="$CERTS_DIR/manager-remoted-key.pem" \
  --from-file=manager-apid.pem="$CERTS_DIR/manager-apid.pem" \
  --from-file=manager-apid-key.pem="$CERTS_DIR/manager-apid-key.pem" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/manager-certs.yaml" | kubectl apply -f -

kubectl -n "$NAMESPACE" create secret generic dashboard-certs \
  --from-file=root-ca.pem="$CERTS_DIR/root-ca.pem" \
  --from-file=dashboard.pem="$CERTS_DIR/dashboard.pem" \
  --from-file=dashboard-key.pem="$CERTS_DIR/dashboard-key.pem" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/dashboard-certs.yaml" | kubectl apply -f -

kubectl -n "$NAMESPACE" create secret generic indexer-cred \
  --from-literal=username=admin \
  --from-literal=password="$ADMIN_PASS" \
  --from-literal=kibanaserver_password="$KIBANASERVER_PASS" \
  --from-literal=manager_password="$INDEXER_MANAGER_PASS" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/indexer-cred.yaml" | kubectl apply -f -

kubectl -n "$NAMESPACE" create secret generic indexer-credentials \
  --from-file=wazuh-credentials="$CREDS_DIR/indexer.env" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/indexer-credentials.yaml" | kubectl apply -f -

kubectl -n "$NAMESPACE" create secret generic manager-credentials \
  --from-file=wazuh-credentials="$CREDS_DIR/manager.env" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/manager-credentials.yaml" | kubectl apply -f -

kubectl -n "$NAMESPACE" create secret generic dashboard-credentials \
  --from-file=wazuh-credentials="$CREDS_DIR/dashboard.env" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/dashboard-credentials.yaml" | kubectl apply -f -

kubectl -n "$NAMESPACE" create secret generic wazuh-authd-pass \
  --from-file=authd.pass="$CREDS_DIR/authd.pass" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/wazuh-authd-pass.yaml" | kubectl apply -f -

kubectl -n "$NAMESPACE" create secret generic wazuh-api-cred \
  --from-literal=username=wazuh-internal-client \
  --from-literal=password="$MANAGER_WUI_PASS" \
  --from-literal=api_username=wazuh \
  --from-literal=api_password="$MANAGER_API_PASS" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/wazuh-api-cred.yaml" | kubectl apply -f -

kubectl -n "$NAMESPACE" create secret generic wazuh-cluster-key \
  --from-literal=key="$CLUSTER_KEY" \
  --from-literal=CLUSTER_KEY="$CLUSTER_KEY" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/wazuh-cluster-key.yaml" | kubectl apply -f -

kubectl -n "$NAMESPACE" create secret generic wazuh-dashboard-wazuh-yml \
  --from-file=wazuh.yml="$CREDS_DIR/wazuh.yml" \
  -o yaml --dry-run=client | tee "$SECRETS_DIR/wazuh-dashboard-wazuh-yml.yaml" | kubectl apply -f -

chmod 600 "$SECRETS_DIR"/*.yaml

echo "=== Secrets applied successfully in namespace $NAMESPACE ==="
echo "  Credentials saved (0600) under: $CREDS_DIR/"
echo "  Node IP in cert SANs          : ${NODE_IP:-<none detected>}"
echo "  External IP in cert SANs      : ${EXTERNAL_IP:-<none set>}"
if [[ "$SHOW_PASSWORDS" == "true" ]]; then
  echo "  Indexer Admin User            : admin"
  echo "  Indexer Admin Pass            : $ADMIN_PASS"
fi
