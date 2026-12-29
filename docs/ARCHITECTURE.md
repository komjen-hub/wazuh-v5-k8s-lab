# Architecture & Operations Guide — Wazuh 5.0 on Kubernetes

This document details the core Wazuh 5.0 Kubernetes platform under [`k8s/`](../k8s/), including architectural changes from Wazuh 4.x, network/port allocation, the zero-disk high-EPS syslog relay, custom decoder development, per-integration OpenSearch data streams, and day-2 operations.

---

## 1. Lab Cluster & Key Wazuh 5.0 Architectural Shifts

| Item | Value |
| --- | --- |
| Reference Cluster Node | `talos-lab-01` (Talos Linux v1.8.4, Kubernetes v1.31.4, `containerd://2.0.0`) |
| Node Internal IP *(example)* | `192.0.2.10` *(auto-detected via `kubectl get nodes`)* |
| External Ingress / NAT IP *(example)* | `198.51.100.10` *(optional `WAZUH_EXTERNAL_IP` in `lab.env`)* |
| Isolated Namespace | `wazuh-v5` |
| Images | `wazuh/wazuh-indexer:5.0.0`, `wazuh/wazuh-manager:5.0.0`, `wazuh/wazuh-dashboard:5.0.0`, `wazuh/wazuh-agent:5.0.0`, `timberio/vector:0.64.0-alpine` |

### What Changed in Wazuh 5.0.0 (vs. 4.x)
1. **Direct Native Indexing (No Filebeat / No Manager Sidecar):** `wazuh-manager-analysisd` streams directly to `https://wazuh-indexer:9200` over TLS using its internal keystore (`wazuh-manager` service account).
2. **New Paths & Strict XML Validation:** Runtime moved from `/var/ossec` to `/var/wazuh-manager`; config moved to `/etc/wazuh-manager/wazuh-manager.conf` (`<wazuh_config>`, validated with `additionalProperties: false`); TLS certificates must reside directly under `/etc/wazuh-manager/certs/`.
3. **Unified Agent HTTPS Transport (Port `1517`):** Both enrollment (`/enroll`, `/cacerts`) and compressed event streaming (`/stateless`) share port `1517/TCP`. Legacy `1514/TCP` and `1515/TCP` remain enabled strictly for 4.x compatibility.
4. **Direct Syslog Listener Removed:** `<remote><connection>syslog</connection>` (UDP/TCP 514) was removed from `wazuh-manager-remoted`. Agentless appliances ingest through the dedicated **Zero-Disk Vector + Wazuh Agent 5.0 Syslog Relay**.
5. **Strict Credential Resolver & Permissions:** Core containers run as UID/GID `101:101`, starting as `root` solely for `resolve-credentials --prestart`. Init containers install certs and credentials as regular files (`0:101` `0640` / `0:0` `0600`, never Kubernetes Secret symlinks) and inject `Secret/wazuh-cluster-key` dynamically into `wazuh-manager.conf` so zero static keys exist in Git.
6. **OpenSearch 3.6 + Data Streams + C++ Engine:** Manager normalizes logs into **Wazuh Common Schema (WCS)** across 8 category Data Streams (`wazuh-events-v5-*`); detection runs in OpenSearch Security Analytics (Percolator) writing to `wazuh-findings-v5-*`.

---

## 2. Network & Port Allocation

| Component | External Ingress (`198.51.100.10`) | NodePort / HostPort (`192.0.2.10`) | Internal Service & Port | Protocol | Purpose |
| --- | --- | --- | --- | --- | --- |
| Wazuh Dashboard | — *(optional)* | `32601` (NodePort) | `wazuh-dashboard:5601` | HTTPS/TCP | Web UI (`https://192.0.2.10:32601`) |
| Wazuh 5.x Agents | `32517` | `32517` (NodePort) | `wazuh:1517` / `wazuh-manager:1517` | HTTPS/TCP | 5.x Agent enrollment & event streaming |
| Syslog Relay (Vector) | `32513` | `32513` (`hostNetwork`) | `wazuh-syslog-relay:514` (`targetPort: 32513`) | UDP & TCP | pfSense, ESXi, Cloudflare JSON, appliances |
| Legacy 4.x Events | — | `32514` (NodePort) | `wazuh:1514` | TCP | 4.x Agent backward compatibility |
| Legacy 4.x Authd | — | `32515` (NodePort) | `wazuh-registration:1515` | TCP | 4.x Agent legacy registration |
| Wazuh Server API | — (Internal only) | — | `wazuh-manager:55000` | HTTPS/TCP | Management API & token minting |
| Wazuh Indexer | — (Internal only) | — | `wazuh-indexer:9200` / `9300` | HTTPS/TCP | OpenSearch REST & transport |
| Manager Cluster | — (Internal only) | — | `wazuh-cluster:1516` | TCP | Cluster communication |

> **SAN Highlight:** Wazuh 5.0's enrollment-token validator (`POST /agents/enrollment-tokens`, error `1768`) **only accepts addresses present in `remoted.pem`'s SAN**. Configure `WAZUH_EXTERNAL_IP` or `WAZUH_EXTRA_SANS` in `./lab.env` before running `./deploy.sh up`.

---

## 3. Single-Command Bootstrap Internals (`deploy.sh`)

`./deploy.sh up` runs 9 idempotent stages:
1. Preflight check (`kubectl`, `openssl`, `curl`, `python3`, reachable cluster) + `k8s/00-namespace.yaml`.
2. `./k8s/scripts/update-secrets.sh` — generates PKCS#8 Root CA, SAN leaf certs, and random policy-compliant passwords (`0600` in `./secrets/credentials/`), reusing existing assets on re-runs unless `--rotate` is passed.
3. `./k8s/scripts/update-configmap.sh` — applies ConfigMaps from `k8s/configs/{indexer,manager,dashboard,syslog-relay}`.
4. Staged rollout with readiness waits: `wazuh-indexer-0` → `wazuh-manager-master-0` → `wazuh-dashboard`.
5. Auto-mints an internal enrollment token (`wazuh-manager:1517`) from inside `wazuh-manager-master-0` via strict `--cacert`, creates `Secret/wazuh-syslog-relay-token`, and rolls out `wazuh-syslog-relay`.
6. Applies `k8s/rbac-gitops.yaml`, runs `siem-as-code/reconcile.py --apply` (auto-falling back to ephemeral `kubectl port-forward` when invoked remotely), and deploys `health-sentinel/cronjob.yaml`.

---

## 4. Agent Enrollment & Centralized `auditd`

Mint a cross-OS enrollment token (Linux `.deb`/`.rpm`, Windows `.msi`, macOS `.pkg` — self-contained with Root CA SHA-256 pin):
```bash
./deploy.sh mint-token 198.51.100.10 32517 lab-endpoints
```

Install on Debian/Ubuntu:
```bash
sudo WAZUH_ENROLLMENT_TOKEN='<TOKEN>' dpkg -i ./wazuh-agent_5.0.0-1_amd64.deb && \
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
```

Centralized Linux `auditd` collection is pushed via group `default` (`PUT /groups/default/configuration`):
```xml
<agent_config os="Linux">
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>
</agent_config>
```

---

## 5. Zero-Disk High-EPS Syslog Relay (`Vector 0.64` + `Wazuh Agent 5.0`)

| Aspect | Traditional File Relay (`rsyslog` -> file -> `logcollector`) | Zero-Disk Socket Relay (`Vector 0.64` -> Unix DGRAM -> `wazuh-agentd`) |
| --- | --- | --- |
| Disk I/O | Continuous disk writes + logrotate; disk exhaustion risk at 3k+ EPS | **0 bytes written to disk** (RAM-backed `emptyDir: Memory`) |
| Polling Latency | `logcollector` polls every 2s (`queue_size=1024` bottleneck) | **Immediate in-memory datagram delivery** to `wazuh-agentd` |
| Raw Header Integrity | Requires custom `%rawmsg%` template | `socket` source (`decoding.codec: bytes`) preserves raw wire bytes |
| Pre-filtering / Tagging | Limited | Full **VRL** filtering & dynamic `1:{loc}:{raw}` framing |
| UDP Restart Stability | NodePort UDP `conntrack` pins streams to dead pod IP | **`hostNetwork: true`** on `:32513` eliminates stale UDP `conntrack` |

Live debugging via Vector's loopback-only GraphQL tap:
```bash
kubectl -n wazuh-v5 exec deploy/wazuh-syslog-relay -c vector -- \
  vector tap --url http://127.0.0.1:18686/graphql --outputs-of format_wazuh_mq --limit 5
```

---

## 6. Integrations, Custom Decoders & Per-Integration Data Streams

### Built-in & Custom Decoders
- **`pfsense` (`standard` space):** Enabled declaratively in `siem-as-code/detection-as-code/standard-integrations.json`. Requires pfSense **RFC 5424** syslog format (`<PRI>1 ISO8601 ...`).
- **Custom `esxi` (`custom` space):** Defined in `siem-as-code/detection-as-code/decoders/` (`core-wazuh-message-custom.json` + `esxi-syslog.json`).
  - *Key Lesson Learned (Root Decoder Gating):* An un-gated `root_decoder` in `custom` space matches *every* event (including `pfsense` and `auditd`) and duplicates them. Gating `decoder/core-wazuh-message/0` with a strict ESXi regex check isolates `custom` space cleanly with zero duplication. Promoted via `draft -> test -> custom` and validated with `/_plugins/_content_manager/logtest/normalization` (`queue: 49`, ASCII `'1'`).
- **`cloudflare` (`standard` space) + Logpush VRL Bridge:** `k8s/configs/syslog-relay/vector.yaml` detects Cloudflare Logpush JSON by schema markers (`RayID` + `EdgeStartTimestamp`), strips syslog prefixes, unwraps nested envelopes, converts `EdgeStartTimestamp`/`EdgeEndTimestamp` (RFC 3339 / `unixnano` / `unixms` → Unix seconds expected by `decoder/cloudflare-logpull/0`), and maps `SecurityActions` → `FirewallMatchesActions`.

### Per-Integration Data Streams & ISM Retention
Because OpenSearch 3.6 forbids `_aliases` on data streams, ingest pipelines route documents into per-device streams while inheriting Wazuh's official WCS templates and category ISM policies:

| Category | Ingest Pipeline | Resulting Data Streams | ISM Retention |
| --- | --- | --- | --- |
| `network-activity` | `wazuh-route-by-integration` | `wazuh-events-v5-network-activity-pfsense` *(auto-creates per integration)* | Rollover `1d`/`20gb`, delete **`30d`** |
| `system-activity` | `wazuh-route-system-esxi` | `wazuh-events-v5-system-activity-esxi` + base `wazuh-events-v5-system-activity` | Rollover `1d`/`20gb`, delete **`90d`** |
| `cloud-services` | `wazuh-route-cloud-services` | `wazuh-events-v5-cloud-services-cloudflare` *(auto-creates per integration)* | Rollover `1d`/`20gb`, delete **`30d`** |
| Findings | — | `wazuh-findings-v5-*` | Built-in `stream-findings-policy` (**`90d`**) |

> **Built-in Detectors Note:** Wazuh 5.0's 31 built-in detectors target exact base stream names without wildcards. Separated streams (`...-cloudflare`, `...-pfsense`, `...-esxi`) require custom Detectors (see `siem-as-code/detection-as-code/detectors/cloudflare-waf-detector.json`).

---

## 7. Verification & Operations Cheat Sheet

```bash
# Quick lifecycle checks
./deploy.sh status
./deploy.sh verify

# Manual Indexer health & data streams (strict Root CA verification)
ADMIN_PASS=$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' ./secrets/credentials/indexer.env | cut -d= -f2-)
kubectl -n wazuh-v5 exec wazuh-indexer-0 -c wazuh-indexer -- \
  curl -sS --cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \
  -u "admin:${ADMIN_PASS}" "https://localhost:9200/_cluster/health?pretty"

kubectl -n wazuh-v5 exec wazuh-indexer-0 -c wazuh-indexer -- \
  curl -sS --cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \
  -u "admin:${ADMIN_PASS}" "https://localhost:9200/_cat/indices/*wazuh-events-v5-*,siem-health-metrics*?v&s=index"

# Manager & Relay daemon status
kubectl -n wazuh-v5 exec wazuh-manager-master-0 -c wazuh-manager -- /var/wazuh-manager/bin/wazuh-manager-control status
kubectl -n wazuh-v5 exec deploy/wazuh-syslog-relay -c wazuh-agent -- cat /var/ossec/var/run/wazuh-agentd.state
```
