# Wazuh SIEM 5.0.0 Lab Stack on Kubernetes — Architecture, High-EPS Relay & Detection Benchmarks

> **Scope & Disclaimer:** This repository documents a hands-on **single-node Kubernetes lab** running **Wazuh SIEM 5.0.0**, **OpenSearch 3.6**, and **Vector 0.64.0** on **Talos Linux**. It is intended as an architectural reference, detection-engineering walkthrough, and operations guide—not a drop-in production Helm chart. All IP addresses (`192.0.2.0/24`, `198.51.100.0/24` per RFC 5737), hostnames, and identifiers below are sanitized example values.

This guide covers the complete design, end-to-end log ingestion architecture, zero-disk high-EPS syslog relay engineering, custom decoder development, per-integration OpenSearch data stream routing, custom Sigma detection rules, controlled 3,000+ EPS load/detection benchmarks, and operational procedures for deploying **Wazuh SIEM 5.0.0** in an isolated Kubernetes namespace (`wazuh-v5`).

---

## Table of Contents
1. [Environment & Architectural Highlights](#1-environment--architectural-highlights)
2. [End-to-End Log Flow](#2-end-to-end-log-flow-log-entry--dashboard)
3. [Repository & Directory Structure](#3-repository--directory-structure)
4. [Network & Port Allocation](#4-network--port-allocation)
5. [Initial Stack Deployment & Bootstrap](#5-initial-stack-deployment--bootstrap)
6. [Agent Enrollment & Centralized Configuration](#6-agent-enrollment--centralized-configuration)
7. [Zero-Disk High-EPS Syslog Relay (Vector + Wazuh Agent 5.0)](#7-zero-disk-high-eps-syslog-relay-vector--wazuh-agent-50)
8. [Integrations & Custom Decoder Development (pfSense, ESXi & Cloudflare)](#8-integrations--custom-decoder-development-pfsense-esxi--cloudflare)
9. [Per-Integration Data Streams & Category-Based ISM Retention](#9-per-integration-data-streams--category-based-ism-retention)
10. [High-EPS Ingestion & Detection Under Load Benchmarks](#10-high-eps-ingestion--detection-under-load-benchmarks)
11. [Security Trade-offs & Production Hardening Notes](#11-security-trade-offs--production-hardening-notes)
12. [Verification & Operations Cheat Sheet](#12-verification--operations-cheat-sheet)
13. [Git Security Hygiene](#13-git-security-hygiene-before-committing)

---

## 1. Environment & Architectural Highlights

### Lab Cluster Summary
| Item | Value |
| --- | --- |
| Cluster Node | `talos-lab-01` (Talos Linux v1.8.4, Kubernetes v1.31.4, `containerd://2.0.0`) |
| Node Internal IP *(example)* | `192.0.2.10` |
| External Ingress / NAT IP *(example)* | `198.51.100.10` *(lab NAT port-forward layer; replace with MetalLB or cloud NLB in production)* |
| StorageClass | `local-path` (`rancher.io/local-path`, `WaitForFirstConsumer`) |
| Isolated Namespace | `wazuh-v5` *(coexists cleanly alongside legacy Wazuh 4.x stacks in other namespaces)* |
| Container Images | `wazuh/wazuh-indexer:5.0.0`, `wazuh/wazuh-manager:5.0.0`, `wazuh/wazuh-dashboard:5.0.0`, `wazuh/wazuh-agent:5.0.0`, `timberio/vector:0.64.0-alpine` |

### Key Architectural Shifts in Wazuh 5.0.0 (vs. 4.x)
This lab adopts the native Wazuh 5.0.0 architecture rather than carrying over 4.x workarounds:

1. **Direct Native Indexing (No Filebeat / No Vector Sidecar on Manager):** `wazuh-manager-analysisd` connects directly to `https://wazuh-indexer:9200` over TLS using its internal keystore (`wazuh-manager` service account).
2. **New Manager Paths & Strict XML Schema:**
   - Installation/runtime directory moved from `/var/ossec` to **`/var/wazuh-manager`** (agents remain under `/var/ossec`).
   - Manager config moved to **`/etc/wazuh-manager/wazuh-manager.conf`** using `<wazuh_config>` root XML, validated strictly against a JSON schema (`additionalProperties: false`).
   - TLS certificates referenced by `<indexer>` and `<auth>` **must** reside directly under `/etc/wazuh-manager/certs/`.
3. **Unified Agent HTTPS Transport (Port `1517`):**
   - Wazuh 5.x agents perform **both enrollment and event streaming** over a single compressed HTTPS channel on port **`1517`** (`POST /wazuh-manager/enroll`, `POST /wazuh-manager/stateless`, `GET /wazuh-manager/cacerts`).
   - Legacy ports `1514/TCP` and `1515/TCP` remain enabled on Manager strictly for 4.x agent backward compatibility.
4. **Direct Syslog Listener Removed from Manager:**
   - `<remote><connection>syslog</connection>` (UDP/TCP 514) has been removed from `wazuh-manager-remoted`.
   - Agentless devices (pfSense, VMware ESXi, Check Point, FortiGate, etc.) must ingest through a **Syslog Relay**. This lab implements a **Zero-Disk Vector → Unix DGRAM Socket → Wazuh Agent 5.0** relay designed for high-EPS streaming without disk I/O.
5. **Strict Credential Resolver & File Permissions:**
   - All three core containers run as UID/GID **`101:101`** (`wazuh-indexer`, `wazuh-manager`, `wazuh-dashboard`), **must start as `root`** (no `runAsUser`, no `fsGroup`) solely so the entrypoint can execute `resolve-credentials --prestart`, and then drop privileges automatically to `101:101`.
   - Certificates and credential files must be **regular files** (never Kubernetes Secret symlinks), owned by `0:101` with mode `0640` (and `0:0` `0600` for indexer admin certs and `/run/secrets/wazuh-credentials`).
   - Password policy is strictly enforced at startup: 12–64 characters containing uppercase, lowercase, digit, and at least one symbol from `. , _ + : @ % ^ = ~ -`.
   - Manager API WUI service account was renamed from `wazuh-wui` to **`wazuh-internal-client`**; Dashboard API config moved from `wazuh.yml` into `wazuh_core.hosts` inside `opensearch_dashboards.yml`.
6. **OpenSearch 3.6 + Data Streams + Wazuh Engine:**
   - Events are normalized into **Wazuh Common Schema (WCS)** by the Manager's C++ Engine (`wazuh-manager-analysisd`) and written into 8 category-based OpenSearch Data Streams (`wazuh-events-v5-*`).
   - Detection rules execute inside the Indexer (OpenSearch Security Analytics) and write alerts to `wazuh-findings-v5-*`.
   - Legacy `compatibility.override_main_response_version` is removed in OpenSearch 3.x and must not appear in `opensearch.yml`.

---

## 2. End-to-End Log Flow (Log Entry → Dashboard)

### Architecture & Data-Flow Diagram

```mermaid
flowchart LR
    subgraph Sources["Log Sources"]
        A1["Linux / Windows / macOS<br/>Wazuh Agent 5.0<br/>(incl. auditd via agent.conf)"]
        A2["pfSense Firewall<br/>(RFC 5424 Syslog UDP)"]
        A3["VMware ESXi<br/>(Syslog UDP, Originator@6876)"]
        A4["Cloudflare Logpush / Load-Gen VM<br/>(198.51.100.20 -> rsyslog JSON)"]
        A5["Additional Appliances<br/>(Check Point / FortiGate / etc.)"]
    end

    subgraph Ingress["External Ingress / NAT Layer"]
        N1["Lab NAT Forwarder / LB<br/>198.51.100.10:32517/TCP -> 192.0.2.10:32517<br/>198.51.100.10:32513/UDP+TCP -> 192.0.2.10:32513"]
    end

    subgraph Relay["Pod: wazuh-syslog-relay (hostNetwork: true, Zero-Disk)"]
        V1["Vector 0.64.0<br/>0.0.0.0:32513 UDP/TCP<br/>(Raw Bytes + VRL Tagging &<br/>Cloudflare JSON Normalization)"]
        S1["In-Memory Unix DGRAM Socket<br/>/var/ossec/queue/sockets/queue<br/>(emptyDir medium: Memory)"]
        WA["wazuh-agentd 5.0<br/>(agent: syslog-relay)<br/>Batch: 2MB / 2s + Gzip HTTPS"]
    end

    subgraph Core["Wazuh 5.0 Core (namespace: wazuh-v5)"]
        M1["wazuh-manager-master-0<br/>remoted (:1517 HTTPS) -> analysisd (Engine)<br/>- space: standard (auditd, pfsense, cloudflare)<br/>- space: custom (esxi)"]
        I1["wazuh-indexer-0 (OpenSearch 3.6)<br/>Direct HTTPS :9200<br/>Ingest Pipelines:<br/>- wazuh-route-by-integration<br/>- wazuh-route-system-esxi<br/>- wazuh-route-cloud-services"]
        DS1["wazuh-events-v5-network-activity-pfsense<br/>(ISM: network-activity 30d)"]
        DS2["wazuh-events-v5-system-activity-esxi<br/>(ISM: system-activity 90d)"]
        DS3["wazuh-events-v5-cloud-services-cloudflare<br/>(ISM: cloud-services 30d)"]
        DS4["wazuh-events-v5-system-activity<br/>(auditd / linux, ISM: 90d)"]
        DS5["wazuh-findings-v5-*<br/>(Detectors / Alerts, ISM: 90d)"]
        D1["wazuh-dashboard (:5601 HTTPS)<br/>NodePort :32601<br/>Index Patterns & Discover"]
    end

    A1 -->|"HTTPS :32517<br/>(Token + CA Pin)"| N1
    A2 -->|"UDP :32513"| N1
    A3 -->|"UDP :32513"| N1
    A4 -->|"TCP/UDP :32513"| N1
    A5 -->|"UDP/TCP :32513"| N1

    N1 -->|"TCP :32517<br/>(NodePort)"| M1
    N1 -->|"UDP/TCP :32513<br/>(Direct Host Socket)"| V1

    V1 -->|"1:<loc>:<payload><br/>(0 byte disk I/O)"| S1
    S1 --> WA
    WA -->|"HTTPS :1517<br/>(Internal Service)"| M1

    M1 -->|"Direct Native Bulk HTTPS :9200"| I1
    I1 --> DS1
    I1 --> DS2
    I1 --> DS3
    I1 --> DS4
    I1 --> DS5

    DS1 --> D1
    DS2 --> D1
    DS3 --> D1
    DS4 --> D1
    DS5 --> D1
```

### Step-by-Step Mechanism Breakdown

#### Path A — Host Endpoint Logs (Wazuh Agent 5.0 + `auditd`)
1. Endpoint hosts install `wazuh-agent` 5.0 using a single OS-agnostic `WAZUH_ENROLLMENT_TOKEN` (no CA bundle copy, no `authd.pass`).
2. On startup, `wazuh-agentd` connects to `198.51.100.10:32517`, downloads the Manager's Root CA (`/cacerts`), verifies its SHA-256 pin against the token, enrolls (`/enroll`), and syncs centralized `agent.conf` from group `default` (which includes `/var/log/audit/audit.log`).
3. Events are compressed and batched over HTTPS to `wazuh-manager-master-0:1517`, normalized in the `standard` Engine space (`auditd`, `linux`, `system-auth`), indexed directly into `wazuh-events-v5-system-activity`, and evaluated by built-in detectors to emit findings into `wazuh-findings-v5-system-activity`.

#### Path B — Agentless Syslog & JSON-over-Syslog Devices (pfSense, ESXi, Cloudflare, Network Appliances)
1. **External Ingress:** Devices send UDP or TCP syslog to `198.51.100.10:32513`, forwarded to the Kubernetes node on `192.0.2.10:32513`.
2. **Direct Host Socket Reception (`hostNetwork: true`):** `wazuh-syslog-relay` runs with `hostNetwork: true` and `dnsPolicy: ClusterFirstWithHostNet`, binding Vector directly to `0.0.0.0:32513` (UDP & TCP).
   - **Why `hostNetwork: true`?** Standard Kubernetes NodePort UDP relies on `conntrack` DNAT to a pod IP. When a pod restarts and receives a new IP, continuous UDP streams (such as firewalls) keep refreshing the stale `conntrack` entry pointing to the old dead pod IP. Binding directly on `hostNetwork` eliminates stale UDP `conntrack` drops and removes kube-proxy overhead for high-EPS traffic. *(See Section 11 for production isolation notes.)*
3. **Raw Ingestion & VRL Tagging / Normalization (Vector `0.64.0`):**
   - Vector uses `type: socket` (`mode: udp` / `tcp`) with `decoding.codec: bytes` instead of `type: syslog` so exact raw wire headers (e.g., RFC 5424 `<134>1 ...` for pfSense, `<167>ISO8601 ... [Originator@6876 ...]` for ESXi) are preserved untouched for Wazuh 5.0 decoders.
   - A VRL `remap` transform strips whitespace, guards against `>64000` byte payloads (`OS_MAXSTR`), detects the source dynamically (`cloudflare`, `pfsense`, `esxi`, `checkpoint`, fallback `syslog-relay`), performs lightweight Cloudflare Logpush JSON preprocessing (header strip, envelope unwrap, timestamp normalization to Unix seconds, `SecurityActions` → `FirewallMatchesActions` mapping), and prepends the Wazuh agent queue wire header:
     ```text
     1:<location>:<payload>
     ```
4. **Zero-Disk In-Memory Handoff (Unix DGRAM Socket):**
   - Instead of writing logs to disk and polling via `wazuh-logcollector` (which risks disk bloat and hits the `logcollector.queue_size` bottleneck at 3,000+ EPS), Vector's `socket` sink uses **`mode: unix_datagram`** (introduced in Vector v0.44.0) with `encoding.codec: text` and `framing.method: bytes` to write directly into **`/var/ossec/queue/sockets/queue`** on a RAM-backed `emptyDir` (`medium: Memory`).
   - `wazuh-agentd` (`EventForward()` in `event-forward.c`) reads those datagrams directly from memory and submits them to its HTTPS batch accumulator (`<batch><size>2MB</size><interval>2s</interval></batch>`, gzip enabled).
   - Unneeded endpoint modules (`syscheck`, `rootcheck`, `sca`, `syscollector`) are disabled on the relay agent, keeping total relay agent RSS around **~19–21 MiB** even under 3,000+ EPS load.
5. **Dual-Space Engine Normalization (`standard` + `custom`):**
   - `wazuh-manager-analysisd` evaluates incoming events against both synced spaces:
     - **`standard` space:** built-in `pfsense` decoders normalize pfSense RFC 5424 logs (`filterlog`, `dhcpd`, `unbound`, `php-fpm`) → `wazuh.integration.name = "pfsense"` → category `network-activity`; built-in `cloudflare` decoder (`decoder/cloudflare-logpull/0`) normalizes Cloudflare HTTP JSON logs → `wazuh.integration.name = "cloudflare"` → category `cloud-services`.
     - **`custom` space:** custom `esxi` integration (`decoder/esxi-syslog/0`) normalizes VMware ESXi logs → `wazuh.integration.name = "esxi"` → category `system-activity`.
6. **Per-Integration Data Stream Routing (OpenSearch Ingest Pipelines):**
   - Because OpenSearch 3.6 forbids `_aliases` on data streams and their `.ds-*` backing indices, three lightweight built-in `set` Ingest Pipelines route documents into dedicated per-integration data streams:
     - `wazuh-route-by-integration` (on `wazuh-events-v5-network-activity`): routes any integration to `wazuh-events-v5-network-activity-<integration>` (e.g., `wazuh-events-v5-network-activity-pfsense`).
     - `wazuh-route-system-esxi` (on `wazuh-events-v5-system-activity`): routes `esxi` to `wazuh-events-v5-system-activity-esxi` while leaving `auditd` and `linux` in `wazuh-events-v5-system-activity` so built-in `system-activity` detectors remain fully functional.
     - `wazuh-route-cloud-services` (on `wazuh-events-v5-cloud-services`): routes any integration to `wazuh-events-v5-cloud-services-<integration>` (e.g., `wazuh-events-v5-cloud-services-cloudflare`).
   - All target data streams match Wazuh's official wildcard templates (`wazuh-events-v5-network-activity*`, `wazuh-events-v5-system-activity*`, `wazuh-events-v5-cloud-services*`), automatically inheriting full WCS mappings, `zstd` compression, and category-level ISM retention policies.
7. **Dashboard Visualization:**
   - Dedicated Index Patterns (`wazuh-events-v5-network-activity-pfsense*`, `wazuh-events-v5-system-activity-esxi*`, `wazuh-events-v5-cloud-services-cloudflare*`) provide clean per-device views in Discover, while `wazuh-events-v5*` continues to aggregate all events across every stream.

---

## 3. Repository & Directory Structure

```text
wazuh-v5-k8s-lab/
├── README.md                              # Architecture, setup & benchmark documentation
├── .gitignore                             # Excludes certs/, secrets/, and *.env
├── nat-forward.yaml                       # Optional lab NAT forward rules (198.51.100.10 -> 192.0.2.10)
└── wazuh-v5/
    ├── 00-namespace.yaml                  # Namespace wazuh-v5
    ├── update-secrets.sh                  # Root CA + PKCS#8 SAN certs + v5.0 policy credentials + K8s Secrets
    ├── update-configmap.sh                # Applies all 4 ConfigMaps to wazuh-v5
    ├── wazuh-indexer-svc.yaml             # ClusterIP (wazuh-indexer) + Headless (wazuh-indexer-headless)
    ├── wazuh-indexer.yaml                 # StatefulSet (1 replica, 10Gi PVC, -Xms1g -Xmx1g, init containers)
    ├── wazuh-svc.yaml                     # Cluster headless, Manager API/1517, NodePorts 32514, 32515, 32517
    ├── wazuh-master.yaml                  # StatefulSet (1 replica, 5Gi PVC, SYS_CHROOT, no Filebeat/Vector)
    ├── wazuh-dashboard-svc.yaml           # NodePort 32601 -> 5601/HTTPS
    ├── wazuh-dashboard.yaml               # Deployment + 1Gi config PVC (keystore & encryption key persistence)
    ├── wazuh-syslog-relay-svc.yaml        # Internal ClusterIP service for syslog relay
    ├── wazuh-syslog-relay.yaml            # Deployment (hostNetwork: true, Vector 0.64 + Wazuh Agent 5.0, 1Gi PVC)
    ├── configs/
    │   ├── indexer/opensearch.yml         # Single-node TLS OpenSearch 3.6 config
    │   ├── manager/wazuh-manager.conf     # Native Wazuh 5.0 XML config (<wazuh_config>)
    │   ├── dashboard/opensearch_dashboards.yml # HTTPS :5601 + wazuh_core.hosts API config
    │   └── syslog-relay/
    │       ├── vector.yaml                # Zero-disk UDP/TCP 32513 -> VRL -> Unix DGRAM socket
    │       └── ossec.conf                 # Relay agent config (2MB/2s batch, non-relay modules disabled)
    ├── certs/                             # Generated locally (gitignored — NEVER commit private keys)
    └── secrets/                           # Generated locally (gitignored — NEVER commit *.env or Secret YAMLs)
```

---

## 4. Network & Port Allocation

| Component | External Ingress (`198.51.100.10`) | NodePort / HostPort (`192.0.2.10`) | Internal Service & Port | Protocol | Purpose |
| --- | --- | --- | --- | --- | --- |
| Wazuh Dashboard | — *(optional)* | `32601` (NodePort) | `wazuh-dashboard:5601` | HTTPS/TCP | Web UI (`https://192.0.2.10:32601`) |
| Wazuh 5.x Agents | `32517` | `32517` (NodePort) | `wazuh:1517` / `wazuh-manager:1517` | HTTPS/TCP | 5.x Agent enrollment & event streaming |
| Syslog Relay (Vector) | `32513` | `32513` (`hostNetwork`) | `wazuh-syslog-relay:514` (`targetPort: 32513`) | UDP & TCP | pfSense, ESXi, Cloudflare JSON-over-syslog, Check Point, FortiGate |
| Legacy 4.x Events | — | `32514` (NodePort) | `wazuh:1514` | TCP | 4.x Agent event backward compatibility |
| Legacy 4.x Authd | — | `32515` (NodePort) | `wazuh-registration:1515` | TCP | 4.x Agent legacy registration |
| Wazuh Server API | — (Internal only) | — | `wazuh-manager:55000` | HTTPS/TCP | Management API & token minting |
| Wazuh Indexer | — (Internal only) | — | `wazuh-indexer:9200` / `9300` | HTTPS/TCP | OpenSearch REST & transport |
| Manager Cluster | — (Internal only) | — | `wazuh-cluster:1516` | TCP | Cluster communication |

> **Note on NodePort collision:** Kubernetes allocates NodePort integers uniquely across TCP and UDP cluster-wide. Therefore, legacy TCP events use `32514`, Wazuh 5.x agent HTTPS uses `32517`, legacy registration uses `32515`, Dashboard uses `32601`, and Syslog Relay uses `32513` (bound directly via `hostNetwork: true`).

---

## 5. Initial Stack Deployment & Bootstrap

### 5.1 Certificates, SANs, and Credentials
`update-secrets.sh` generates:
- A self-signed PKCS#8 Root CA (`CN=wazuh-v5-root-ca,OU=Wazuh,O=Lab,C=ID`).
- PKCS#8 leaf certificates with full Subject Alternative Names (SANs):
  - **`admin`:** `CN=admin,OU=Wazuh,O=Lab,C=ID`
  - **`node-1` (Indexer):** `CN=wazuh-indexer,OU=Wazuh,O=Lab,C=ID` with SANs `wazuh-indexer`, `wazuh-indexer-0`, `wazuh-indexer-0.wazuh-indexer-headless`, `wazuh-indexer.wazuh-v5.svc.cluster.local`, `localhost`, `127.0.0.1`
  - **`manager-remoted` & `manager-apid`:** SANs include internal DNS names, `127.0.0.1`, `192.0.2.10`, and **`198.51.100.10`**
    > **Critical Wazuh 5.0 Highlight:** The Server Address dropdown in Dashboard's **Deploy new agent** wizard and the API validator (`POST /agents/enrollment-tokens`, error `1768`) **only accept addresses present in `remoted.pem`'s SAN**. Including `IP:198.51.100.10` (or your external FQDN) enables direct external agent enrollment.
  - **`dashboard`:** SANs include `wazuh-dashboard`, `192.0.2.10`, and `198.51.100.10`.
- Policy-compliant passwords stored in `indexer-credentials`, `manager-credentials`, `dashboard-credentials` (mounted into `/run/secrets/wazuh-credentials` via memory `emptyDir` init containers), plus `wazuh-cluster-key` (32-char hex) and `wazuh-authd-pass`.

### 5.2 Staged Deployment Commands
```bash
cd ./wazuh-v5

# 1. Namespace, Secrets, ConfigMaps
kubectl apply -f 00-namespace.yaml
chmod +x update-secrets.sh update-configmap.sh
./update-secrets.sh
./update-configmap.sh

# 2. Deploy Indexer and wait until Ready
kubectl apply -f wazuh-indexer-svc.yaml -f wazuh-indexer.yaml
kubectl -n wazuh-v5 wait --for=condition=Ready pod/wazuh-indexer-0 --timeout=1800s

# 3. Verify Security Index (auto-initialized via allow_default_init_securityindex: true)
ADMIN_PASS=$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' ./secrets/credentials/indexer.env | cut -d= -f2-)
kubectl -n wazuh-v5 exec wazuh-indexer-0 -c wazuh-indexer -- \
  curl -sS --cacert /etc/wazuh-indexer/certs/root-ca.pem \
  -u "admin:${ADMIN_PASS}" "https://localhost:9200/_cluster/health?pretty"

# 4. Deploy Manager Master & Dashboard
kubectl apply -f wazuh-svc.yaml -f wazuh-master.yaml -f wazuh-dashboard-svc.yaml -f wazuh-dashboard.yaml
kubectl -n wazuh-v5 wait --for=condition=Ready pod/wazuh-manager-master-0 --timeout=1800s
kubectl -n wazuh-v5 wait --for=condition=Ready pod -l app=wazuh-dashboard --timeout=1800s
```

---

## 6. Agent Enrollment & Centralized Configuration

### 6.1 Wazuh 5.0 Enrollment Tokens (Multi-Server & Cross-OS)
In Wazuh 5.0, installer variables from 4.x (`WAZUH_MANAGER`, `WAZUH_REGISTRATION_PASSWORD`, etc.) are removed and replaced by **`WAZUH_ENROLLMENT_TOKEN`**.
- **OS-agnostic:** One token works across Linux (`.deb`/`.rpm`), Windows (`.msi`), and macOS (`.pkg`).
- **Self-contained:** The token encodes the manager `address:port`, Root CA SHA-256 pin, and enrollment secret—endpoints require zero extra files (no manual CA copy, no `authd.pass`).
- **Automatic hostname naming:** Omitting `WAZUH_AGENT_NAME` automatically registers each host under its own hostname. Set `max_uses: 0` for reusable environment/tenant tokens, and tag `description` so tokens can be audited or revoked individually.

#### Mint, List, and Revoke Tokens via CLI
```bash
cd ./wazuh-v5
CA_CERT="./certs/root-ca.pem"
API_HOST=$(kubectl -n wazuh-v5 get svc wazuh-manager -o jsonpath='{.spec.clusterIP}')
API_PASS=$(grep '^WAZUH_MANAGER_API_PASSWORD=' ./secrets/credentials/manager.env | cut -d= -f2-)

JWT=$(curl -sS --cacert "${CA_CERT}" -u "wazuh:${API_PASS}" \
  -X POST "https://${API_HOST}:55000/security/user/authenticate?raw=true")

# Mint reusable token for external endpoint 198.51.100.10:32517
curl -sS --cacert "${CA_CERT}" -X POST "https://${API_HOST}:55000/agents/enrollment-tokens?pretty=true" \
  -H "Authorization: Bearer ${JWT}" \
  -H "Content-Type: application/json" \
  -d '{
    "address": "198.51.100.10",
    "port": 32517,
    "ttl": "365d",
    "max_uses": 0,
    "description": "lab-endpoints"
  }'

# List active tokens
curl -sS --cacert "${CA_CERT}" -H "Authorization: Bearer ${JWT}" \
  "https://${API_HOST}:55000/agents/enrollment-tokens?pretty=true"

# Revoke a token by ID
curl -sS --cacert "${CA_CERT}" -X DELETE -H "Authorization: Bearer ${JWT}" \
  "https://${API_HOST}:55000/agents/enrollment-tokens/<TOKEN_ID>?pretty=true"
```
*(Note: `--cacert ./certs/root-ca.pem` verifies the Manager API certificate against the lab Root CA when `API_HOST` or its DNS name is in `apid.pem`'s SAN; avoid `-k` outside ephemeral debugging.)*

#### One-Liner Agent Install Examples
- **Debian/Ubuntu:**
  ```bash
  sudo WAZUH_ENROLLMENT_TOKEN='<TOKEN>' dpkg -i ./wazuh-agent_5.0.0-1_amd64.deb && \
  sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
  ```
- **RHEL/Rocky/Alma:**
  ```bash
  sudo WAZUH_ENROLLMENT_TOKEN='<TOKEN>' rpm -ihv ./wazuh-agent-5.0.0-1.x86_64.rpm && \
  sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
  ```
- **Windows (PowerShell as Administrator):**
  ```powershell
  msiexec.exe /i wazuh-agent-5.0.0-1.msi /q WAZUH_ENROLLMENT_TOKEN='<TOKEN>'
  NET START Wazuh
  ```
*(Optional: add `WAZUH_AGENT_GROUP='linux-prod'` and/or `WAZUH_AGENT_NAME="siteA-$(hostname)"` to group or prefix agents.)*

### 6.2 Centralized Linux `auditd` Collection (`agent.conf`)
Instead of editing `ossec.conf` on every host, Linux `auditd` monitoring is pushed centrally via group `default` (`/etc/wazuh-manager/shared/default/agent.conf` via `PUT /groups/default/configuration`):

```xml
<agent_config os="Linux">
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>
</agent_config>
```

The built-in `auditd` integration (`Wazuh, Inc.`) is enabled by default in `standard` space (5 decoders, 2 KVDBs, built-in detection rules, 2-minute detector interval) and writes events to `wazuh-events-v5-system-activity` and alerts to `wazuh-findings-v5-system-activity`.

---

## 7. Zero-Disk High-EPS Syslog Relay (Vector + Wazuh Agent 5.0)

### Why Vector → Unix DGRAM Socket?
| Aspect | Traditional File Relay (`rsyslog` → file → `logcollector`) | Zero-Disk Socket Relay (`Vector 0.64` → Unix DGRAM → `wazuh-agentd`) |
| --- | --- | --- |
| Disk I/O | Continuous writes + logrotate required; risk of disk exhaustion at 3,000+ EPS | **0 bytes written to disk** (RAM-backed `emptyDir` socket) |
| Polling Latency | `logcollector` polls every 2s (`queue_size=1024` default bottleneck) | **Immediate in-memory datagram delivery** directly to `wazuh-agentd` |
| Raw Header Integrity | Requires custom `%rawmsg%` template | `socket` source with `decoding.codec: bytes` preserves exact wire bytes |
| Pre-filtering / Tagging | Limited | Full **VRL** filtering (drop verbose noise, dynamic `1:<loc>:<raw>` tagging) |
| UDP Restart Stability | NodePort UDP `conntrack` can pin streams to old pod IP | **`hostNetwork: true`** on port `32513` eliminates stale UDP `conntrack` |

### Key Implementation Details
- **Internal Enrollment Token:** Minted specifically for `wazuh-manager:1517` (`wazuh-syslog-relay-token` Secret) so the relay pod enrolls as agent **`syslog-relay`**, persisted on PVC `wazuh-syslog-relay-pvc` (`/var/ossec/etc`).
- **Socket Handoff:** Both containers mount `wazuh-sockets` (`emptyDir: { medium: Memory }`) at `/var/ossec/queue/sockets` (`chown 101:101`, `chmod 0770`). Vector runs as `101:101`, waits until `/var/ossec/queue/sockets/queue` exists, and sends events via:
  ```yaml
  sinks:
    wazuh_agent_queue:
      type: socket
      inputs: [format_wazuh_mq]
      mode: unix_datagram
      path: /var/ossec/queue/sockets/queue
      encoding:
        codec: text
      framing:
        method: bytes
      buffer:
        type: memory
        max_events: 50000
        when_full: drop_newest
  ```
- **Live Debugging (`vector tap`):** Vector's local API is bound to loopback (`127.0.0.1:18686` only):
  ```bash
  kubectl -n wazuh-v5 exec deploy/wazuh-syslog-relay -c vector -- \
    vector tap --url http://127.0.0.1:18686/graphql --outputs-of format_wazuh_mq --limit 5
  ```

### Scaling Notes for 3,000+ EPS in Production
- A single tuned `Vector + wazuh-agent` relay comfortably handled **3,000+ EPS** in lab testing (agent HTTPS batching with gzip compression).
- For **sustained 24/7 production ingestion** at 3,000+ EPS, size the backend appropriately:
  - **Wazuh Indexer:** scale from lab `-Xms1g -Xmx1g` to a 3-node OpenSearch cluster with 4–8 GB+ JVM heap per node and dedicated NVMe/SSD storage.
  - **Wazuh Manager:** scale horizontally with additional Manager Worker pods behind `wazuh-manager` / `wazuh` services.
  - **Multi-site / Multi-tenant deployments:** deploy a lightweight relay VM/container inside each local site LAN so unencrypted UDP syslog stays local and WAN traffic travels encrypted over HTTPS `32517`.

---

## 8. Integrations & Custom Decoder Development (`pfSense`, `ESXi`, & `Cloudflare`)

### 8.1 Built-in `pfsense` Integration (`standard` space)
Wazuh 5.0 ships a built-in `pfsense` integration (4 decoders: `pfsense-firewall`, `pfsense-dhcp`, `pfsense-unbound`, `pfsense-php-fpm`), disabled by default. Enable it via the Dashboard UI or Content Manager API (`PUT /_plugins/_content_manager/integrations/<pfsense-integration-id>`, `enabled: true`).
- **Mandatory pfSense Configuration** (**Status → System Logs → Settings**):
  - **Log Message Format:** **`Syslog (RFC 5424, with RFC 3339 microsecond-precision timestamps)`** *(built-in Wazuh 5.0 `pfsense` decoders require RFC 5424 headers with `<PRI>1 ISO8601 ...`)*.
  - **Enable Remote Logging:** checked, target **`198.51.100.10:32513`**, select Firewall Events (and optionally DHCP/Unbound/System).

### 8.2 Custom `esxi` Integration & Decoder (`custom` space)
Wazuh 5.0.0 does not ship a built-in VMware ESXi integration. Live ESXi logs observed via `vector tap` follow VMware's syslog format:
```text
<167>2026-12-21T10:51:12.225Z esxi01.lab.example.com Rhttpproxy: verbose rhttpproxy[2100182] [Originator@6876 sub=Proxy Req 03868] Resolved endpoint : ...
```

#### Content Manager 3-Stage Promotion Workflow
Custom content in Wazuh 5.0 follows a strict 3-stage pipeline: **`draft` → `test` → `custom`**:
1. Create integration in `draft`: `POST /_plugins/_content_manager/integrations` (created `esxi`, category `system-activity`).
2. Create custom-space root decoder (`decoder/core-wazuh-message/0`) and child decoder (`decoder/esxi-syslog/0`): `POST /_plugins/_content_manager/decoders`.
   > **Key Lesson Learned (Root Decoder Gating):** Because every custom decoder created via API must belong to an integration, an un-gated `root_decoder` in `custom` space would match *every* event (including pfSense and `auditd`) and duplicate them under `esxi`. Adding a `check` expression on the custom-space root decoder ensures `custom` space only processes ESXi logs while `standard` space handles everything else cleanly with zero duplication.
3. Attach `root_decoder` to the `draft` policy: `PUT /_plugins/_content_manager/policy/draft`.
4. Promote `draft` → `test`: `POST /_plugins/_content_manager/promote` (`{"space":"draft","changes":...}`).
5. Validate live parsing against Engine before production: `POST /_plugins/_content_manager/logtest/normalization` (`space: "test"`, `queue: 49` *(ASCII `'1'` syslog queue)*, `location: "esxi"`).
6. Promote `test` → `custom`: `POST /_plugins/_content_manager/promote` (`{"space":"test","changes":...}`).
7. Within ~2 minutes, `wazuh-manager-analysisd` detects the policy hash update and hot-swaps the space (`[CM::Sync] Successfully synchronized space 'custom'`).

#### Parsed WCS Output of `decoder/esxi-syslog/0`
- `observer.name` / `host.hostname`: ESXi FQDN (e.g., `esxi01.lab.example.com`)
- `observer.vendor`: `VMware`, `observer.product`: `ESXi`, `observer.type`: `host`
- `service.name`: ESXi service (e.g., `Rhttpproxy`, `Hostd`, `Vpxa`, `vmkernel`, `vobd`, `Fdm`)
- `log.level`: severity (`verbose`, `info`, `warning`, `error`)
- `log.syslog.priority`: integer syslog priority (`parse_long`)
- `process.name` & `process.pid`: daemon name & numeric PID (when present)
- `message`: log payload starting from `[Originator@6876 ...]`
- `wazuh.integration.name`: `esxi` (`wazuh.space.name`: `custom`)

### 8.3 Built-in `cloudflare` Integration (`standard` space) + Logpush VRL Bridge
Wazuh 5.0 includes a built-in `cloudflare` integration (category `cloud-services`) containing `decoder/cloudflare-logpull/0` and `decoder/cloudflare-audit/0`, enabled directly from the Wazuh Dashboard UI (**Explore → Content Management / Integrations**).

#### Bridging Cloudflare Logpush JSON to `decoder/cloudflare-logpull/0`
Validating real Cloudflare Logpush HTTP request JSON payloads against `/_plugins/_content_manager/logtest/normalization` revealed two schema mismatches between legacy **Logpull** and modern **Logpush**:
1. **Timestamp Unit (`EdgeStartTimestamp` / `EdgeEndTimestamp`):** `decoder/cloudflare-logpull/0` invokes `epoch_to_date($_tmp_json.EdgeStartTimestamp)`, which **strictly expects Unix epoch seconds**. Both RFC 3339 strings (e.g., `"2026-12-22T02:14:16Z"`) and Cloudflare Logpush's default `unixnano` integers fail WCS date validation.
2. **WAF Action Field:** Modern Logpush emits `SecurityActions` instead of legacy `FirewallMatchesActions`.

Rather than duplicating the built-in decoder, `configs/syslog-relay/vector.yaml` (`format_wazuh_mq`) normalizes Cloudflare JSON in-memory (matching any payload containing `RayID` and `EdgeStartTimestamp`):
- Strips any leading syslog header before `{` (so `decoder/core-wazuh-message/0` parses the payload directly into `_tmp_json`).
- Unwraps nested proxy/test envelopes (`{"message": "{...}"}`) automatically.
- Normalizes `EdgeStartTimestamp` and `EdgeEndTimestamp` from **RFC 3339 strings, Unix nanoseconds, or Unix milliseconds → Unix epoch seconds**.
- Maps `SecurityActions` → `FirewallMatchesActions` when absent, so WAF `block`/`ban` events automatically map to `event.action: "http-blocked"` and `event.type: ["access", "denied"]`.
- Tags the wire frame as `1:cloudflare:<json>`.

#### Parsed WCS Output of `decoder/cloudflare-logpull/0`
- `event.start`, `event.end`, `event.action` (`http-request` / `http-blocked`), `event.outcome` (`success` / `failure`)
- `url.full`, `url.domain`, `url.path`, `url.scheme`, `http.request.method`, `http.response.status_code`, `http.version`
- `tls.version`, `tls.cipher`, `user_agent.original`, `http.request.referrer`
- `client.ip`, `destination.ip` (`OriginIP`), `observer.ip` (`EdgeServerIP`) with automatic **GeoIP & ASN enrichment**
- `wazuh.integration.name`: `cloudflare` (`wazuh.integration.category`: `cloud-services`)

---

## 9. Per-Integration Data Streams & Category-Based ISM Retention

### Design: Separate Index Patterns per Device, Unified Retention per Log Type
Because OpenSearch 3.6 does not allow aliases on data streams or `.ds-*` backing indices, per-device streams are separated while preserving category-based retention using **Ingest Pipelines + Wildcard Templates + Custom ISM Policies**:

| Log Type (Category) | Ingest Pipeline (persisted in Index Template) | Resulting Data Streams | ISM Retention Policy | Dashboard Index Patterns |
| --- | --- | --- | --- | --- |
| **Network / Firewall** (`network-activity`) | `wazuh-route-by-integration` (routes any `wazuh.integration.name` → `wazuh-events-v5-network-activity-<name>`) | `wazuh-events-v5-network-activity-pfsense` *(auto-creates `-checkpoint`, `-fortinet`, etc. on first log)* | `network-activity-retention-policy` (`priority: 100`, rollover `1d` / `20gb`, delete **`30d`**) | `wazuh-events-v5-network-activity-pfsense*`, `wazuh-events-v5-network-activity*` |
| **System / Host** (`system-activity`) | `wazuh-route-system-esxi` (routes `esxi` → `wazuh-events-v5-system-activity-esxi`; leaves `auditd`/`linux` in base stream for built-in detectors) | `wazuh-events-v5-system-activity-esxi` + `wazuh-events-v5-system-activity` | `system-activity-retention-policy` (`priority: 100`, rollover `1d` / `20gb`, delete **`90d`**) | `wazuh-events-v5-system-activity-esxi*`, `wazuh-events-v5-system-activity*` |
| **Cloud Services** (`cloud-services`) | `wazuh-route-cloud-services` (routes any `wazuh.integration.name` → `wazuh-events-v5-cloud-services-<name>`) | `wazuh-events-v5-cloud-services-cloudflare` *(auto-creates `-aws`, `-gcp`, etc. on first log)* | `cloud-services-retention-policy` (`priority: 100`, rollover `1d` / `20gb`, delete **`30d`**) | `wazuh-events-v5-cloud-services-cloudflare*`, `wazuh-events-v5-cloud-services*` |
| **All Events Combined** | — | All `wazuh-events-v5-*` | Per-category ISM above | `wazuh-events-v5*` |
| **Detections / Findings** | — | `wazuh-findings-v5-*` | Built-in `stream-findings-policy` (**`90d`**) | `wazuh-findings-v5-*` |

### Dynamic Stream Auto-Creation RBAC
A custom OpenSearch security role **`wazuh_manager_dynamic_streams`** is mapped to user `wazuh-manager` granting `["read", "index", "indices:admin/create", "indices:admin/data_stream/create"]` on `wazuh-events-v5-network-activity-*`, `wazuh-events-v5-system-activity-*`, and `wazuh-events-v5-cloud-services-*`. Any newly enabled firewall, network, or cloud-services integration automatically creates its own dedicated data stream on its first event.

> **Important Note on Built-in Detectors & Separated Data Streams:** In Wazuh 5.0, the 31 built-in OpenSearch Security Analytics detectors (e.g., `cloud-detection`, `normalized-network`, `normalized-threats`, `wazuh-ioc`) target exact base data stream names *without* wildcards (such as `wazuh-events-v5-cloud-services` or `wazuh-events-v5-network-activity`). Consequently, events routed into separated per-integration streams (`...-cloudflare`, `...-pfsense`, `...-esxi`) are not scanned by built-in `standard` detectors unless you create a dedicated custom Detector targeting the separated stream (Section 10.2) or include the stream in your detector definitions.

---

## 10. High-EPS Ingestion & Detection Under Load Benchmarks

> **Methodology Note:** These are **controlled short-duration lab benchmarks (30s and 120s)** executed on a single-node Kubernetes cluster (`-Xms1g -Xmx1g` Indexer JVM heap) to validate pipeline correctness, backpressure behavior, memory efficiency, and Percolator detection accuracy under ~3,000 EPS bursts. Multi-hour/24x7 production workloads at 3,000+ EPS require multi-node Indexer/Manager sizing and storage IOPS headroom (see Section 7).

### 10.1 Benchmark 1 — 3,000 EPS Ingestion Accuracy (`--eps 3000 --duration 30`)
To validate whether the zero-disk **Vector → Unix DGRAM → Wazuh Agent 5.0 → Manager Direct Indexing → OpenSearch** pipeline sustains high-volume ingestion without event drops, a controlled 3,000 EPS load test was streamed from an external Linux load-generator VM (`198.51.100.20`) sending ~2.5 KB Cloudflare Logpush JSON events through `rsyslog` (`imfile` + `omfwd` with `RawJsonOnly` template `%msg%\n`) over TCP `198.51.100.10:32513` into `wazuh-syslog-relay`.

| Metric | Measured Result |
| --- | --- |
| **Test Generator** | Python pacing script (`sim_cloudflare_eps.py`, 10 ticks/sec monotonic clock) + `rsyslog imfile` (incl. 1 mid-run 200 MB file auto-truncate) |
| **Baseline Docs in Stream** | `3,002` |
| **Total Events Sent** | **`88,800`** events in `30.0s` (Avg `2,956.8 EPS`, peak indexed rate **`~3,504 EPS`** over 5s window) |
| **Expected vs. Actual Indexed Docs** | `91,802` expected vs. **`91,802` actual** (`+88,800` indexed into `.ds-wazuh-events-v5-cloud-services-cloudflare-000001`) |
| **End-to-End Delivery Rate** | **`100%`** (`0` lost events) |
| **Storage Efficiency (`zstd`)** | ~`255 MB` raw JSON → **`56.6 MB`** stored in OpenSearch (~616 bytes/doc before full merge) |
| **OpenSearch `write` Thread Pool** | `queue: 0`, `rejected: 0` |
| **Errors / Drops (Vector, Agent, Manager)** | **`0`** |

### 10.2 Benchmark 2 — Detection Under Load (Custom Sigma Rule + Detector at ~3,000 EPS)
Because Wazuh 5.0 executes detection rules inside **Wazuh Indexer (OpenSearch Security Analytics Percolator)** rather than on Manager, detection recall, latency, and Indexer resource stability were validated under concurrent ~3,000 EPS bulk indexing.

#### Custom Rule & Detector Setup (via Dashboard UI — Ruleset Management)
1. **Rule-Only Custom Integration (`cloudflare-custom`):** Because built-in `cloudflare` lives in read-only `standard` space, a lightweight custom integration `cloudflare-custom` (category `cloud-services`, 0 decoders) was created in `draft` space strictly as a container for custom detection rules, while built-in `decoder/cloudflare-logpull/0` continues normalizing logs.
2. **Custom Sigma Rule (`Cloudflare WAF Block`, level `high`):**
   - `Selection_1`: `event.action` = `http-blocked` *(mapped from `"SecurityActions": ["block"]` via Vector VRL bridge)*
   - `Selection_2`: `url.original|contains` = `UNION SELECT`
   - `Condition`: `Selection_1 or Selection_2`
3. **2-Stage Promotion:** Promoted `cloudflare-custom` (with its rule) via **Ruleset Management → Overview**: `Draft → Test → Custom`.
4. **Custom Detector (`Cloudflare-WAF-Detector`):** Created in **Ruleset Management → Detection → Detectors** targeting **`wazuh-events-v5-cloud-services-cloudflare`** on a **`1 minute`** schedule, compiling cleanly into `.opensearch-sap-cloudflare-custom-detectors-queries-optimized-*`.

#### Needle-in-a-Haystack Benchmark Results (`--eps 3000 --duration 120` + 20 Injected Attacks)
While streaming ~3,000 EPS of baseline Cloudflare traffic for 2 minutes (~352,800 new events, bringing the data stream to `444,622` total documents), exactly **20 attack events** (`10` WAF `SecurityActions: ["block"]` + `10` SQLi `UNION SELECT`) were injected mid-run:

| Metric | Measured Result |
| --- | --- |
| **Total Events in Stream (Post-Run)** | **`444,622` docs** = **`164.1 MB`** post-merge `zstd` (**~369 bytes/doc** incl. WCS + GeoIP + ASN) |
| **Injected Attacks Indexed** | `10` WAF Block (`http-blocked`) + `10` SQLi (`UNION SELECT`) = **`20`** |
| **Findings Generated (`wazuh-findings-v5-cloud-services`)** | **`20 / 20`** (`10` WAF Block + `10` SQLi, `86.3 KB`) |
| **Detection Recall / False Positives** | **`100%` Recall** \| **`0` False Positives** |
| **End-to-End Detection Latency** | **`~23 seconds`** (well within the 1-minute detector schedule) |
| **OpenSearch `write` & `search` Thread Pools** | `write`: `queue: 0`, `rejected: 0` \| `search`: `queue: 0`, `rejected: 0` |

### 10.3 Resource Utilization (3,000 EPS + Active Percolator Detection vs. Idle)
| Pod / Container | Under ~3,000 EPS + Active Detection (Peak CPU / RAM) | Post-Burst Idle (CPU / RAM) |
| --- | --- | --- |
| `wazuh-syslog-relay` → `vector` | **`242m`** *(0.24 core)* / **`39 Mi`** | `2m` / **`38 Mi`** |
| `wazuh-syslog-relay` → `wazuh-agent` | **`58m`** *(0.06 core)* / **`21 Mi`** | `8m` / **`19 Mi`** |
| `wazuh-manager-master-0` | **`953m`** *(0.95 core)* / **`1.27 Gi`** | `28m` / **`1.08 Gi`** |
| `wazuh-indexer-0` (1 GB JVM Heap) | **`1,540m`** *(1.54 cores)* / **`2.70 Gi`** (JVM Heap **`37%`**) | `13m` / **`2.81 Gi`** |
| `wazuh-dashboard` | `34m` / `250 Mi` | `1m` / `226 Mi` |

> **Key Takeaway:** Even on a single-node lab stack with a 1 GB Indexer JVM heap, the zero-disk relay consumed only **0.30 CPU cores and 60 MiB RAM** at ~3,000 EPS (0 bytes disk I/O), while Manager + Indexer sustained concurrent bulk indexing and Percolator detection over the 2-minute window with **100% delivery**, **100% recall**, **~23s latency**, **37% JVM heap**, and **zero thread-pool rejections**. For high-EPS payloads exceeding Ethernet MTU (1,500 bytes), forwarding via **TCP `32513`** is recommended over UDP to avoid IP fragmentation and kernel `rmem` buffer drops.

---

## 11. Security Trade-offs & Production Hardening Notes

Because this is a single-node lab architecture, several pragmatic choices are documented explicitly alongside their production counterparts:

| Lab Choice | Why It Was Used in Lab | Production Hardening Recommendation |
| --- | --- | --- |
| `hostNetwork: true` on `wazuh-syslog-relay` | Eliminates stale kube-proxy UDP `conntrack` entries on pod restart and removes NAT overhead | Pin to dedicated tainted ingress nodes, enforce host firewall / Cilium Host Firewall allowlists on port `32513`, and prefer TLS-encrypted syslog (RFC 5425) or site-local relays over raw UDP |
| Containers start as `root` before dropping to `101:101` | Required by Wazuh 5.0's `resolve-credentials --prestart` entrypoint | Enforce `allowPrivilegeEscalation` / capability drops where supported by upstream images; avoid granting extra capabilities beyond what Manager requires (`SYS_CHROOT`) |
| Local `update-secrets.sh` + `secrets/*.env` | Fast, reproducible single-node lab bootstrap with custom PKI | Use **cert-manager** for TLS lifecycle/rotation and **External Secrets Operator (ESO)**, **HashiCorp Vault**, or **SOPS** instead of local `.env` files |
| `NodePort` + Lab NAT Forwarder | Simple single-node Talos access without external cloud LB | Expose Dashboard behind an authenticated Ingress/Reverse Proxy (with SSO/MFA) and use MetalLB or cloud NLB for agent port `1517` |
| Single-node `local-path` PVCs | Minimal lab footprint | Deploy 3-node OpenSearch Indexer cluster with replicated storage and automated snapshot backups to S3/object storage |

---

## 12. Verification & Operations Cheat Sheet

### Quick Health Checks
```bash
# 1. All workloads, services, and PVCs in wazuh-v5
kubectl -n wazuh-v5 get pods,svc,pvc

# 2. Indexer cluster health & live event counts per data stream
ADMIN_PASS=$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' ./wazuh-v5/secrets/credentials/indexer.env | cut -d= -f2-)
kubectl -n wazuh-v5 exec wazuh-indexer-0 -c wazuh-indexer -- \
  curl -sS --cacert /etc/wazuh-indexer/certs/root-ca.pem \
  -u "admin:${ADMIN_PASS}" "https://localhost:9200/_cluster/health?pretty"

kubectl -n wazuh-v5 exec wazuh-indexer-0 -c wazuh-indexer -- \
  curl -sS --cacert /etc/wazuh-indexer/certs/root-ca.pem \
  -u "admin:${ADMIN_PASS}" "https://localhost:9200/_cat/indices/*wazuh-events-v5-*?v&s=index"

# 3. Manager daemon status
kubectl -n wazuh-v5 exec wazuh-manager-master-0 -c wazuh-manager -- \
  /var/wazuh-manager/bin/wazuh-manager-control status

# 4. Relay agent status & message counter
kubectl -n wazuh-v5 exec deploy/wazuh-syslog-relay -c wazuh-agent -- \
  cat /var/ossec/var/run/wazuh-agentd.state

# 5. Live tap of incoming syslog events in Vector (loopback API only)
kubectl -n wazuh-v5 exec deploy/wazuh-syslog-relay -c vector -- \
  vector tap --url http://127.0.0.1:18686/graphql --outputs-of format_wazuh_mq --limit 5

# 6. Dashboard availability & Manager API integration check
curl -sS --cacert ./wazuh-v5/certs/root-ca.pem -u "admin:${ADMIN_PASS}" \
  -H "osd-xsrf: true" -H "Content-Type: application/json" \
  -X POST "https://192.0.2.10:32601/api/check-api" -d '{"id":"default"}'
```

### Dashboard Access
- **URL:** `https://192.0.2.10:32601` *(example lab NodePort)*
- **Username:** `admin`
- **Password:** Stored locally in `./wazuh-v5/secrets/credentials/indexer.env` (`WAZUH_INDEXER_ADMIN_PASSWORD`).

---

## 13. Git Security Hygiene (Before Committing)

Before running `git add` / `git commit`, ensure all generated private keys, certificates, credentials, and Kubernetes Secret backups are excluded via `.gitignore`:

```gitignore
# Generated PKI private keys & certificates
wazuh-v5/certs/
*.key
*.pem
*.p12

# Credentials, environment files, and K8s Secret backups
wazuh-v5/secrets/
*.env
*authd.pass*
*enrollment-token*

# Local kubeconfigs / OS noise
kubeconfig*
.DS_Store
```

Only commit sanitized Kubernetes manifests (`*.yaml`), configs (`configs/`), helper scripts (`update-secrets.sh`, `update-configmap.sh`), and documentation (`README.md`).
