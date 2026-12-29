# Wazuh 5.0 Security Operations Platform on Kubernetes

> **Scope:** A reproducible, end-to-end **open-source Security Operations & SIEM engineering platform** running **Wazuh 5.0.0**, **OpenSearch 3.6**, and **Vector 0.64.0** on **Kubernetes (Talos Linux)** — combining single-command deployment, a zero-disk high-EPS syslog relay, GitOps SIEM-as-Code, PSS-restricted self-monitoring, and Ubuntu kernel threat hunting with empirical benchmarks. Intended as an architectural reference lab; all IPs (`192.0.2.0/24`, `198.51.100.0/24` per RFC 5737) and hostnames are sanitized examples.

---

## Quick Start (Single-Command Deploy)

Deploy the complete stack—Namespace, idempotent PKI/SAN certs, Secrets, ConfigMaps, Indexer, Manager, Dashboard, auto-minted Syslog Relay token + Zero-Disk Vector Relay, GitOps RBAC, SIEM-as-Code reconciliation, and Health Sentinel CronJob—in **one command**:

```bash
git clone https://github.com/komjen-hub/wazuh-v5-k8s-lab.git
cd wazuh-v5-k8s-lab

# Optional: set WAZUH_EXTERNAL_IP / extra SANs or toggle modules
cp lab.env.example lab.env

# Deploy the full platform end-to-end (idempotent — safe to re-run)
./deploy.sh up
# Or via Makefile: make up
```

Lifecycle commands:
```bash
./deploy.sh up --core            # Deploy Core SIEM + Zero-Disk Syslog Relay only
./deploy.sh status               # Inspect pods, services, PVCs, CronJobs & Indexer health
./deploy.sh verify               # End-to-end smoke checks + SIEM-as-Code drift check
./deploy.sh mint-token           # Mint a cross-OS Wazuh 5.0 agent enrollment token
./deploy.sh down                 # Stop workloads (preserves all PVCs and Secrets)
./deploy.sh down --purge         # Delete namespace, PVCs, and local certs/secrets
make validate                    # Offline CI validation (Bash, Python, JSON schemas)
```

---

## Platform Architecture

```mermaid
flowchart TB
    subgraph Sources["Log Sources"]
        A1["Ubuntu / Linux / Windows / macOS<br/>Wazuh Agent 5.0 (incl. auditd)"]
        A2["pfSense Firewall<br/>(RFC 5424 Syslog)"]
        A3["VMware ESXi<br/>(Syslog Originator@6876)"]
        A4["Cloudflare Logpush<br/>(JSON over Syslog)"]
    end

    subgraph Relay["Zero-Disk High-EPS Relay (hostNetwork: true)"]
        V1["Vector 0.64.0 (:32513 UDP/TCP)<br/>Raw Bytes + VRL Tagging &amp; JSON Bridge"]
        S1["In-Memory Unix DGRAM Socket<br/>(emptyDir: Memory · 0 byte disk I/O)"]
        WA["wazuh-agentd 5.0<br/>(2MB / 2s Gzip HTTPS Batch)"]
    end

    subgraph Core["Wazuh 5.0 Core (namespace: wazuh-v5)"]
        M1["wazuh-manager-master-0<br/>HTTPS :1517 -> C++ Engine (WCS)<br/>standard + custom decoder spaces"]
        I1["wazuh-indexer-0 (OpenSearch 3.6)<br/>Direct TLS :9200 + Ingest Pipelines<br/>Per-Integration Data Streams &amp; ISM"]
        D1["wazuh-dashboard (:5601 HTTPS)<br/>Discover &amp; Health Dashboards"]
    end

    subgraph Ops["GitOps, Self-Monitoring &amp; Threat Hunting"]
        G1["siem-as-code/<br/>reconcile.py (21 resources)<br/>GitHub Actions PR Gate &amp; Drift Check"]
        H1["health-sentinel/<br/>PSS-Restricted CronJob (*/5m)<br/>Silent-Source SLA &amp; Backpressure"]
        T1["threat-hunting/<br/>Ubuntu auditd + APT Simulator<br/>Timeline Hunter &amp; NIST IR Playbook"]
    end

    A1 -->|"HTTPS :32517<br/>(Token + CA Pin)"| M1
    A2 & A3 & A4 -->|"UDP/TCP :32513"| V1
    V1 -->|"1:{loc}:{payload}"| S1 --> WA -->|"HTTPS :1517"| M1
    M1 -->|"Native Bulk TLS :9200"| I1 --> D1
    G1 -.->|"Reconcile / Drift Audit"| I1
    G1 -.->|"Saved Objects"| D1
    H1 -.->|"Check &amp; Bulk Metrics"| I1
    T1 -.->|"Hunt &amp; Gap Analysis"| I1
```

---

## Measured Engineering Highlights

| Pillar | Key Metric / Empirical Outcome | Deep-Dive |
| --- | --- | --- |
| **Zero-Disk High-EPS Relay** | **`3,000+ EPS`** sustained (peak `~3,504 EPS`), **`100%` delivery (`88,800/88,800`, 0 loss)** using **`0.30 CPU / 60 Mi RAM`** and **`0 bytes` disk I/O** | [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) |
| **Percolator Detection Under Load** | **`100%` recall (`20/20` WAF + SQLi attacks)**, **`0` false positives**, **`~23s` latency** during 120s ~3,000 EPS load (`444,622` docs = `~369 B/doc` `zstd`, `37%` JVM heap) | [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) |
| **GitOps SIEM-as-Code** | **`9` component layers (`21` live resources)** reconciled idempotently with zero external Python deps, Terraform-style exit codes (`0/1/2`), CI PR gate & least-privilege RBAC | [`siem-as-code/README.md`](siem-as-code/README.md) |
| **SOC/SRE Self-Monitoring** | PSS `restricted` CronJob (`UID 65534`, `readOnlyRootFilesystem`, `automountServiceAccountToken: false`, `~32 Mi RAM`) catching silent log sources & real `yellow -> green` shard drift | [`health-sentinel/README.md`](health-sentinel/README.md) |
| **Ubuntu APT Kill Chain & IR** | **`6/6 (100%)` MITRE ATT&CK forensic timeline** via `auditd`, identified **`85%` Ubuntu MOTD login noise (`549/645`)**, exposed **2 built-in detector gaps** (`T1003.008`, `T1053.003`) + NIST CSF 2.0 IR playbook | [`threat-hunting/README.md`](threat-hunting/README.md) |

---

## Repository Map & Documentation Hub

| Path | Role | Documentation |
| --- | --- | --- |
| [`k8s/`](k8s/) | Core Wazuh 5.0 Kubernetes manifests, configs (`opensearch.yml`, `wazuh-manager.conf`, `vector.yaml`), RBAC & bootstrap scripts | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| [`siem-as-code/`](siem-as-code/) | Declarative OpenSearch pipelines, ISM retention, RBAC, index patterns, custom ESXi decoders, Sigma rule/detector & `reconcile.py` | [`siem-as-code/README.md`](siem-as-code/README.md) |
| [`health-sentinel/`](health-sentinel/) | Hardened Kubernetes CronJob monitoring silent-source SLAs, JVM heap/disk/rejections, detector liveness & native dashboard metrics | [`health-sentinel/README.md`](health-sentinel/README.md) |
| [`threat-hunting/`](threat-hunting/) | MITRE ATT&CK `auditd` ruleset, self-cleaning 5-stage Ubuntu APT simulator, `hunt_timeline.py` gap analyzer & IR playbook | [`threat-hunting/README.md`](threat-hunting/README.md) · [`IR-PLAYBOOK`](threat-hunting/IR-PLAYBOOK-LINUX-APT.md) |
| [`docs/`](docs/) | Deep-dive architecture guide, port allocation, custom decoders & full 3,000+ EPS benchmark report | [`ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`BENCHMARKS.md`](docs/BENCHMARKS.md) |
| [`.github/`](.github/) | Mandatory `CODEOWNERS` review + GitHub Actions CI (`secret scan`, `bash -n`, `py_compile`, `reconcile --validate`, `vector validate`, YAML lint) | [`siem-gitops.yml`](.github/workflows/siem-gitops.yml) |

---

## Security Trade-offs & Production Hardening Summary

| Lab Design Choice | Why Used in Single-Node Lab | Production Equivalent |
| --- | --- | --- |
| `hostNetwork: true` on Syslog Relay | Eliminates stale kube-proxy UDP `conntrack` drops on pod restart | Dedicated tainted ingress nodes + Cilium/host firewall allowlists + TLS syslog (RFC 5425) |
| Core pods start as `root` -> drop to `101:101` | Required by Wazuh 5.0 `resolve-credentials --prestart` | Keep `automountServiceAccountToken: false` (enforced) + strict namespace NetworkPolicies |
| Privileged `vm.max_map_count` initContainer | Single-node lab convenience for OpenSearch | Set `vm.max_map_count=262144` via host OS / Talos MachineConfig sysctl and remove initContainer |
| Local `update-secrets.sh` + gitignored `secrets/` | Fast, idempotent lab PKI & random credential bootstrap | **cert-manager** + **External Secrets Operator (ESO)** / HashiCorp Vault |
| Single-node `local-path` PVCs | Minimal lab footprint | 3-node OpenSearch cluster, replicated NVMe/SSD storage & automated S3 snapshots |

---

## License

Released under the [MIT License](LICENSE).
