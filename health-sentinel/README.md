# Wazuh Health Sentinel — SIEM Self-Monitoring & Native Observability

**"Who monitors the SIEM?"** — [`sentinel.py`](sentinel.py) is a zero-dependency Python 3 SOC & SRE observability tool running every 5 minutes as a hardened Kubernetes `CronJob` ([`cronjob.yaml`](cronjob.yaml)) in namespace `wazuh-v5` (~9–10s runtime, ~32 Mi RAM).

---

## 1. Architecture & Telemetry Flow

```mermaid
flowchart TB
    subgraph K8s["Hardened CronJob (namespace: wazuh-v5)"]
        CJ["CronJob: wazuh-health-sentinel<br/>Schedule: */5 * * * *<br/>Image: python:3.12-alpine<br/>PSS restricted (UID 65534, RO rootfs,<br/>automountServiceAccountToken: false)"]
        CM["ConfigMap<br/>wazuh-health-sentinel-script<br/>(/opt/sentinel/sentinel.py RO)"]
        SEC["Secret: indexer-cred<br/>(INDEXER_USER &amp; PASSWORD)"]
    end

    subgraph Checks["sentinel.py Check Suites (OpenSearch :9200)"]
        C1["1. Silent Log Sources<br/>POST /{stream}/_search<br/>max(@timestamp) + last_5m EPS"]
        C2["2. OpenSearch Health &amp; Backpressure<br/>GET /_cluster/health<br/>GET /_nodes/stats/jvm,fs,thread_pool"]
        C3["3. Detector Liveness &amp; Digest<br/>GET /.opensearch-sap-detectors-config<br/>POST /wazuh-findings-v5-*/_search"]
    end

    subgraph Outputs["Outputs &amp; Native Visualization"]
        O1["Structured JSON / Human Logs<br/>Exit 0 (OK/WARN) | Exit 1 (CRIT)"]
        O2["Bulk Telemetry (POST /_bulk)<br/>siem-health-metrics-YYYY.MM<br/>(summary | log_source | detector)"]
        O3["Wazuh Dashboard (:5601)<br/>Index Pattern: siem-health-metrics*"]
        O4["Optional Webhook Alert<br/>(ALERT_WEBHOOK_URL on WARN/CRIT)"]
    end

    CM --> CJ
    SEC --> CJ
    CJ --> C1
    CJ --> C2
    CJ --> C3
    C1 & C2 & C3 --> O1
    C1 & C2 & C3 --> O2 --> O3
    C1 & C2 & C3 -.->|"If WARN/CRIT &amp; URL set"| O4
```

---

## 2. Monitoring Suites, SLAs & Real SRE Catch

### 1. Silent Log Source Detection (Per-Stream Freshness SLA)
Detects silent ingestion failures (broken firewall remote logging, expired token, stale NAT rule) even when every Kubernetes pod reports `Running`. Overridable via `SENTINEL_SOURCES_JSON`:

| Source Name | Target Data Stream | Freshness SLA | Severity on Breach | Metrics Tracked |
| --- | --- | --- | --- | --- |
| `pfsense-firewall` | `wazuh-events-v5-network-activity-pfsense` | `<= 10m` | `CRIT` | `age_minutes`, `events_5m`, `eps_5m`, `total_docs` |
| `vmware-esxi` | `wazuh-events-v5-system-activity-esxi` | `<= 15m` | `CRIT` | `age_minutes`, `events_5m`, `eps_5m`, `total_docs` |
| `linux-auditd-system` | `wazuh-events-v5-system-activity` | `<= 70m` | `CRIT` | `age_minutes`, `events_5m`, `eps_5m`, `total_docs` |
| `cloudflare-dummy-stream` | `wazuh-events-v5-cloud-services-cloudflare` | `<= 60m` | `WARN` *(non-24/7 lab sim)* | `age_minutes`, `events_5m`, `eps_5m`, `total_docs` |

### 2. OpenSearch Health & Backpressure
- `/_cluster/health`: `green` → `OK`, `yellow` → `WARN`, `red` → `CRIT`.
- **JVM Heap:** `HEAP_WARN_PCT=80`, `HEAP_CRIT_PCT=90`.
- **Disk Usage:** `DISK_WARN_PCT=80`, `DISK_CRIT_PCT=85` (early warning well before OpenSearch's 95% flood-stage read-only watermark).
- **Thread Pools:** `CRIT` on any `write.rejected > 0` or `search.rejected > 0`.

### 3. Detector Liveness & Deduplicated Findings Digest
- Queries `/.opensearch-sap-detectors-config/_search` to ensure required Security Analytics detectors (`Cloudflare-WAF-Detector`, `auditd`, `linux`) exist and remain `enabled: true`.
- Aggregates recent `wazuh-findings-v5-*` alerts by `(wazuh.integration.name, event.action)` to avoid alert fatigue during alert storms.

### 4. Native Wazuh Dashboard Metrics (`siem-health-metrics-YYYY.MM`)
Bulk-indexes monthly time-series documents with three `doc_type` schemas (`summary`, `log_source`, `detector`) visualized natively via Index Pattern `siem-health-metrics*` (`--setup-dashboard`, also tracked in `siem-as-code/opensearch/index-patterns.json`).

> **Real SRE Catch:** On its very first run after auto-creating `siem-health-metrics-2026.12`, `sentinel.py` immediately flagged `cluster_status=yellow (unassigned=1)` caused by OpenSearch's default `replicas: 1`, leading to a `siem-health-metrics-template` (`replicas: 0`, `zstd`) that restored `green`.

*(Architecture Note: In large multi-cluster production estates, Prometheus + Grafana excels at long-term infrastructure time-series metrics, while `wazuh-health-sentinel` cleanly encapsulates SIEM-specific cross-API business logic at ~32 Mi RAM and can feed native dashboards or expose Prometheus metrics.)*

---

## 3. Kubernetes Hardening (Pod Security Standards `restricted`)
- Dedicated `ServiceAccount/wazuh-health-sentinel` with **`automountServiceAccountToken: false`** (zero K8s API access).
- `runAsNonRoot: true`, UID/GID `65534` (`nobody`), **`readOnlyRootFilesystem: true`**, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`.
- `concurrencyPolicy: Forbid` (prevents overlapping pileups if OpenSearch slows down), `backoffLimit: 1`, `activeDeadlineSeconds: 60`, limits `100m CPU / 64Mi RAM`.
- Credentials injected via `secretKeyRef` (`Secret/indexer-cred`); optional `ALERT_WEBHOOK_URL` for Slack/Discord/Telegram/SOAR alerts.

---

## 4. Deployment & Testing

Deployed automatically by `./deploy.sh up`, or standalone:
```bash
cd ./health-sentinel

# 1. Run locally & register `siem-health-metrics*` Index Pattern in Wazuh Dashboard
python3 sentinel.py --setup-dashboard

# 2. Load sentinel.py into ConfigMap & apply hardened CronJob
kubectl -n wazuh-v5 create configmap wazuh-health-sentinel-script \
  --from-file=sentinel.py=sentinel.py \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f cronjob.yaml

# 3. Trigger an immediate manual run & inspect structured JSON logs
kubectl -n wazuh-v5 create job --from=cronjob/wazuh-health-sentinel sentinel-manual-1
kubectl -n wazuh-v5 wait --for=condition=complete job/sentinel-manual-1 --timeout=60s
kubectl -n wazuh-v5 logs job/sentinel-manual-1
```
