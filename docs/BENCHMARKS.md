# High-EPS Ingestion & Detection Under Load Benchmarks

> **Methodology Scope:** These are **controlled short-duration lab benchmarks (30s and 120s)** executed on a single-node Talos Linux Kubernetes cluster (`wazuh-indexer-0` with `-Xms1g -Xmx1g` JVM heap) to validate pipeline correctness, backpressure behavior, memory efficiency, and OpenSearch Security Analytics Percolator recall under ~3,000 EPS bursts. Sustained 24x7 production workloads at 3,000+ EPS require multi-node Indexer/Manager sizing and dedicated NVMe/SSD IOPS headroom (see Section 4).

---

## 1. Benchmark 1 — 3,000 EPS Ingestion Accuracy (`30s`)

To validate whether the zero-disk **Vector 0.64 → Unix DGRAM → Wazuh Agent 5.0 → Manager Direct Indexing → OpenSearch 3.6** pipeline sustains high-volume ingestion without drops, a Python monotonic-clock pacing generator (`10 ticks/sec`) streamed ~2.5 KB Cloudflare Logpush JSON payloads from an external load-generator VM (`198.51.100.20`) through `rsyslog` (`imfile` + `omfwd` raw JSON template `%msg%\n`) over TCP `:32513` into `wazuh-syslog-relay`.

| Metric | Measured Result |
| --- | --- |
| **Baseline Docs in Stream** | `3,002` |
| **Total Events Sent** | **`88,800`** events in `30.0s` (Avg `2,956.8 EPS`, 5s peak indexed rate **`~3,504 EPS`**) |
| **Expected vs. Actual Indexed Docs** | `91,802` expected vs. **`91,802` actual** (`+88,800` in `.ds-wazuh-events-v5-cloud-services-cloudflare-000001`) |
| **End-to-End Delivery Rate** | **`100%`** (`0` lost events) |
| **Storage Efficiency (`zstd`)** | ~`255 MB` raw JSON → **`56.6 MB`** stored (~616 bytes/doc before full segment merge) |
| **OpenSearch `write` Thread Pool** | `queue: 0`, `rejected: 0` |
| **Errors / Drops (Vector, Agent, Manager)** | **`0`** |

---

## 2. Benchmark 2 — Needle-in-a-Haystack Detection Under Load (`120s` @ ~3,000 EPS)

Because Wazuh 5.0 executes detection rules inside **Wazuh Indexer (OpenSearch Security Analytics Percolator)** rather than on the Manager, detection recall, latency, and Indexer stability were tested under concurrent ~3,000 EPS bulk indexing.

### Custom Rule & Detector Tested
- **Custom Sigma Rule ([`cloudflare-waf-block.json`](../siem-as-code/detection-as-code/rules/cloudflare-waf-block.json), MITRE `T1190`, level `high`):**
  - `Selection_1`: `event.action = "http-blocked"` *(mapped from Cloudflare `"SecurityActions": ["block"]` via Vector VRL)*
  - `Selection_2`: `url.original|contains = "UNION SELECT"`
  - `Condition`: `Selection_1 or Selection_2`
- **Custom Detector ([`cloudflare-waf-detector.json`](../siem-as-code/detection-as-code/detectors/cloudflare-waf-detector.json)):** Targets `wazuh-events-v5-cloud-services-cloudflare` on a `1 minute` Percolator schedule.

### Measured Results (`120s` Baseline + 20 Injected Attacks)
While streaming ~3,000 EPS of benign Cloudflare traffic for 2 minutes (~352,800 new events), exactly **20 attack events** (`10` WAF `block` + `10` SQLi `UNION SELECT`) were injected mid-run:

| Metric | Measured Result |
| --- | --- |
| **Total Events in Stream (Post-Run)** | **`444,622` docs** = **`164.1 MB`** post-merge `zstd` (**~369 bytes/doc** incl. WCS + GeoIP + ASN) |
| **Injected Attacks Indexed** | `10` WAF Block (`http-blocked`) + `10` SQLi (`UNION SELECT`) = **`20`** |
| **Findings Generated (`wazuh-findings-v5-cloud-services`)** | **`20 / 20`** (`10` WAF Block + `10` SQLi, `86.3 KB`) |
| **Detection Recall / False Positives** | **`100%` Recall** \| **`0` False Positives** |
| **End-to-End Detection Latency** | **`~23 seconds`** (well within the 1-minute detector schedule) |
| **OpenSearch `write` & `search` Pools** | `write`: `queue: 0`, `rejected: 0` \| `search`: `queue: 0`, `rejected: 0` |

---

## 3. Resource Utilization (3,000 EPS + Active Percolator vs. Idle)

| Pod / Container | Peak Under ~3,000 EPS + Active Detection | Post-Burst Idle |
| --- | --- | --- |
| `wazuh-syslog-relay` → `vector` | **`242m`** *(0.24 core)* / **`39 Mi`** | `2m` / `38 Mi` |
| `wazuh-syslog-relay` → `wazuh-agent` | **`58m`** *(0.06 core)* / **`21 Mi`** | `8m` / `19 Mi` |
| `wazuh-manager-master-0` | **`953m`** *(0.95 core)* / **`1.27 Gi`** | `28m` / `1.08 Gi` |
| `wazuh-indexer-0` (1 GB JVM Heap) | **`1,540m`** *(1.54 cores)* / **`2.70 Gi`** (JVM Heap **`37%`**) | `13m` / `2.81 Gi` |
| `wazuh-dashboard` | `34m` / `250 Mi` | `1m` / `226 Mi` |

---

## 4. Production Scaling & Transport Takeaways
- **Relay Efficiency:** The zero-disk relay consumed only **0.30 CPU cores and 60 MiB RAM** at ~3,000 EPS (`0 bytes` disk I/O), comfortably handling 3,000–5,000+ EPS per pod.
- **TCP vs. UDP Above MTU:** For verbose JSON/WAF payloads exceeding Ethernet MTU (1,500 bytes), forward via **TCP `:32513`** rather than UDP to avoid IP fragmentation and kernel `rmem` buffer drops.
- **Production Sizing for 24x7 3,000+ EPS:**
  - **Wazuh Indexer:** 3-node OpenSearch cluster, 4–8 GB+ JVM heap per node, dedicated NVMe/SSD storage, and automated S3 snapshots.
  - **Wazuh Manager:** Horizontal Manager Worker replicas behind the `wazuh-manager` / `wazuh` services.
  - **Multi-Site / Multi-Tenant Deployments:** Place lightweight relays inside each site LAN so unencrypted syslog stays local and WAN traffic travels encrypted over HTTPS `:32517`.
