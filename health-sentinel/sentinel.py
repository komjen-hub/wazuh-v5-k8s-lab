#!/usr/bin/env python3
"""
Lab 2: Wazuh 5.0 SIEM Health Sentinel ("Who Monitors the SIEM?").

Production-style SOC & SRE observability tool (Python 3 stdlib only) designed to
run both locally as a CLI and inside Kubernetes as a hardened CronJob:

  1. Silent Log Source Detection   — verifies per-stream ingestion freshness (SLA)
  2. OpenSearch Node & Backpressure — cluster health, JVM heap %, disk %, rejected pools
  3. Detector Liveness              — ensures critical Security Analytics detectors stay enabled
  4. Deduplicated Findings Digest   — summarizes recent findings per (integration, rule)
  5. Structured Alerting            — JSON/human output + optional Webhook delivery

Exit codes:
  0 -> HEALTHY (or WARN without --fail-on-warn)
  1 -> CRITICAL (or execution error)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Default monitoring policy (override via SENTINEL_CONFIG_JSON env var if desired)
DEFAULT_LOG_SOURCES = [
    {
        "name": "pfsense-firewall",
        "index": "wazuh-events-v5-network-activity-pfsense",
        "max_silent_minutes": 10,
        "severity_on_silent": "CRIT",
    },
    {
        "name": "vmware-esxi",
        "index": "wazuh-events-v5-system-activity-esxi",
        "max_silent_minutes": 15,
        "severity_on_silent": "CRIT",
    },
    {
        "name": "linux-auditd-system",
        "index": "wazuh-events-v5-system-activity",
        "max_silent_minutes": 70,
        "severity_on_silent": "CRIT",
    },
    {
        "name": "cloudflare-dummy-stream",
        "index": "wazuh-events-v5-cloud-services-cloudflare",
        "max_silent_minutes": 60,
        "severity_on_silent": "WARN",  # Dummy simulator is not 24/7
    },
]

REQUIRED_DETECTORS = ("Cloudflare-WAF-Detector", "auditd", "linux")

HEAP_WARN_PCT = int(os.getenv("HEAP_WARN_PCT", "80"))
HEAP_CRIT_PCT = int(os.getenv("HEAP_CRIT_PCT", "90"))
DISK_WARN_PCT = int(os.getenv("DISK_WARN_PCT", "80"))
DISK_CRIT_PCT = int(os.getenv("DISK_CRIT_PCT", "85"))


@dataclass
class CheckResult:
    category: str
    target: str
    status: str  # OK | WARN | CRIT
    message: str
    metrics: dict[str, Any] = field(default_factory=dict)


class OpenSearchClient:
    def __init__(self, base_url: str, user: str, password: str, verify_tls: bool = False):
        self.base_url = base_url.rstrip("/")
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        }
        self.ssl_ctx = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()

    def request(self, method: str, path: str, body: Any = None, raw_body: str | None = None, content_type: str = "application/json") -> tuple[int, Any]:
        url = f"{self.base_url}{path}"
        headers = dict(self.headers)
        headers["Content-Type"] = content_type
        if raw_body is not None:
            data = raw_body.encode("utf-8")
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
        else:
            data = None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=15) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                payload = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                payload = {"raw": raw}
            return exc.code, payload


def discover_service_url(namespace: str, service: str, port: int) -> str:
    ip = subprocess.check_output(
        ["kubectl", "-n", namespace, "get", "svc", service, "-o", "jsonpath={.spec.clusterIP}"],
        text=True,
        stderr=subprocess.DEVNULL,
    ).strip()
    return f"https://{ip}:{port}"


def load_env_password() -> str:
    if os.getenv("WAZUH_INDEXER_ADMIN_PASSWORD"):
        return os.environ["WAZUH_INDEXER_ADMIN_PASSWORD"]
    env_file = Path(__file__).resolve().parent.parent / "secrets" / "credentials" / "indexer.env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="):
                return line.split("=", 1)[1].strip()
    return ""


# ---------------------------------------------------------------------------
# Check 1: Silent Log Sources (Freshness SLA per Data Stream)
# ---------------------------------------------------------------------------

def check_silent_sources(client: OpenSearchClient, sources: list[dict[str, Any]]) -> list[CheckResult]:
    results: list[CheckResult] = []
    now = datetime.now(timezone.utc)

    for src in sources:
        name = src["name"]
        index = src["index"]
        sla_min = int(src["max_silent_minutes"])
        sev = src.get("severity_on_silent", "CRIT")

        code, body = client.request(
            "POST",
            f"/{index}/_search",
            {
                "size": 0,
                "aggs": {
                    "latest_ts": {"max": {"field": "@timestamp"}},
                    "last_5m": {"filter": {"range": {"@timestamp": {"gte": "now-5m"}}}},
                },
            },
        )
        if code == 404:
            results.append(CheckResult("silent_source", name, sev, f"data stream '{index}' does not exist", {"index": index}))
            continue
        if code != 200:
            results.append(CheckResult("silent_source", name, "CRIT", f"query failed (HTTP {code})", {"index": index}))
            continue

        aggs = body.get("aggregations", {})
        latest_ms = aggs.get("latest_ts", {}).get("value")
        last_5m_cnt = aggs.get("last_5m", {}).get("doc_count", 0)
        total_docs = body.get("hits", {}).get("total", {}).get("value", 0)

        if latest_ms is None:
            results.append(
                CheckResult("silent_source", name, sev, f"no events ever indexed in '{index}'", {"total_docs": 0})
            )
            continue

        latest_dt = datetime.fromtimestamp(latest_ms / 1000.0, tz=timezone.utc)
        age_min = round((now - latest_dt).total_seconds() / 60.0, 1)
        eps_5m = round(last_5m_cnt / 300.0, 2)
        metrics = {
            "index": index,
            "age_minutes": age_min,
            "sla_minutes": sla_min,
            "events_last_5m": last_5m_cnt,
            "avg_eps_5m": eps_5m,
            "total_docs": total_docs,
            "latest_event_utc": latest_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        if age_min > sla_min:
            results.append(
                CheckResult(
                    "silent_source",
                    name,
                    sev,
                    f"SILENT for {age_min}m (SLA <= {sla_min}m; last={metrics['latest_event_utc']})",
                    metrics,
                )
            )
        else:
            results.append(
                CheckResult(
                    "silent_source",
                    name,
                    "OK",
                    f"active (last {age_min}m ago, {last_5m_cnt} events/5m ≈ {eps_5m} EPS)",
                    metrics,
                )
            )
    return results


# ---------------------------------------------------------------------------
# Check 2: OpenSearch Cluster Health, JVM Heap, Disk & Backpressure Queues
# ---------------------------------------------------------------------------

def check_indexer_health(client: OpenSearchClient) -> list[CheckResult]:
    results: list[CheckResult] = []

    code, health = client.request("GET", "/_cluster/health")
    if code != 200:
        return [CheckResult("indexer_health", "cluster", "CRIT", f"cannot reach OpenSearch (HTTP {code})")]

    cl_status = health.get("status", "unknown")
    st = "OK" if cl_status == "green" else ("WARN" if cl_status == "yellow" else "CRIT")
    results.append(
        CheckResult(
            "indexer_health",
            "cluster_status",
            st,
            f"status={cl_status}, nodes={health.get('number_of_nodes')}, active_shards={health.get('active_shards')}, unassigned={health.get('unassigned_shards')}",
            {
                "status": cl_status,
                "nodes": health.get("number_of_nodes"),
                "active_shards": health.get("active_shards"),
                "unassigned_shards": health.get("unassigned_shards"),
            },
        )
    )

    ncode, nstats = client.request("GET", "/_nodes/stats/jvm,fs,thread_pool")
    if ncode != 200:
        results.append(CheckResult("indexer_health", "node_stats", "CRIT", f"failed to read node stats (HTTP {ncode})"))
        return results

    for _, node in nstats.get("nodes", {}).items():
        nname = node.get("name", "unknown")

        # JVM Heap
        heap_pct = node.get("jvm", {}).get("mem", {}).get("heap_used_percent", 0)
        h_st = "CRIT" if heap_pct >= HEAP_CRIT_PCT else ("WARN" if heap_pct >= HEAP_WARN_PCT else "OK")
        results.append(
            CheckResult(
                "indexer_health",
                f"{nname}/jvm_heap",
                h_st,
                f"heap_used={heap_pct}% (warn>={HEAP_WARN_PCT}%, crit>={HEAP_CRIT_PCT}%)",
                {"heap_used_percent": heap_pct},
            )
        )

        # Disk usage
        fs_tot = node.get("fs", {}).get("total", {})
        total_b = fs_tot.get("total_in_bytes", 0)
        avail_b = fs_tot.get("available_in_bytes", 0)
        used_pct = round(((total_b - avail_b) / total_b) * 100.0, 1) if total_b > 0 else 0.0
        d_st = "CRIT" if used_pct >= DISK_CRIT_PCT else ("WARN" if used_pct >= DISK_WARN_PCT else "OK")
        results.append(
            CheckResult(
                "indexer_health",
                f"{nname}/disk",
                d_st,
                f"disk_used={used_pct}% (warn>={DISK_WARN_PCT}%, crit>={DISK_CRIT_PCT}%, flood_stage=95%)",
                {"disk_used_percent": used_pct, "avail_gb": round(avail_b / (1024**3), 1)},
            )
        )

        # Write & Search thread pool rejections (backpressure indicator)
        tp = node.get("thread_pool", {})
        w_rej = tp.get("write", {}).get("rejected", 0)
        s_rej = tp.get("search", {}).get("rejected", 0)
        w_q = tp.get("write", {}).get("queue", 0)
        s_q = tp.get("search", {}).get("queue", 0)
        tp_st = "CRIT" if (w_rej > 0 or s_rej > 0) else "OK"
        results.append(
            CheckResult(
                "indexer_health",
                f"{nname}/thread_pools",
                tp_st,
                f"write(queue={w_q}, rejected={w_rej}) | search(queue={s_q}, rejected={s_rej})",
                {"write_queue": w_q, "write_rejected": w_rej, "search_queue": s_q, "search_rejected": s_rej},
            )
        )

    return results


# ---------------------------------------------------------------------------
# Check 3: Detector Liveness & Deduplicated Findings Digest
# ---------------------------------------------------------------------------

def check_detectors_and_findings(client: OpenSearchClient, digest_minutes: int) -> tuple[list[CheckResult], list[dict[str, Any]]]:
    results: list[CheckResult] = []
    code, body = client.request("GET", "/.opensearch-sap-detectors-config/_search?size=100")
    det_enabled: dict[str, bool] = {}
    if code == 200:
        for hit in body.get("hits", {}).get("hits", []):
            det = hit.get("_source", {}).get("detector", {})
            if det.get("name"):
                det_enabled[det["name"]] = bool(det.get("enabled"))

    for req_det in REQUIRED_DETECTORS:
        if req_det not in det_enabled:
            results.append(CheckResult("detector_liveness", req_det, "CRIT", "required detector missing"))
        elif not det_enabled[req_det]:
            results.append(CheckResult("detector_liveness", req_det, "CRIT", "required detector is DISABLED"))
        else:
            results.append(CheckResult("detector_liveness", req_det, "OK", "enabled=True"))

    # Deduplicated findings digest over last N minutes (anti alert-fatigue)
    fcode, fbody = client.request(
        "POST",
        "/wazuh-findings-v5-*/_search",
        {
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": f"now-{digest_minutes}m"}}},
            "aggs": {
                "by_integration": {
                    "terms": {"field": "wazuh.integration.name", "size": 20},
                    "aggs": {
                        "by_action": {
                            "terms": {"field": "event.action", "size": 10}
                        }
                    },
                }
            },
        },
    )
    digest: list[dict[str, Any]] = []
    if fcode == 200:
        total_f = fbody.get("hits", {}).get("total", {}).get("value", 0)
        for ib in fbody.get("aggregations", {}).get("by_integration", {}).get("buckets", []):
            actions = {ab["key"]: ab["doc_count"] for ab in ib.get("by_action", {}).get("buckets", [])}
            digest.append({"integration": ib["key"], "count": ib["doc_count"], "actions": actions})
        results.append(
            CheckResult(
                "findings_digest",
                f"last_{digest_minutes}m",
                "OK",
                f"{total_f} findings deduplicated into {len(digest)} group(s)",
                {"total_findings": total_f, "groups": digest},
            )
        )

    return results, digest


def send_webhook(webhook_url: str, report: dict[str, Any]) -> None:
    payload = {
        "source": "wazuh-health-sentinel",
        "overall_status": report["overall_status"],
        "timestamp_utc": report["timestamp_utc"],
        "summary": report["summary"],
        "alerts": [c for c in report["checks"] if c["status"] != "OK"],
    }
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "wazuh-health-sentinel/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10):
        pass


def publish_metrics_to_opensearch(
    client: OpenSearchClient,
    index_prefix: str,
    report: dict[str, Any],
) -> tuple[bool, str]:
    """Index structured time-series health telemetry into OpenSearch for Wazuh Dashboard visualization."""
    ts = report["timestamp_utc"]
    index_name = f"{index_prefix}-{ts[:7].replace('-', '.')}"
    score_map = {"OK": 0, "WARN": 1, "CRIT": 2}

    docs: list[dict[str, Any]] = []

    # 1. Summary document (cluster KPIs)
    summary_doc: dict[str, Any] = {
        "@timestamp": ts,
        "doc_type": "summary",
        "overall_status": report["overall_status"],
        "overall_score": score_map.get(report["overall_status"], 2),
        "checks_ok": report["summary"]["OK"],
        "checks_warn": report["summary"]["WARN"],
        "checks_crit": report["summary"]["CRIT"],
        "indexer": {},
        "findings": {"total_recent": 0},
    }

    for c in report["checks"]:
        cat = c["category"]
        m = c.get("metrics", {})
        if cat == "silent_source":
            docs.append({
                "@timestamp": ts,
                "doc_type": "log_source",
                "source": {
                    "name": c["target"],
                    "index": m.get("index", ""),
                    "status": c["status"],
                    "status_score": score_map.get(c["status"], 2),
                    "age_minutes": m.get("age_minutes"),
                    "sla_minutes": m.get("sla_minutes"),
                    "events_5m": m.get("events_last_5m", 0),
                    "eps_5m": m.get("avg_eps_5m", 0.0),
                    "total_docs": m.get("total_docs", 0),
                },
            })
        elif cat == "detector_liveness":
            docs.append({
                "@timestamp": ts,
                "doc_type": "detector",
                "detector": {
                    "name": c["target"],
                    "status": c["status"],
                    "enabled": c["status"] == "OK",
                },
            })
        elif cat == "indexer_health":
            if c["target"] == "cluster_status":
                summary_doc["indexer"]["cluster_status"] = m.get("status")
                summary_doc["indexer"]["active_shards"] = m.get("active_shards", 0)
                summary_doc["indexer"]["unassigned_shards"] = m.get("unassigned_shards", 0)
            elif c["target"].endswith("/jvm_heap"):
                summary_doc["indexer"]["heap_percent"] = m.get("heap_used_percent", 0)
            elif c["target"].endswith("/disk"):
                summary_doc["indexer"]["disk_percent"] = m.get("disk_used_percent", 0.0)
                summary_doc["indexer"]["avail_gb"] = m.get("avail_gb", 0.0)
            elif c["target"].endswith("/thread_pools"):
                summary_doc["indexer"]["write_queue"] = m.get("write_queue", 0)
                summary_doc["indexer"]["write_rejected"] = m.get("write_rejected", 0)
                summary_doc["indexer"]["search_queue"] = m.get("search_queue", 0)
                summary_doc["indexer"]["search_rejected"] = m.get("search_rejected", 0)
        elif cat == "findings_digest":
            summary_doc["findings"]["total_recent"] = m.get("total_findings", 0)

    docs.insert(0, summary_doc)

    # Single bulk NDJSON request
    ndjson_lines: list[str] = []
    for d in docs:
        ndjson_lines.append(json.dumps({"index": {"_index": index_name}}))
        ndjson_lines.append(json.dumps(d))
    bulk_body = "\n".join(ndjson_lines) + "\n"

    code, resp = client.request("POST", "/_bulk", raw_body=bulk_body, content_type="application/x-ndjson")
    if code not in (200, 201) or (isinstance(resp, dict) and resp.get("errors")):
        return False, f"bulk failed (HTTP {code}): {str(resp)[:200]}"
    return True, f"indexed {len(docs)} telemetry docs into '{index_name}'"


def ensure_dashboard_index_pattern(dashboard_url: str, user: str, password: str, index_prefix: str) -> tuple[bool, str]:
    """Create/update the Wazuh Dashboard Index Pattern for siem-health-metrics-*."""
    dash = OpenSearchClient(dashboard_url, user, password)
    dash.headers["osd-xsrf"] = "true"
    pid = index_prefix
    code, resp = dash.request(
        "POST",
        f"/api/saved_objects/index-pattern/{pid}?overwrite=true",
        {"attributes": {"title": f"{index_prefix}*", "timeFieldName": "@timestamp"}},
    )
    if code in (200, 201):
        return True, f"index pattern '{index_prefix}*' ready in Wazuh Dashboard"
    return False, f"HTTP {code}: {str(resp)[:200]}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Wazuh 5.0 SIEM Health Sentinel")
    parser.add_argument("--indexer-url", default=os.getenv("INDEXER_URL", ""), help="OpenSearch URL")
    parser.add_argument("--dashboard-url", default=os.getenv("DASHBOARD_URL", ""), help="Wazuh Dashboard URL (for --setup-dashboard)")
    parser.add_argument("--namespace", default=os.getenv("WAZUH_NAMESPACE", "wazuh-v5"), help="K8s namespace for fallback discovery")
    parser.add_argument("--user", default=os.getenv("INDEXER_USER", "admin"), help="OpenSearch username")
    parser.add_argument("--digest-minutes", type=int, default=15, help="Findings digest lookback window (minutes)")
    parser.add_argument("--publish-index", default=os.getenv("PUBLISH_INDEX", "siem-health-metrics"), help="OpenSearch index prefix to store telemetry (empty string disables)")
    parser.add_argument("--setup-dashboard", action="store_true", help="Create/update the siem-health-metrics* Index Pattern in Wazuh Dashboard")
    parser.add_argument("--format", choices=("human", "json"), default=os.getenv("OUTPUT_FORMAT", "human"))
    parser.add_argument("--fail-on-warn", action="store_true", help="Exit 1 on WARN as well as CRIT")
    args = parser.parse_args()

    password = load_env_password()
    if not password:
        print("[ERROR] Missing WAZUH_INDEXER_ADMIN_PASSWORD", file=sys.stderr)
        return 1

    indexer_url = args.indexer_url or discover_service_url(args.namespace, "wazuh-indexer", 9200)
    sources = json.loads(os.environ["SENTINEL_SOURCES_JSON"]) if os.getenv("SENTINEL_SOURCES_JSON") else DEFAULT_LOG_SOURCES

    client = OpenSearchClient(indexer_url, args.user, password)
    checks: list[CheckResult] = []
    checks.extend(check_silent_sources(client, sources))
    checks.extend(check_indexer_health(client))
    det_checks, digest = check_detectors_and_findings(client, args.digest_minutes)
    checks.extend(det_checks)

    counts = {"OK": 0, "WARN": 0, "CRIT": 0}
    for c in checks:
        counts[c.status] = counts.get(c.status, 0) + 1

    overall = "CRIT" if counts["CRIT"] > 0 else ("WARN" if counts["WARN"] > 0 else "OK")
    report = {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "indexer_url": indexer_url,
        "overall_status": overall,
        "summary": counts,
        "checks": [asdict(c) for c in checks],
        "findings_digest": digest,
    }

    pub_msg = ""
    if args.publish_index:
        ok_pub, pub_msg = publish_metrics_to_opensearch(client, args.publish_index, report)
        report["telemetry_publish"] = {"ok": ok_pub, "detail": pub_msg}

    if args.setup_dashboard and args.publish_index:
        dash_url = args.dashboard_url or discover_service_url(args.namespace, "wazuh-dashboard", 5601)
        ok_dash, dash_msg = ensure_dashboard_index_pattern(dash_url, args.user, password, args.publish_index)
        report["dashboard_setup"] = {"ok": ok_dash, "detail": dash_msg}

    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(f"=== Wazuh 5.0 Health Sentinel [{overall}] ({report['timestamp_utc']}) ===")
        print(f"Target: {indexer_url}\n")
        for c in checks:
            print(f"[{c.status:4s}] {c.category:17s} | {c.target:28s} | {c.message}")
        print(f"\nSummary: OK={counts['OK']}  WARN={counts['WARN']}  CRIT={counts['CRIT']}")
        if pub_msg:
            print(f"[OPENSEARCH] {pub_msg}")
        if args.setup_dashboard and "dashboard_setup" in report:
            print(f"[DASHBOARD ] {report['dashboard_setup']['detail']}")

    webhook_url = os.getenv("ALERT_WEBHOOK_URL", "").strip()
    if webhook_url and overall in ("WARN", "CRIT"):
        try:
            send_webhook(webhook_url, report)
            if args.format == "human":
                print(f"[WEBHOOK] Alert payload dispatched to {webhook_url}")
        except Exception as exc:
            print(f"[WEBHOOK ERROR] Failed to dispatch alert: {exc}", file=sys.stderr)

    if overall == "CRIT" or (args.fail_on_warn and overall == "WARN"):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
