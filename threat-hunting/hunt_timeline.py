#!/usr/bin/env python3
"""
Lab 3: SOC Threat Hunting, Incident Timeline & Detection Gap Analyzer (Wazuh 5.0).

Queries wazuh-events-v5-system-activity (auditd) and wazuh-findings-v5-system-activity
for a target Linux host, reconstructs a high-signal chronological MITRE ATT&CK
kill-chain timeline (filtering Ubuntu MOTD login noise by default), and performs an
automated Detection Gap Analysis (Telemetry Collected vs. Security Findings Fired).

Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

MITRE_MAP = {
    "T1059_execve": ("Execution", "T1059.004", "Unix Shell / Command Execution"),
    "T1059_root_execve": ("Execution", "T1059.004", "Root Interactive Command Execution"),
    "T1003_cred_access": ("Credential Access", "T1003.008", "/etc/shadow Access"),
    "T1098_account_mod": ("Persistence", "T1098", "Local Account / Group Modification"),
    "T1548_privesc_sudoers": ("Privilege Escalation", "T1548.003", "Sudoers File Modification"),
    "T1053_cron_persistence": ("Persistence", "T1053.003", "Cron Job Persistence"),
    "T1543_systemd_persistence": ("Persistence", "T1543.002", "Systemd Service Persistence"),
    "T1098_ssh_persistence": ("Persistence", "T1098.004", "SSH Authorized Keys / Config Tampering"),
    "T1562_defense_evasion": ("Defense Evasion", "T1562", "Auditd Configuration Tampering"),
}

# Benign Ubuntu SSH login MOTD / PAM noise substrings filtered from high-signal view
UBUNTU_LOGIN_NOISE = (
    "update-motd",
    "landscape-sysinfo",
    "motd-news",
    "update-notifier",
    "ubuntu-release-upgrader",
    "unattended-upgrades",
    "dpkg --print-foreign-architectures",
    "apt-config shell",
    "lesspipe",
    "dircolors",
    "locale-check",
    "clear_console",
)


def discover_indexer_url(namespace: str) -> str:
    ip = subprocess.check_output(
        ["kubectl", "-n", namespace, "get", "svc", "wazuh-indexer", "-o", "jsonpath={.spec.clusterIP}"],
        text=True,
    ).strip()
    return f"https://{ip}:9200"


def load_password() -> str:
    if os.getenv("WAZUH_INDEXER_ADMIN_PASSWORD"):
        return os.environ["WAZUH_INDEXER_ADMIN_PASSWORD"]
    env_file = Path(__file__).resolve().parent.parent / "secrets" / "credentials" / "indexer.env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="):
                return line.split("=", 1)[1].strip()
    raise RuntimeError("Set WAZUH_INDEXER_ADMIN_PASSWORD or ensure secrets/credentials/indexer.env exists")


def search(url: str, auth_header: str, index: str, body: dict[str, Any]) -> dict[str, Any]:
    ctx = ssl._create_unverified_context()
    req = urllib.request.Request(
        f"{url.rstrip('/')}/{index}/_search",
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": auth_header, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def is_login_noise(key: str, exe: str, cmd: str) -> bool:
    if key == "T1003_cred_access" and exe in ("/usr/sbin/sshd", "/usr/bin/sudo", "/usr/bin/su"):
        return True
    if key in ("T1059_execve", "T1059_root_execve"):
        low = f"{exe} {cmd}".lower()
        if any(pat in low for pat in UBUNTU_LOGIN_NOISE):
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Reconstruct Ubuntu APT Kill-Chain Timeline from Wazuh 5.0")
    parser.add_argument("--agent", default="test-agent-linux", help="Target agent name (default: test-agent-linux)")
    parser.add_argument("--minutes", type=int, default=30, help="Lookback window in minutes (default: 30)")
    parser.add_argument("--all", action="store_true", help="Include Ubuntu MOTD / PAM login noise in timeline")
    parser.add_argument("--namespace", default="wazuh-v5", help="Kubernetes namespace")
    parser.add_argument("--indexer-url", default=os.getenv("INDEXER_URL", ""), help="OpenSearch URL")
    args = parser.parse_args()

    url = args.indexer_url or discover_indexer_url(args.namespace)
    password = load_password()
    auth = "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()

    print(f"=== SOC Threat Hunt: Host='{args.agent}' | Window=last {args.minutes}m ===\n")

    # 1. Exact server-side aggregation across ALL events (never truncated by page size)
    ev_resp = search(
        url,
        auth,
        "wazuh-events-v5-system-activity",
        {
            "size": 1000,
            "sort": [{"@timestamp": "asc"}],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"wazuh.integration.name": "auditd"}},
                        {"term": {"wazuh.agent.name": args.agent}},
                        {"range": {"@timestamp": {"gte": f"now-{args.minutes}m"}}},
                        {"exists": {"field": "rule.name"}},
                    ]
                }
            },
            "aggs": {
                "by_key": {"terms": {"field": "rule.name", "size": 50}}
            },
        },
    )

    total_ev = ev_resp.get("hits", {}).get("total", {}).get("value", 0)
    buckets = ev_resp.get("aggregations", {}).get("by_key", {}).get("buckets", [])
    key_counts = {b["key"]: b["doc_count"] for b in buckets}

    hits = ev_resp.get("hits", {}).get("hits", [])
    high_signal: list[tuple[str, str, str, str, str, str]] = []
    filtered_noise = 0

    for h in hits:
        s = h["_source"]
        ts = (s.get("@timestamp") or "")[:19]
        key = s.get("rule", {}).get("name", "")
        exe = s.get("process", {}).get("executable") or ""
        cmd = s.get("process", {}).get("command_line") or ""
        fpath = s.get("file", {}).get("path") or s.get("file", {}).get("name") or ""
        tactic, tech, _ = MITRE_MAP.get(key, ("Other", "-", key))

        if not args.all and is_login_noise(key, exe, cmd):
            filtered_noise += 1
            continue
        # For high-signal timeline, keep all non-execve watches + interesting execve commands
        if not args.all and key == "T1059_execve":
            if not any(w in f"{exe} {cmd}".lower() for w in ("simulate", "base64", "shadow", "sudo", "cron", "systemd", "ssh", "uname", "id", "ss ", "bash", "chmod", "rm ", "auditctl")):
                filtered_noise += 1
                continue

        detail = f"file='{fpath}' cmd='{cmd}'" if fpath and cmd else (f"file='{fpath}' exe='{exe}'" if fpath else (f"cmd='{cmd}'" if cmd else f"exe='{exe}'"))
        if len(detail) > 68:
            detail = detail[:65] + "..."
        high_signal.append((ts, tech, tactic, key, exe.rsplit("/", 1)[-1] or "-", detail))

    print(f"[1] MITRE-Tagged Auditd Telemetry: {total_ev} total ({len(high_signal)} high-signal shown, {filtered_noise} MOTD/PAM noise filtered)\n")
    if high_signal:
        print(f"  {'TIMESTAMP (UTC)':20s} | {'MITRE':10s} | {'TACTIC':20s} | {'KEY / RULE':25s} | {'BIN':10s} | DETAIL")
        print("  " + "-" * 124)
        for ts, tech, tactic, key, binary, detail in high_signal[-40:]:
            print(f"  {ts:20s} | {tech:10s} | {tactic:20s} | {key:25s} | {binary:10s} | {detail}")

    # 2. Fetch Findings generated by Wazuh 5.0 Detectors
    fn_resp = search(
        url,
        auth,
        "wazuh-findings-v5-system-activity",
        {
            "size": 100,
            "sort": [{"@timestamp": "asc"}],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"wazuh.agent.name": args.agent}},
                        {"range": {"@timestamp": {"gte": f"now-{args.minutes}m"}}},
                    ]
                }
            },
            "aggs": {
                "by_key": {"terms": {"field": "rule.name", "size": 50}}
            },
        },
    )
    fn_hits = fn_resp.get("hits", {}).get("hits", [])
    fn_total = fn_resp.get("hits", {}).get("total", {}).get("value", 0)
    alerted_keys = {b["key"] for b in fn_resp.get("aggregations", {}).get("by_key", {}).get("buckets", [])}

    print(f"\n[2] Security Findings Fired (wazuh-findings-v5-system-activity): {fn_total} finding(s)")
    for h in fn_hits[-15:]:
        s = h["_source"]
        ts = (s.get("@timestamp") or "")[:19]
        rname = s.get("rule", {}).get("name") or "-"
        act = s.get("event", {}).get("action") or "-"
        exe = s.get("process", {}).get("executable") or "-"
        cmd = s.get("process", {}).get("command_line") or ""
        print(f"  - {ts} | int={s.get('wazuh',{}).get('integration',{}).get('name'):11s} | key={rname:25s} | act={act:18s} | {exe} {cmd[:45]}")

    # 3. Kill-Chain Coverage & Detection Gap Analysis
    print("\n[3] Kill-Chain Coverage & Detection Gap Analysis (MITRE ATT&CK)")
    expected_stages = [
        (("T1059_execve", "T1059_root_execve"), "Execution (Shell / Base64 / Recon)"),
        (("T1003_cred_access",), "Credential Access (/etc/shadow)"),
        (("T1548_privesc_sudoers",), "Privilege Escalation (/etc/sudoers.d)"),
        (("T1053_cron_persistence",), "Persistence (Cron)"),
        (("T1543_systemd_persistence",), "Persistence (Systemd)"),
        (("T1098_ssh_persistence",), "Persistence (SSH Keys)"),
    ]
    for keys, label in expected_stages:
        collected = sum(key_counts.get(k, 0) for k in keys)
        alerted = any(k in alerted_keys for k in keys)
        if collected > 0 and alerted:
            badge = "COLLECTED + ALERTED"
        elif collected > 0:
            badge = "COLLECTED (GAP! -> add Sigma rule)"
        else:
            badge = "MISSING"
        print(f"  [{badge:34s}] {label:38s} | events={collected}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
