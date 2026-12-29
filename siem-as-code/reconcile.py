#!/usr/bin/env python3
"""
Wazuh 5.0 SIEM-as-Code & Detection-as-Code Idempotent Reconciler.

Manages OpenSearch & Wazuh 5.0 state declaratively from Git:
  - OpenSearch Ingest Pipelines (per-integration data stream routing)
  - Index Template & live Data Stream default_pipeline bindings
  - OpenSearch RBAC Roles & Role Mappings (least-privilege dynamic streams)
  - Category-level ISM Retention Policies (optimistic concurrency aware)
  - Wazuh Dashboard Index Patterns (Saved Objects)
  - Built-in Standard Integrations enablement (pfsense, cloudflare, ...)
  - Custom Space Decoders, Sigma Rules, and Security Analytics Detectors (drift detection)

Zero external dependencies (Python 3 stdlib only).

Exit codes (Terraform plan convention for CI/CD GitOps):
  0 -> Clean / converged (no drift, validation passed)
  1 -> Error (validation failure or API/network error)
  2 -> Drift detected in --dry-run mode
"""

from __future__ import annotations

import argparse
import base64
import copy
import difflib
import json
import os
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
ALL_COMPONENTS = (
    "pipelines",
    "templates",
    "rbac",
    "ism",
    "patterns",
    "integrations",
    "decoders",
    "rules",
    "detectors",
)


@dataclass
class ChangeReport:
    component: str
    resource: str
    status: str  # OK | DRIFT | MISSING | APPLIED | ERROR
    detail: str = ""
    diff: str = ""


class HttpClient:
    """Minimal HTTPS JSON client using Python stdlib with Basic Auth."""

    def __init__(self, base_url: str, username: str, password: str, verify_tls: bool = False):
        self.base_url = base_url.rstrip("/")
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
            "osd-xsrf": "true",
        }
        self.ssl_ctx = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()

    def request(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        url = f"{self.base_url}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self.headers, method=method)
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


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True)


def unified_diff(expected: Any, actual: Any, label: str) -> str:
    a = canonical_json(actual).splitlines()
    b = canonical_json(expected).splitlines()
    return "\n".join(
        difflib.unified_diff(a, b, fromfile=f"live/{label}", tofile=f"git/{label}", lineterm="")
    )


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def discover_k8s_service_ip(namespace: str, service: str) -> str:
    out = subprocess.check_output(
        ["kubectl", "-n", namespace, "get", "svc", service, "-o", "jsonpath={.spec.clusterIP}"],
        text=True,
        stderr=subprocess.DEVNULL,
    ).strip()
    if not out:
        raise RuntimeError(f"Could not resolve ClusterIP for {namespace}/{service}")
    return out


def load_env_password(env_file: Path, key: str) -> str:
    if not env_file.exists():
        return ""
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{key}="):
            return line.split("=", 1)[1].strip()
    return ""


# ---------------------------------------------------------------------------
# Offline Validation (--validate) for CI/CD Pull Request Gates
# ---------------------------------------------------------------------------

def validate_repo() -> list[str]:
    errors: list[str] = []

    def check_json_file(path: Path, required_keys: tuple[str, ...] = ()) -> Any:
        try:
            data = load_json(path)
        except Exception as exc:
            errors.append(f"{path.relative_to(BASE_DIR)}: invalid JSON ({exc})")
            return None
        if isinstance(data, dict):
            for k in required_keys:
                if k not in data:
                    errors.append(f"{path.relative_to(BASE_DIR)}: missing required key '{k}'")
        return data

    # 1. Ingest pipelines
    for p in sorted((BASE_DIR / "opensearch" / "ingest-pipelines").glob("*.json")):
        data = check_json_file(p, ("description", "processors"))
        if isinstance(data, dict) and not data.get("processors"):
            errors.append(f"{p.name}: processors list cannot be empty")

    # 2. Template bindings
    tb = check_json_file(BASE_DIR / "opensearch" / "template-bindings.json")
    if isinstance(tb, list):
        for item in tb:
            for k in ("template", "data_stream", "default_pipeline"):
                if not item.get(k):
                    errors.append(f"template-bindings.json: entry missing '{k}'")

    # 3. RBAC
    check_json_file(BASE_DIR / "opensearch" / "rbac" / "roles.json")
    check_json_file(BASE_DIR / "opensearch" / "rbac" / "rolesmapping.json")

    # 4. ISM policies
    for p in sorted((BASE_DIR / "opensearch" / "ism-policies").glob("*.json")):
        data = check_json_file(p, ("policy",))
        if isinstance(data, dict):
            pol = data.get("policy", {})
            for k in ("description", "default_state", "states", "ism_template"):
                if k not in pol:
                    errors.append(f"{p.name}: policy missing '{k}'")
            for tmpl in pol.get("ism_template", []):
                if tmpl.get("priority", 0) <= 0:
                    errors.append(f"{p.name}: ism_template priority must be > 0 to override Wazuh default")

    # 5. Index patterns
    pats = check_json_file(BASE_DIR / "opensearch" / "index-patterns.json")
    if isinstance(pats, list):
        for item in pats:
            for k in ("id", "title", "timeFieldName"):
                if not item.get(k):
                    errors.append(f"index-patterns.json: entry missing '{k}'")

    # 6. Standard integrations
    std = check_json_file(BASE_DIR / "detection-as-code" / "standard-integrations.json")
    if isinstance(std, list):
        for item in std:
            for k in ("id", "title", "enabled"):
                if k not in item:
                    errors.append(f"standard-integrations.json: entry missing '{k}'")

    # 7. Custom decoders
    for p in sorted((BASE_DIR / "detection-as-code" / "decoders").glob("*.json")):
        check_json_file(p, ("id", "name", "enabled", "check"))

    # 8. Custom Sigma rules
    for p in sorted((BASE_DIR / "detection-as-code" / "rules").glob("*.json")):
        data = check_json_file(p, ("id", "integration", "level", "detection", "metadata"))
        if isinstance(data, dict):
            det = data.get("detection", {})
            if "condition" not in det:
                errors.append(f"{p.name}: detection block missing 'condition'")
            if data.get("level") not in ("informational", "low", "medium", "high", "critical"):
                errors.append(f"{p.name}: invalid severity level '{data.get('level')}'")

    # 9. Detectors
    for p in sorted((BASE_DIR / "detection-as-code" / "detectors").glob("*.json")):
        data = check_json_file(p, ("name", "detector_type", "enabled", "schedule", "indices"))
        if isinstance(data, dict) and not data.get("indices"):
            errors.append(f"{p.name}: detector must target at least one index/data stream")

    return errors


# ---------------------------------------------------------------------------
# Normalizers (strip volatile server-managed metadata to avoid false drift)
# ---------------------------------------------------------------------------

def normalize_ism_policy(policy_obj: dict[str, Any]) -> dict[str, Any]:
    """Strip OpenSearch server-managed fields (last_updated_time, schema_version, default retry)."""
    p = copy.deepcopy(policy_obj)
    for k in ("policy_id", "last_updated_time", "schema_version", "error_notification"):
        p.pop(k, None)
    for state in p.get("states", []):
        for action in state.get("actions", []):
            action.pop("retry", None)
    for tmpl in p.get("ism_template", []):
        tmpl.pop("last_updated_time", None)
    return p


def normalize_rbac_role(role_obj: dict[str, Any]) -> dict[str, Any]:
    r = copy.deepcopy(role_obj)
    for k in ("reserved", "hidden", "static"):
        r.pop(k, None)
    return r


def normalize_rbac_mapping(mapping_obj: dict[str, Any]) -> dict[str, Any]:
    m = copy.deepcopy(mapping_obj)
    for k in ("reserved", "hidden"):
        m.pop(k, None)
    return m


# ---------------------------------------------------------------------------
# Reconcilers
# ---------------------------------------------------------------------------

def reconcile_pipelines(idx: HttpClient, apply: bool) -> list[ChangeReport]:
    reports: list[ChangeReport] = []
    for path in sorted((BASE_DIR / "opensearch" / "ingest-pipelines").glob("*.json")):
        name = path.stem
        desired = load_json(path)
        code, body = idx.request("GET", f"/_ingest/pipeline/{name}")
        if code == 404:
            if apply:
                c2, b2 = idx.request("PUT", f"/_ingest/pipeline/{name}", desired)
                status = "APPLIED" if c2 in (200, 201) else "ERROR"
                reports.append(ChangeReport("pipelines", name, status, f"created (HTTP {c2})" if status == "APPLIED" else str(b2)))
            else:
                reports.append(ChangeReport("pipelines", name, "MISSING", "not present in OpenSearch"))
            continue

        live = body.get(name, {})
        if canonical_json(desired) == canonical_json(live):
            reports.append(ChangeReport("pipelines", name, "OK"))
        elif apply:
            c2, b2 = idx.request("PUT", f"/_ingest/pipeline/{name}", desired)
            status = "APPLIED" if c2 in (200, 201) else "ERROR"
            reports.append(ChangeReport("pipelines", name, status, f"updated (HTTP {c2})" if status == "APPLIED" else str(b2)))
        else:
            reports.append(ChangeReport("pipelines", name, "DRIFT", "pipeline definition differs", unified_diff(desired, live, name)))
    return reports


def reconcile_templates(idx: HttpClient, apply: bool) -> list[ChangeReport]:
    reports: list[ChangeReport] = []
    bindings = load_json(BASE_DIR / "opensearch" / "template-bindings.json")
    for item in bindings:
        tpl_name = item["template"]
        ds_name = item["data_stream"]
        want_pipe = item["default_pipeline"]

        code, body = idx.request("GET", f"/_index_template/{tpl_name}")
        if code != 200 or not body.get("index_templates"):
            reports.append(ChangeReport("templates", tpl_name, "ERROR", f"template not found (HTTP {code})"))
            continue

        tpl_def = body["index_templates"][0]["index_template"]
        live_tpl_pipe = tpl_def.get("template", {}).get("settings", {}).get("index", {}).get("default_pipeline")

        # Also check the active backing index of the data stream
        ds_code, ds_settings = idx.request("GET", f"/{ds_name}/_settings/index.default_pipeline")
        live_ds_pipes = set()
        if ds_code == 200 and isinstance(ds_settings, dict):
            for idx_body in ds_settings.values():
                live_ds_pipes.add(idx_body.get("settings", {}).get("index", {}).get("default_pipeline"))

        tpl_ok = live_tpl_pipe == want_pipe
        ds_ok = (len(live_ds_pipes) > 0 and all(p == want_pipe for p in live_ds_pipes))

        if tpl_ok and ds_ok:
            reports.append(ChangeReport("templates", f"{tpl_name} + {ds_name}", "OK", f"default_pipeline={want_pipe}"))
        elif apply:
            msgs = []
            ok = True
            if not tpl_ok:
                tpl_def.setdefault("template", {}).setdefault("settings", {}).setdefault("index", {})["default_pipeline"] = want_pipe
                c2, b2 = idx.request("PUT", f"/_index_template/{tpl_name}", tpl_def)
                if c2 not in (200, 201):
                    ok = False
                msgs.append(f"template HTTP {c2}")
            if not ds_ok and ds_code == 200:
                c3, b3 = idx.request("PUT", f"/{ds_name}/_settings", {"index.default_pipeline": want_pipe})
                if c3 not in (200, 201):
                    ok = False
                msgs.append(f"data_stream HTTP {c3}")
            reports.append(ChangeReport("templates", f"{tpl_name} + {ds_name}", "APPLIED" if ok else "ERROR", ", ".join(msgs)))
        else:
            diff = unified_diff(
                {"template_default_pipeline": want_pipe, "backing_indices_default_pipeline": [want_pipe]},
                {"template_default_pipeline": live_tpl_pipe, "backing_indices_default_pipeline": sorted(str(x) for x in live_ds_pipes)},
                tpl_name,
            )
            reports.append(ChangeReport("templates", f"{tpl_name} + {ds_name}", "DRIFT", f"want={want_pipe}, tpl={live_tpl_pipe}, ds={live_ds_pipes}", diff))
    return reports


def reconcile_rbac(idx: HttpClient, apply: bool) -> list[ChangeReport]:
    reports: list[ChangeReport] = []
    roles = load_json(BASE_DIR / "opensearch" / "rbac" / "roles.json")
    for role_name, desired in roles.items():
        code, body = idx.request("GET", f"/_plugins/_security/api/roles/{role_name}")
        if code == 404:
            if apply:
                c2, b2 = idx.request("PUT", f"/_plugins/_security/api/roles/{role_name}", desired)
                reports.append(ChangeReport("rbac", f"role/{role_name}", "APPLIED" if c2 in (200, 201) else "ERROR", f"HTTP {c2}"))
            else:
                reports.append(ChangeReport("rbac", f"role/{role_name}", "MISSING"))
            continue
        live = normalize_rbac_role(body.get(role_name, {}))
        if canonical_json(normalize_rbac_role(desired)) == canonical_json(live):
            reports.append(ChangeReport("rbac", f"role/{role_name}", "OK"))
        elif apply:
            c2, b2 = idx.request("PUT", f"/_plugins/_security/api/roles/{role_name}", desired)
            reports.append(ChangeReport("rbac", f"role/{role_name}", "APPLIED" if c2 in (200, 201) else "ERROR", f"HTTP {c2}"))
        else:
            reports.append(ChangeReport("rbac", f"role/{role_name}", "DRIFT", "role permissions differ", unified_diff(desired, live, role_name)))

    mappings = load_json(BASE_DIR / "opensearch" / "rbac" / "rolesmapping.json")
    for role_name, desired in mappings.items():
        code, body = idx.request("GET", f"/_plugins/_security/api/rolesmapping/{role_name}")
        if code == 404:
            if apply:
                c2, b2 = idx.request("PUT", f"/_plugins/_security/api/rolesmapping/{role_name}", desired)
                reports.append(ChangeReport("rbac", f"rolesmapping/{role_name}", "APPLIED" if c2 in (200, 201) else "ERROR", f"HTTP {c2}"))
            else:
                reports.append(ChangeReport("rbac", f"rolesmapping/{role_name}", "MISSING"))
            continue
        live = normalize_rbac_mapping(body.get(role_name, {}))
        if canonical_json(normalize_rbac_mapping(desired)) == canonical_json(live):
            reports.append(ChangeReport("rbac", f"rolesmapping/{role_name}", "OK"))
        elif apply:
            c2, b2 = idx.request("PUT", f"/_plugins/_security/api/rolesmapping/{role_name}", desired)
            reports.append(ChangeReport("rbac", f"rolesmapping/{role_name}", "APPLIED" if c2 in (200, 201) else "ERROR", f"HTTP {c2}"))
        else:
            reports.append(ChangeReport("rbac", f"rolesmapping/{role_name}", "DRIFT", "role mapping differs", unified_diff(desired, live, role_name)))
    return reports


def reconcile_ism(idx: HttpClient, apply: bool) -> list[ChangeReport]:
    reports: list[ChangeReport] = []
    for path in sorted((BASE_DIR / "opensearch" / "ism-policies").glob("*.json")):
        pol_id = path.stem
        desired_wrapped = load_json(path)
        desired_norm = normalize_ism_policy(desired_wrapped["policy"])

        code, body = idx.request("GET", f"/_plugins/_ism/policies/{pol_id}")
        if code == 404:
            if apply:
                c2, b2 = idx.request("PUT", f"/_plugins/_ism/policies/{pol_id}", desired_wrapped)
                reports.append(ChangeReport("ism", pol_id, "APPLIED" if c2 in (200, 201) else "ERROR", f"created (HTTP {c2})" if c2 in (200, 201) else str(b2)))
            else:
                reports.append(ChangeReport("ism", pol_id, "MISSING"))
            continue

        live_norm = normalize_ism_policy(body.get("policy", {}))
        if canonical_json(desired_norm) == canonical_json(live_norm):
            reports.append(ChangeReport("ism", pol_id, "OK"))
        elif apply:
            seq = body.get("_seq_no")
            term = body.get("_primary_term")
            qs = f"?if_seq_no={seq}&if_primary_term={term}" if seq is not None and term is not None else ""
            c2, b2 = idx.request("PUT", f"/_plugins/_ism/policies/{pol_id}{qs}", desired_wrapped)
            reports.append(ChangeReport("ism", pol_id, "APPLIED" if c2 in (200, 201) else "ERROR", f"updated (HTTP {c2})" if c2 in (200, 201) else str(b2)))
        else:
            reports.append(ChangeReport("ism", pol_id, "DRIFT", "ISM policy differs", unified_diff(desired_norm, live_norm, pol_id)))
    return reports


def reconcile_patterns(dash: HttpClient, apply: bool) -> list[ChangeReport]:
    reports: list[ChangeReport] = []
    patterns = load_json(BASE_DIR / "opensearch" / "index-patterns.json")
    for item in patterns:
        pid = item["id"]
        desired_attrs = {"title": item["title"], "timeFieldName": item["timeFieldName"]}
        code, body = dash.request("GET", f"/api/saved_objects/index-pattern/{pid}")
        if code == 404:
            if apply:
                c2, b2 = dash.request("POST", f"/api/saved_objects/index-pattern/{pid}?overwrite=true", {"attributes": desired_attrs})
                reports.append(ChangeReport("patterns", pid, "APPLIED" if c2 in (200, 201) else "ERROR", f"created (HTTP {c2})"))
            else:
                reports.append(ChangeReport("patterns", pid, "MISSING"))
            continue

        live_attrs = body.get("attributes", {})
        live_subset = {"title": live_attrs.get("title"), "timeFieldName": live_attrs.get("timeFieldName")}
        if canonical_json(desired_attrs) == canonical_json(live_subset):
            reports.append(ChangeReport("patterns", pid, "OK"))
        elif apply:
            c2, b2 = dash.request("POST", f"/api/saved_objects/index-pattern/{pid}?overwrite=true", {"attributes": desired_attrs})
            reports.append(ChangeReport("patterns", pid, "APPLIED" if c2 in (200, 201) else "ERROR", f"updated (HTTP {c2})"))
        else:
            reports.append(ChangeReport("patterns", pid, "DRIFT", "index pattern differs", unified_diff(desired_attrs, live_subset, pid)))
    return reports


def reconcile_standard_integrations(idx: HttpClient, apply: bool) -> list[ChangeReport]:
    reports: list[ChangeReport] = []
    items = load_json(BASE_DIR / "detection-as-code" / "standard-integrations.json")
    for item in items:
        iid = item["id"]
        title = item["title"]
        want_enabled = bool(item["enabled"])
        code, body = idx.request("GET", f"/wazuh-threatintel-integrations-a/_doc/{iid}")
        if code != 200 or not body.get("found"):
            reports.append(ChangeReport("integrations", title, "ERROR", f"standard integration {iid} not found"))
            continue
        live_doc = body["_source"]["document"]
        live_enabled = bool(live_doc.get("enabled"))
        if live_enabled == want_enabled:
            reports.append(ChangeReport("integrations", f"standard/{title}", "OK", f"enabled={live_enabled}"))
        elif apply:
            updated = copy.deepcopy(live_doc)
            updated["enabled"] = want_enabled
            c2, b2 = idx.request("PUT", f"/_plugins/_content_manager/integrations/{iid}", updated)
            reports.append(ChangeReport("integrations", f"standard/{title}", "APPLIED" if c2 in (200, 201) else "ERROR", f"set enabled={want_enabled} (HTTP {c2})"))
        else:
            reports.append(ChangeReport("integrations", f"standard/{title}", "DRIFT", f"want enabled={want_enabled}, live={live_enabled}"))
    return reports


def reconcile_custom_decoders(idx: HttpClient, apply: bool) -> list[ChangeReport]:
    reports: list[ChangeReport] = []
    code, body = idx.request("POST", "/wazuh-threatintel-decoders-a/_search", {"size": 100, "query": {"term": {"space.name": "custom"}}})
    live_by_id: dict[str, dict[str, Any]] = {}
    if code == 200:
        for hit in body.get("hits", {}).get("hits", []):
            doc = hit.get("_source", {}).get("document", {})
            if doc.get("id"):
                live_by_id[doc["id"]] = doc

    for path in sorted((BASE_DIR / "detection-as-code" / "decoders").glob("*.json")):
        desired = load_json(path)
        did = desired["id"]
        name = desired["name"]
        if did not in live_by_id:
            reports.append(ChangeReport("decoders", name, "MISSING", "not promoted to custom space yet"))
            continue

        def proj(d: dict[str, Any]) -> dict[str, Any]:
            keys = ("id", "name", "enabled", "check", "parents", "parse|event.original", "normalize")
            return {k: d[k] for k in keys if k in d}

        d_proj, l_proj = proj(desired), proj(live_by_id[did])
        if canonical_json(d_proj) == canonical_json(l_proj):
            reports.append(ChangeReport("decoders", f"custom/{name}", "OK"))
        else:
            reports.append(ChangeReport("decoders", f"custom/{name}", "DRIFT", "differs from custom space (update via draft -> test -> custom promote)", unified_diff(d_proj, l_proj, name)))
    return reports


def reconcile_custom_rules(idx: HttpClient, apply: bool) -> list[ChangeReport]:
    reports: list[ChangeReport] = []
    code, body = idx.request("POST", "/.opensearch-sap-custom-rules-config/_search", {"size": 100, "query": {"term": {"rule.space": "custom"}}})
    live_by_doc_id: dict[str, dict[str, Any]] = {}
    if code == 200:
        for hit in body.get("hits", {}).get("hits", []):
            rule_obj = hit.get("_source", {}).get("rule", {})
            doc_id = rule_obj.get("document", {}).get("id")
            if doc_id:
                live_by_doc_id[doc_id] = rule_obj

    for path in sorted((BASE_DIR / "detection-as-code" / "rules").glob("*.json")):
        desired = load_json(path)
        rid = desired["id"]
        title = desired["metadata"]["title"]
        if rid not in live_by_doc_id:
            reports.append(ChangeReport("rules", title, "MISSING", "not promoted to custom space yet"))
            continue

        live_raw = json.loads(live_by_doc_id[rid].get("rule", "{}"))
        d_proj = {
            "id": desired["id"],
            "title": desired["metadata"]["title"],
            "level": desired["level"],
            "status": desired["status"],
            "enabled": desired["enabled"],
            "logsource": desired["logsource"],
            "detection": desired["detection"],
        }
        l_proj = {
            "id": live_raw.get("id"),
            "title": live_raw.get("metadata", {}).get("title"),
            "level": live_raw.get("level"),
            "status": live_raw.get("status"),
            "enabled": live_raw.get("enabled"),
            "logsource": live_raw.get("logsource"),
            "detection": live_raw.get("detection"),
        }
        if canonical_json(d_proj) == canonical_json(l_proj):
            reports.append(ChangeReport("rules", f"custom/{title}", "OK"))
        else:
            reports.append(ChangeReport("rules", f"custom/{title}", "DRIFT", "rule logic differs from custom space (promote draft -> test -> custom)", unified_diff(d_proj, l_proj, title)))
    return reports


def reconcile_detectors(idx: HttpClient, apply: bool) -> list[ChangeReport]:
    reports: list[ChangeReport] = []
    code, body = idx.request("GET", "/.opensearch-sap-detectors-config/_search?size=100")
    live_by_name: dict[str, tuple[str, dict[str, Any]]] = {}
    if code == 200:
        for hit in body.get("hits", {}).get("hits", []):
            det = hit.get("_source", {}).get("detector", {})
            if det.get("name"):
                live_by_name[det["name"]] = (hit["_id"], det)

    for path in sorted((BASE_DIR / "detection-as-code" / "detectors").glob("*.json")):
        desired = load_json(path)
        name = desired["name"]
        if name not in live_by_name:
            if apply:
                payload = {
                    "type": "detector",
                    "name": name,
                    "detector_type": desired["detector_type"],
                    "enabled": desired["enabled"],
                    "schedule": desired["schedule"],
                    "inputs": [
                        {
                            "detector_input": {
                                "description": f"Managed by SIEM-as-Code ({name})",
                                "indices": desired["indices"],
                                "pre_packaged_rules": [],
                                "custom_rules": [{"id": rid} for rid in desired.get("custom_rule_ids", [])],
                            }
                        }
                    ],
                    "triggers": [],
                }
                c2, b2 = idx.request("POST", "/_plugins/_security_analytics/detectors", payload)
                reports.append(ChangeReport("detectors", name, "APPLIED" if c2 in (200, 201) else "ERROR", f"created (HTTP {c2})" if c2 in (200, 201) else str(b2)))
            else:
                reports.append(ChangeReport("detectors", name, "MISSING", "detector not created in Security Analytics"))
            continue

        det_id, live_det = live_by_name[name]
        inp = live_det.get("inputs", [{}])[0].get("detector_input", {})
        live_proj = {
            "name": live_det.get("name"),
            "detector_type": live_det.get("detector_type"),
            "enabled": live_det.get("enabled"),
            "schedule": live_det.get("schedule"),
            "indices": sorted(inp.get("indices", [])),
            "custom_rule_ids": sorted(r.get("id") for r in inp.get("custom_rules", []) if r.get("id")),
        }
        desired_proj = {
            "name": desired["name"],
            "detector_type": desired["detector_type"],
            "enabled": desired["enabled"],
            "schedule": desired["schedule"],
            "indices": sorted(desired["indices"]),
            "custom_rule_ids": sorted(desired.get("custom_rule_ids", [])),
        }
        if canonical_json(desired_proj) == canonical_json(live_proj):
            reports.append(ChangeReport("detectors", name, "OK", f"id={det_id}, indices={desired_proj['indices']}"))
        else:
            reports.append(ChangeReport("detectors", name, "DRIFT", f"id={det_id} differs from Git", unified_diff(desired_proj, live_proj, name)))
    return reports


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="Wazuh 5.0 SIEM-as-Code & Detection-as-Code Reconciler")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Compare Git desired state vs live cluster (default, read-only)")
    mode.add_argument("--apply", action="store_true", help="Idempotently converge drifted/missing resources")
    mode.add_argument("--validate", action="store_true", help="Run offline schema/hygiene validation only (CI PR gate)")
    parser.add_argument("--only", default=",".join(ALL_COMPONENTS), help=f"Comma-separated components ({','.join(ALL_COMPONENTS)})")
    parser.add_argument("--namespace", default=os.getenv("WAZUH_NAMESPACE", "wazuh-v5"), help="Kubernetes namespace for service discovery")
    parser.add_argument("--indexer-url", default=os.getenv("INDEXER_URL", ""), help="OpenSearch Indexer URL (auto-discovered if omitted)")
    parser.add_argument("--dashboard-url", default=os.getenv("DASHBOARD_URL", ""), help="Wazuh Dashboard URL (auto-discovered if omitted)")
    parser.add_argument("--user", default=os.getenv("INDEXER_USER", "admin"), help="OpenSearch username (default: admin)")
    parser.add_argument("--password", default=os.getenv("WAZUH_INDEXER_ADMIN_PASSWORD", ""), help="OpenSearch password (auto-read from secrets/credentials/indexer.env if omitted)")
    args = parser.parse_args()

    # Step 1: Always validate Git files first
    val_errors = validate_repo()
    if val_errors:
        print("[VALIDATE FAILED]")
        for err in val_errors:
            print(f"  - {err}")
        return 1
    if args.validate:
        print(f"[VALIDATE OK] All declarative SIEM-as-Code & Detection-as-Code files under {BASE_DIR} are valid.")
        return 0

    selected = [c.strip() for c in args.only.split(",") if c.strip()]
    unknown = [c for c in selected if c not in ALL_COMPONENTS]
    if unknown:
        print(f"[ERROR] Unknown components: {unknown}. Valid: {ALL_COMPONENTS}", file=sys.stderr)
        return 1

    # Resolve credentials & endpoints
    password = args.password or load_env_password(BASE_DIR.parent / "secrets" / "credentials" / "indexer.env", "WAZUH_INDEXER_ADMIN_PASSWORD")
    if not password:
        print("[ERROR] Set WAZUH_INDEXER_ADMIN_PASSWORD or pass --password", file=sys.stderr)
        return 1

    indexer_url = args.indexer_url or f"https://{discover_k8s_service_ip(args.namespace, 'wazuh-indexer')}:9200"
    dashboard_url = args.dashboard_url or f"https://{discover_k8s_service_ip(args.namespace, 'wazuh-dashboard')}:5601"

    idx = HttpClient(indexer_url, args.user, password)
    dash = HttpClient(dashboard_url, args.user, password)

    mode_label = "APPLY" if args.apply else "DRY-RUN"
    print(f"=== Wazuh 5.0 SIEM-as-Code Reconciler [{mode_label}] ===")
    print(f"Indexer  : {indexer_url}")
    print(f"Dashboard: {dashboard_url}\n")

    dispatch = {
        "pipelines": lambda: reconcile_pipelines(idx, args.apply),
        "templates": lambda: reconcile_templates(idx, args.apply),
        "rbac": lambda: reconcile_rbac(idx, args.apply),
        "ism": lambda: reconcile_ism(idx, args.apply),
        "patterns": lambda: reconcile_patterns(dash, args.apply),
        "integrations": lambda: reconcile_standard_integrations(idx, args.apply),
        "decoders": lambda: reconcile_custom_decoders(idx, args.apply),
        "rules": lambda: reconcile_custom_rules(idx, args.apply),
        "detectors": lambda: reconcile_detectors(idx, args.apply),
    }

    all_reports: list[ChangeReport] = []
    for comp in selected:
        all_reports.extend(dispatch[comp]())

    counts = {"OK": 0, "DRIFT": 0, "MISSING": 0, "APPLIED": 0, "ERROR": 0}
    for r in all_reports:
        counts[r.status] = counts.get(r.status, 0) + 1
        suffix = f" — {r.detail}" if r.detail else ""
        print(f"[{r.status:7s}] {r.component:12s} | {r.resource}{suffix}")
        if r.diff:
            for line in r.diff.splitlines():
                print(f"           {line}")

    print("\n=== Summary ===")
    print(
        f"OK={counts['OK']}  APPLIED={counts['APPLIED']}  "
        f"DRIFT={counts['DRIFT']}  MISSING={counts['MISSING']}  ERROR={counts['ERROR']}"
    )

    if counts["ERROR"] > 0:
        return 1
    if not args.apply and (counts["DRIFT"] > 0 or counts["MISSING"] > 0):
        print("Drift detected! Run with --apply to converge.")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
