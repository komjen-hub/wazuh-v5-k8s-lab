# SIEM-as-Code, Detection-as-Code & GitOps Architecture

Declarative, Git-versioned control plane state and a zero-dependency Python 3 idempotent reconciler ([`reconcile.py`](reconcile.py), stdlib only) managing **9 component layers (21 live resources)** across OpenSearch 3.6, Wazuh Dashboard, and Wazuh 5.0 Content Manager / Security Analytics.

---

## 1. End-to-End GitOps & Reconciliation Flow

```mermaid
flowchart TB
    subgraph Dev["1. Change Proposal (Git PR)"]
        P1["SOC / SRE Engineer<br/>Edits k8s/configs/, k8s/*.yaml,<br/>or siem-as-code/"]
        P2["GitHub PR -> main<br/>(Direct push blocked)<br/>CODEOWNERS Review"]
    end

    subgraph CI["2. PR Validation Gate (ubuntu-latest)"]
        V1["Secret Hygiene Scan<br/>(Private keys / .env)"]
        V2["Bash &amp; Python Syntax<br/>+ reconcile.py --validate"]
        V3["Vector 0.64 validate<br/>(vector.yaml + VRL)"]
        V4["K8s YAML Syntax Lint"]
    end

    subgraph Exec["3. In-Cluster Pull Execution (Self-Hosted Runner)"]
        D1["deploy job (push to main)<br/>- k8s/scripts/update-configmap.sh<br/>- kubectl apply relay<br/>- reconcile.py --apply<br/>- reconcile.py --dry-run (0 drift)"]
        D2["drift-check job (cron 0 * * * *)<br/>- reconcile.py --dry-run<br/>- Exit 0=Clean | 2=Drift | 1=Error"]
    end

    subgraph Target["4. Private Wazuh 5.0 Control Plane (wazuh-v5)"]
        T1["Kubernetes API (:6443)<br/>ConfigMaps &amp; Relay Deployment<br/>(SA: gitops-deployer)"]
        T2["OpenSearch Indexer (:9200)<br/>Pipelines, Templates, RBAC,<br/>ISM, Integrations, Decoders,<br/>Rules, Detectors"]
        T3["Wazuh Dashboard (:5601)<br/>Saved Objects<br/>(Index Patterns)"]
    end

    P1 --> P2
    P2 --> V1 --> V2 --> V3 --> V4
    V4 -->|"Lead Approval<br/>&amp; Merge to main"| D1
    D1 --> T1
    D1 --> T2
    D1 --> T3
    D2 -.->|"Read-Only Audit"| T2
    D2 -.->|"Read-Only Audit"| T3
```

---

## 2. Declarative Resource Inventory & Reconciliation Matrix (`reconcile.py`)

Strict separation between auto-converged OpenSearch/Dashboard primitives and promotion-gated Wazuh Engine content:

| `--only` Component | Git Source Path (`siem-as-code/`) | Target API / Index | Count | `--apply` Behavior & Guardrails |
| --- | --- | --- | --- | --- |
| `pipelines` | `opensearch/ingest-pipelines/*.json` | `PUT /_ingest/pipeline/<name>` | 3 | Full create/update (`wazuh-route-by-integration`, `wazuh-route-system-esxi`, `wazuh-route-cloud-services`) |
| `templates` | `opensearch/template-bindings.json` | `PUT /_index_template/<tpl>` + `PUT /<ds>/_settings` | 3 | Preserves full WCS mappings while reconciling `index.default_pipeline` on template and live streams |
| `rbac` | `opensearch/rbac/roles.json`, `rolesmapping.json` | `PUT /_plugins/_security/api/{roles,rolesmapping}/<name>` | 2 | Full create/update (`wazuh_manager_dynamic_streams` role + mapping to `wazuh-manager`) |
| `ism` | `opensearch/ism-policies/*.json` | `PUT /_plugins/_ism/policies/<id>?if_seq_no=...&if_primary_term=...` | 3 | Optimistic concurrency aware; validates `ism_template.priority > 0` |
| `patterns` | `opensearch/index-patterns.json` | `POST /api/saved_objects/index-pattern/<id>?overwrite=true` | 4 | Full create/update (`pfsense*`, `esxi*`, `cloudflare*`, `siem-health-metrics*`) |
| `integrations` | `detection-as-code/standard-integrations.json` | `PUT /_plugins/_content_manager/integrations/<id>` | 2 | Full toggle convergence for built-in `standard` integrations (`pfsense`, `cloudflare`) |
| `decoders` | `detection-as-code/decoders/*.json` | `POST /wazuh-threatintel-decoders-a/_search` (`space.name: custom`) | 2 | **Drift detection only** (`core-wazuh-message/0`, `esxi-syslog/0`) — enforces safe `draft -> test -> custom` promotion with `logtest` |
| `rules` | `detection-as-code/rules/*.json` | `POST /.opensearch-sap-custom-rules-config/_search` (`rule.space: custom`) | 1 | **Drift detection only** (`Cloudflare WAF Block`, MITRE `T1190`) — enforces `draft -> test -> custom` promotion |
| `detectors` | `detection-as-code/detectors/*.json` | `POST /_plugins/_security_analytics/detectors` | 1 | Creates missing detectors (`Cloudflare-WAF-Detector`) and detects drift on `schedule`, `indices`, `enabled`, or `custom_rule_ids` |

### Key Design Mechanics
- **Anti-False-Drift Normalization:** Strips server-managed volatile fields (`policy_id`, `last_updated_time`, `schema_version`, `error_notification`, default ISM `retry` blocks, RBAC `reserved`/`hidden`/`static` flags) prior to diffing.
- **Zero-Config Local Discovery + CI Env Overrides:** Auto-discovers `wazuh-indexer`/`wazuh-dashboard` ClusterIPs via `kubectl` and reads `../secrets/credentials/indexer.env` locally; uses `INDEXER_URL`, `DASHBOARD_URL`, and `WAZUH_INDEXER_ADMIN_PASSWORD` in CI/CD runners.
- **Terraform-Style Exit Codes:** `0` = valid / in-sync, **`2` = configuration drift detected (`--dry-run`)**, `1` = error.

---

## 3. Defense-in-Depth GitOps & Least-Privilege Kubernetes RBAC

1. **Layer 1 — Git Controls:** [`.github/CODEOWNERS`](../.github/CODEOWNERS) + [`.github/workflows/siem-gitops.yml`](../.github/workflows/siem-gitops.yml) (`permissions: contents: read`, PR validation gate + hourly `drift-check` + gated `deploy` on `main`).
2. **Layer 2 — Kubernetes RBAC Separation of Duties ([`k8s/rbac-gitops.yaml`](../k8s/rbac-gitops.yaml)):**

| Subject | Role | Allowed Resources & Verbs | Explicitly Denied |
| --- | --- | --- | --- |
| `Group: soc-members` (Humans via SSO/OIDC) | `Role/soc-member-readonly` | `get`, `list`, `watch` on `pods`, `pods/log`, `services`, `configmaps`, `pvcs`, `events`, `deployments`, `statefulsets`, `replicasets` | No write verbs, no `secrets`, no `pods/exec` |
| `ServiceAccount: gitops-deployer` (Automation) | `Role/gitops-deployer-role` | `get`, `list`, `watch`, `create`, `update`, `patch` on `configmaps`, `services`, `pods`, `deployments`, `statefulsets` | No `delete` on PVCs/namespaces, no `secrets` read/write |

3. **Layer 3 — Zero-Inbound Pull & Multi-Tenant MSSP Scaling:** Keep K8s API (`:6443`) and OpenSearch (`:9200`) strictly private via outbound-only ArgoCD / self-hosted runners (ARC) and External Secrets Operator (ESO). At MSSP scale (e.g., 50+ tenants), split shared platform infrastructure (`base/`) from per-tenant detection overlays delegated via `CODEOWNERS` + mandatory CI validation.

---

## 4. Usage

```bash
cd ./siem-as-code

# 1. Offline validation (CI PR check, no cluster access needed)
python3 reconcile.py --validate

# 2. Safe read-only drift check across all 9 layers (exit 0=clean, 2=drift)
python3 reconcile.py --dry-run

# 3. Targeted reconciliation for specific layers
python3 reconcile.py --dry-run --only pipelines,ism,rbac

# 4. Converge drifted/missing resources idempotently (subsequent runs perform 0 writes)
python3 reconcile.py --apply
```
