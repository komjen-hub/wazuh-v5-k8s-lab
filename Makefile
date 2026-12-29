.PHONY: help up up-core status verify validate drift down purge mint-token

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

up: ## Deploy full Wazuh 5.0 platform (Core + Relay + SIEM-as-Code + Health Sentinel)
	./deploy.sh up

up-core: ## Deploy Core SIEM + Zero-Disk Syslog Relay only
	./deploy.sh up --core

status: ## Show cluster pods, services, PVCs, CronJobs, and Indexer health
	./deploy.sh status

verify: ## Run end-to-end health and SIEM-as-Code drift verification
	./deploy.sh verify

validate: ## Run offline CI checks (Bash syntax, Python syntax, SIEM-as-Code JSON schemas)
	bash -n deploy.sh k8s/scripts/update-secrets.sh k8s/scripts/update-configmap.sh threat-hunting/simulate_apt_killchain.sh
	python3 -m py_compile siem-as-code/reconcile.py health-sentinel/sentinel.py threat-hunting/hunt_timeline.py
	python3 siem-as-code/reconcile.py --validate

drift: ## Run read-only SIEM-as-Code drift check against live cluster
	python3 siem-as-code/reconcile.py --dry-run

mint-token: ## Mint a Wazuh 5.0 agent enrollment token
	./deploy.sh mint-token

down: ## Stop workloads (preserves all PVCs and Secrets)
	./deploy.sh down

purge: ## Completely delete wazuh-v5 namespace, PVCs, and local certs/secrets
	./deploy.sh down --purge
