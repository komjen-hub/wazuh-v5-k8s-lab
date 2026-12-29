# Incident Response Playbook — Suspicious Linux / Ubuntu APT Activity

**Framework Alignment:** NIST CSF 2.0 (`Detect` → `Respond` → `Recover`) | MITRE ATT&CK Linux Matrix
**Target Stack:** Ubuntu Linux endpoints (`auditd` + Wazuh Agent 5.0) → Wazuh 5.0 SIEM (`wazuh-v5`)

---

## 1. Trigger Conditions (DETECT)
An investigation opens when any of the following telemetry or findings fire in `wazuh-findings-v5-system-activity` / `wazuh-events-v5-system-activity`:
- **Credential Access (`T1003.008`):** Non-PAM process reading `/etc/shadow` (`rule.name: T1003_cred_access`).
- **Privilege Escalation (`T1548.003`):** Unexpected write to `/etc/sudoers` or `/etc/sudoers.d/` (`rule.name: T1548_privesc_sudoers`).
- **Persistence (`T1053.003`, `T1543.002`, `T1098.004`):** Unauthorized changes to `/etc/cron.d/`, `/etc/systemd/system/`, or `/root/.ssh/`.
- **Obfuscated Execution (`T1059.004`):** Base64-decoded pipes to shell (`base64 -d | bash`, `curl | sh`, reverse shells).
- **Defense Evasion (`T1562`):** Modification of `/etc/audit/` rules or `auditctl` disabling logging.

---

## 2. Triage & Timeline Reconstruction (First 10 Minutes)
1. **Reconstruct Kill-Chain Timeline from SIEM (before touching the host!):**
   ```bash
   python3 ./threat-hunting/hunt_timeline.py \
     --agent test-agent-linux --minutes 30
   ```
2. **Validate Scope & Blast Radius:**
   - Check `user.id` / `auid` (original login UID — survives `sudo`/`su`!) to identify the compromised entry account.
   - Pivot on `source.ip` across `wazuh-events-v5-network-activity-pfsense` and `wazuh-events-v5-cloud-services-cloudflare` to check for lateral movement or external C2 traffic.
   - Distinguish **True Positive** vs **Authorized Change** (cross-check against GitOps PR / change ticket!).

---

## 3. Containment & Volatile Evidence Preservation (RESPOND)
> **Critical Rule:** Do **NOT** reboot the compromised host before capturing volatile evidence (memory, open sockets, deleted-but-running binaries in `/proc/<pid>/exe`).

1. **Network Isolation (Prefer Firewall/SG Isolation over Shutdown):**
   - Isolate host at network layer (block egress/lateral traffic while keeping management/SIEM channel if live forensics is needed, or snapshot VM disk + memory).
2. **Preserve Live Forensic Artifacts:**
   ```bash
   # Active network connections & owning PIDs
   ss -tunap > /tmp/ir_sockets.txt
   # Full process tree & command lines (catches hidden/deleted binaries)
   ps auxwwf > /tmp/ir_ps.txt
   ls -la /proc/*/exe 2>/dev/null | grep '(deleted)' > /tmp/ir_deleted_bins.txt
   # Persistence checks
   ls -la /etc/cron.d/ /var/spool/cron/crontabs/ /etc/systemd/system/ /etc/sudoers.d/
   cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null
   ```
3. **Revoke Compromised Credentials Immediately:**
   - Disable compromised SSO/OIDC user, rotate SSH keys, revoke API tokens & service credentials present on the host.

---

## 4. Eradication, Recovery & Post-Incident Hardening (RECOVER)
1. **Eradication:** For confirmed root compromise on production Linux servers, **rebuild from a golden immutable image** rather than attempting in-place manual cleanup.
2. **Hardening Lessons Learned:**
   - Enable `auditd` immutable mode (`-e 2`) in production so even `root` cannot unload audit rules without a reboot.
   - Enforce **AppArmor** profiles (Ubuntu default!) on internet-facing daemons to restrict unexpected `/bin/bash` or `/etc/shadow` access.
   - Enforce **GitOps + least-privilege `sudo`** and remove static SSH keys in favor of short-lived SSH certificates.
   - Convert any detected blind spot from `hunt_timeline.py` Step `[3]` into a versioned **Sigma rule** under `siem-as-code/detection-as-code/rules/` via PR review.
