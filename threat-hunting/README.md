# Ubuntu / Linux APT Kill Chain, Custom `auditd`, Threat Hunting & Incident Response

Instruments an Ubuntu endpoint (`test-agent-linux`) at the Linux kernel level, executes a safe, self-cleaning 5-stage MITRE ATT&CK kill-chain simulation, reconstructs the chronological incident timeline from Wazuh 5.0 telemetry, measures built-in detection coverage vs. real blind spots, and pairs it with a NIST CSF 2.0 Incident Response playbook ([`IR-PLAYBOOK-LINUX-APT.md`](IR-PLAYBOOK-LINUX-APT.md)).

---

## 1. End-to-End Telemetry, Hunting & Detection Feedback Loop

```mermaid
flowchart TB
    subgraph Host["1. Ubuntu Endpoint (test-agent-linux)"]
        R1["/etc/audit/rules.d/<br/>99-ubuntu-soc-audit.rules<br/>(9 MITRE -k keys, -b 8192)"]
        S1["simulate_apt_killchain.sh<br/>5 Safe Stages + EXIT trap cleanup"]
        A1["Linux Kernel auditd<br/>/var/log/audit/audit.log<br/>(Preserves auid across sudo!)"]
        WA["Wazuh Agent 5.0<br/>(Centralized agent.conf)"]
    end

    subgraph SIEM["2. Wazuh 5.0 SIEM (wazuh-v5)"]
        M1["Manager Engine<br/>decoder/auditd/0<br/>(-k key -> WCS rule.name)"]
        E1["OpenSearch Events<br/>wazuh-events-v5-system-activity"]
        F1["Built-in Detectors<br/>wazuh-findings-v5-system-activity"]
    end

    subgraph SOC["3. Threat Hunt, IR &amp; Detection-as-Code Loop"]
        H1["hunt_timeline.py<br/>- Server-side rule.name agg<br/>- 12 MOTD/PAM noise filters<br/>- Chronological Timeline<br/>- 6-Stage Gap Analyzer"]
        IR["IR-PLAYBOOK-LINUX-APT.md<br/>NIST CSF 2.0<br/>Detect -> Respond -> Recover"]
        DAC["Close Gaps via PR<br/>siem-as-code/detection-as-code/rules/<br/>(New Sigma Rules)"]
    end

    R1 --> A1
    S1 --> A1
    A1 --> WA -->|"HTTPS :32517"| M1
    M1 --> E1 --> F1
    E1 --> H1
    F1 --> H1
    H1 --> IR
    H1 -->|"GAP detected"| DAC
```

---

## 2. Kernel Instrumentation ([`99-ubuntu-soc-audit.rules`](99-ubuntu-soc-audit.rules))

Default Ubuntu `auditd` only emits PAM/cron session records (`USER_END`/`CRED_DISP`), leaving **0/6** MITRE ATT&CK kill-chain stages visible. Deploying `99-ubuntu-soc-audit.rules` establishes production-style SRE + SecOps kernel telemetry:
- **Buffer & Failure Policy:** `-D`, `-b 8192` (prevents kernel backlog drops during bursts), `-f 1`, plus production note to enable `-e 2` (immutable mode requiring reboot to modify rules).
- **`auid` Attribution:** Filtering `execve` with `-F auid>=1000 -F auid!=4294967295` (plus interactive root `auid=0`) excludes noisy systemd daemon churn while preserving the original SSH login UID (`auid`) even after `sudo su` to `root`.
- **9 MITRE ATT&CK-Tagged Keys** (mapped automatically by `decoder/auditd/0` to WCS field `rule.name`):

| Auditd Key (`-k` → WCS `rule.name`) | MITRE ATT&CK | Watched Syscall / Path | Purpose |
| --- | --- | --- | --- |
| `T1059_execve` | `T1059.004` | `execve` (64/32-bit, `auid>=1000`, `auid!=unset`) | Interactive user command execution (survives `sudo`) |
| `T1059_root_execve` | `T1059.004` | `execve` (64-bit, `auid=0`, `uid=0`) | Root interactive shell executions |
| `T1003_cred_access` | `T1003.008` | `/etc/shadow`, `/etc/gshadow` (`-p rwa`) | Credential dump / hash read attempts |
| `T1098_account_mod` | `T1098` | `/etc/passwd`, `/etc/group` (`-p wa`) | Local account or group tampering |
| `T1548_privesc_sudoers` | `T1548.003` | `/etc/sudoers`, `/etc/sudoers.d/` (`-p wa`) | Privilege escalation via sudoers modification |
| `T1053_cron_persistence` | `T1053.003` | `/etc/crontab`, `/etc/cron.d/`, `/var/spool/cron/crontabs/` | Scheduled task / cron persistence |
| `T1543_systemd_persistence` | `T1543.002` | `/etc/systemd/system/` (`-p wa`) | Malicious systemd unit persistence |
| `T1098_ssh_persistence` | `T1098.004` | `/root/.ssh/`, `/etc/ssh/sshd_config` (`-p wa`) | Backdoor SSH authorized keys or sshd tampering |
| `T1562_defense_evasion` | `T1562` | `/etc/audit/`, `/etc/audit/rules.d/`, `/sbin/auditctl` | Detecting attempts to blind or unload `auditd` |

---

## 3. Safe 5-Stage APT Simulator ([`simulate_apt_killchain.sh`](simulate_apt_killchain.sh))

Runs benign, reversible actions with timestamped markers (`UBUNTU_APT_LAB3_<UTC>`) and cleans up every temporary file automatically via `trap cleanup EXIT` (also generating realistic attacker `rm -f` cleanup trails):
1. **Discovery & Recon (`T1082`/`T1087`/`T1049`):** `id`, `uname -a`, `cat /etc/os-release`, `ss -tuln`.
2. **Credential Access (`T1003.008`):** `head -n 1 /etc/shadow`.
3. **Privilege Escalation (`T1548.003`):** writes benign comment to `/etc/sudoers.d/99-lab3-apt-test` + `chmod 0440`.
4. **Multi-Vector Persistence (`T1053.003`, `T1543.002`, `T1098.004`):** harmless marker files in `/etc/cron.d/`, `/etc/systemd/system/` (never enabled/started), and `/root/.ssh/authorized_keys.lab3-test`.
5. **Obfuscated Execution (`T1059.004`):** `echo "<base64>" | base64 -d | bash` printing `UBUNTU_APT_LAB3_ENCODED_PAYLOAD_EXECUTED`.

```bash
# 1. On Ubuntu endpoint:
sudo cp threat-hunting/99-ubuntu-soc-audit.rules /etc/audit/rules.d/99-ubuntu-soc-audit.rules
sudo augenrules --load && sudo auditctl -l
sudo bash threat-hunting/simulate_apt_killchain.sh

# 2. From cluster host (wait ~10s for agent flush, ~2m for built-in auditd detector):
python3 ./threat-hunting/hunt_timeline.py --agent test-agent-linux --minutes 30
# Optional: pass --all to inspect unfiltered Ubuntu MOTD/PAM noise
```

---

## 4. Empirical Threat Hunt & Detection Gap Analysis ([`hunt_timeline.py`](hunt_timeline.py))

`hunt_timeline.py` executes exact server-side `rule.name` aggregations, filters 12 known Ubuntu SSH MOTD/PAM noise patterns (`update-motd`, `landscape-sysinfo`, `dpkg`, etc.) plus legitimate PAM `/etc/shadow` reads, correlates `wazuh-findings-v5-system-activity`, and classifies all 6 kill-chain stages.

Running the simulation achieved **6/6 (100%) forensic timeline reconstruction** and uncovered two concrete operational findings:

| MITRE Stage | Auditd Key (`rule.name`) | Telemetry Collected | Built-in Wazuh 5.0 Detector Result | Actionable Finding |
| --- | --- | --- | --- | --- |
| **Execution / Recon / Base64** (`T1059.004`) | `T1059_execve` | `612` events (`id`, `uname`, `ss`, `base64 -d`, `bash`) | **ALERTED** (`sudo`, `find`) | **85% Ubuntu Noise (`549/645`):** SSH login spawns `/etc/update-motd.d/*` (`landscape-sysinfo`, `dpkg`); filter MOTD noise in hunting/rules |
| **Credential Access** (`T1003.008`) | `T1003_cred_access` | `23` events (incl. `head -n 1 /etc/shadow`) | **GAP (No Finding)** | Add custom Sigma rule excluding **absolute PAM paths** (`/usr/sbin/sshd`, `/usr/bin/sudo`, `/usr/bin/su`, `/usr/bin/passwd`, `/usr/sbin/unix_chkpwd`) while retaining raw `auditd` telemetry |
| **Privilege Escalation** (`T1548.003`) | `T1548_privesc_sudoers` | `3` events (`sudoers.d` write + `chmod 0440`) | **ALERTED** (`permission-changed`) | Caught automatically |
| **Persistence — Cron** (`T1053.003`) | `T1053_cron_persistence` | `2` events (`/etc/cron.d/` write + `rm`) | **GAP (No Finding)** | Add custom Sigma rule for unauthorized `/etc/cron.d/` & crontab writes |
| **Persistence — Systemd** (`T1543.002`) | `T1543_systemd_persistence` | `2` events (`/etc/systemd/system/` write + `rm`) | **ALERTED** (`accessed`) | Caught automatically |
| **Persistence — SSH Keys** (`T1098.004`) | `T1098_ssh_persistence` | `3` events (`/root/.ssh` `chmod 700` + key file) | **ALERTED** (`permission-changed`) | Caught automatically |

---

## 5. Incident Response Playbook

See [`IR-PLAYBOOK-LINUX-APT.md`](IR-PLAYBOOK-LINUX-APT.md) for the complete **NIST CSF 2.0 (`Detect → Respond → Recover`)** operational runbook, including SIEM-first timeline reconstruction, `auid` tracing, pfSense/Cloudflare C2 pivoting, volatile evidence capture (`/proc/<pid>/exe` deleted binaries & sockets without rebooting), golden-image rebuild, `auditd -e 2`, Ubuntu **AppArmor** confinement, and closing detected blind spots via Detection-as-Code PRs.
