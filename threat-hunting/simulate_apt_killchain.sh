#!/usr/bin/env bash
# ============================================================================
# Lab 3: Safe, Self-Cleaning Ubuntu APT Kill Chain Simulator
# Run on Ubuntu agent VM (test-agent-linux): sudo bash simulate_apt_killchain.sh
#
# Simulates 5 MITRE ATT&CK stages using benign, reversible actions and cleans
# up every temporary marker automatically via EXIT trap.
# ============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Please run with sudo: sudo bash $0" >&2
  exit 1
fi

MARKER="UBUNTU_APT_LAB3_$(date -u +%Y%m%dT%H%M%SZ)"
SUDOERS_TMP="/etc/sudoers.d/99-lab3-apt-test"
CRON_TMP="/etc/cron.d/lab3-apt-test"
SYSTEMD_TMP="/etc/systemd/system/lab3-apt-test.service"
SSH_TMP="/root/.ssh/authorized_keys.lab3-test"

cleanup() {
  rm -f "${SUDOERS_TMP}" "${CRON_TMP}" "${SYSTEMD_TMP}" "${SSH_TMP}"
  echo "[CLEANUP] Removed all temporary lab artifacts cleanly."
}
trap cleanup EXIT

echo "================================================================"
echo " Ubuntu APT Kill Chain Simulation (Safe / Reversible)"
echo " Marker: ${MARKER}"
echo "================================================================"

echo "[Stage 1/5] Discovery & Recon (MITRE T1082 / T1087 / T1049)..."
id >/dev/null
uname -a >/dev/null
cat /etc/os-release >/dev/null
ss -tuln >/dev/null 2>&1 || true
sleep 3

echo "[Stage 2/5] Credential Access — Reading /etc/shadow (MITRE T1003.008)..."
head -n 1 /etc/shadow >/dev/null
sleep 3

echo "[Stage 3/5] Privilege Escalation — Writing /etc/sudoers.d/ marker (MITRE T1548.003)..."
echo "# ${MARKER} harmless lab test comment" > "${SUDOERS_TMP}"
chmod 0440 "${SUDOERS_TMP}"
sleep 3

echo "[Stage 4/5] Persistence — Cron (T1053.003), Systemd (T1543.002), SSH (T1098.004)..."
echo "# ${MARKER} harmless cron lab test" > "${CRON_TMP}"
cat > "${SYSTEMD_TMP}" <<EOF
# ${MARKER} harmless systemd unit lab test (never enabled/started)
[Unit]
Description=Lab3 Benign Persistence Test
EOF
mkdir -p /root/.ssh && chmod 700 /root/.ssh
echo "# ${MARKER} harmless ssh key lab test" > "${SSH_TMP}"
sleep 3

echo "[Stage 5/5] Obfuscated Execution — Base64 Pipe to Bash (MITRE T1059.004)..."
# Decodes to: echo "UBUNTU_APT_LAB3_ENCODED_PAYLOAD_EXECUTED"
echo "ZWNobyAiVUJVTlRVX0FQVF9MQUIzX0VOQ09ERURfUEFZTE9BRF9FWEVDVVRFRCIK" | base64 -d | bash
sleep 2

echo "================================================================"
echo " Simulation complete! Wait ~10s for agent flush (and ~2m for"
echo " built-in auditd detector), then run ./threat-hunting/hunt_timeline.py."
echo "================================================================"
