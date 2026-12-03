#!/usr/bin/env bash
# Uninstall Kuma Agent — sudo bash uninstall.sh   (tambah --purge untuk hapus config)
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo/root"; exit 1; }
systemctl disable --now kuma-agent.timer 2>/dev/null || true
rm -f /etc/systemd/system/kuma-agent.service /etc/systemd/system/kuma-agent.timer /usr/local/bin/kuma-agent.sh /etc/logrotate.d/kuma-agent
rm -rf /usr/local/share/doc/kuma-agent
systemctl daemon-reload
if [[ "${1:-}" == "--purge" ]]; then rm -rf /etc/kuma-agent /var/lib/kuma-agent; echo "Dihapus termasuk config. Audit log di /var/log/kuma-agent TIDAK dihapus (bukti audit), hapus manual sesuai kebijakan retensi."
else echo "Dihapus. Config di /etc/kuma-agent dibiarkan (pakai --purge untuk menghapus)."; fi
