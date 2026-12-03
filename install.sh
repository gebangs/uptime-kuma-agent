#!/usr/bin/env bash
# Installer Kuma Agent — jalankan sebagai root:  sudo bash install.sh
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "Jalankan dengan sudo/root"; exit 1; }

echo ">> cek dependency (curl, jq, perl, logrotate)"
need=(); for b in curl jq perl logrotate; do command -v "$b" >/dev/null || need+=("$b"); done
if [[ ${#need[@]} -gt 0 ]]; then
  if   command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq "${need[@]}"
  elif command -v dnf     >/dev/null; then dnf install -y -q "${need[@]}"
  elif command -v yum     >/dev/null; then yum install -y -q epel-release && yum install -y -q "${need[@]}"
  else echo "Install manual: ${need[*]}"; exit 1; fi
fi

echo ">> pasang file"
install -m 0755 kuma-agent.sh /usr/local/bin/kuma-agent.sh
install -d -m 0750 /etc/kuma-agent /var/lib/kuma-agent
CONF_MERGED=0
if [[ -f /etc/kuma-agent/kuma-agent.conf ]]; then
  echo ">> upgrade config: nilai lama dipertahankan, setting baru ditambahkan"
  before=$(sha256sum /etc/kuma-agent/kuma-agent.conf | cut -d' ' -f1)
  bash merge-config.sh kuma-agent.conf /etc/kuma-agent/kuma-agent.conf
  [[ "$before" != "$(sha256sum /etc/kuma-agent/kuma-agent.conf | cut -d' ' -f1)" ]] && CONF_MERGED=1
else
  install -m 0600 kuma-agent.conf /etc/kuma-agent/kuma-agent.conf
fi
# simpan template versi ini sebagai referensi (bukan dipakai agent)
install -m 0644 kuma-agent.conf /etc/kuma-agent/kuma-agent.conf.example
install -m 0755 merge-config.sh /usr/local/share/doc/kuma-agent/merge-config.sh 2>/dev/null || {
  install -d /usr/local/share/doc/kuma-agent && install -m 0755 merge-config.sh /usr/local/share/doc/kuma-agent/merge-config.sh; }
install -m 0644 kuma-agent.service kuma-agent.timer /etc/systemd/system/

echo ">> audit log & retensi"
LOGGRP=adm; getent group adm >/dev/null || LOGGRP=root
install -d -m 0750 -o root -g "$LOGGRP" /var/log/kuma-agent
sed "s/root adm/root $LOGGRP/g" kuma-agent.logrotate > /etc/logrotate.d/kuma-agent
chmod 0644 /etc/logrotate.d/kuma-agent
install -d /usr/local/share/doc/kuma-agent && install -m 0644 README.md PANDUAN.md /usr/local/share/doc/kuma-agent/

echo ">> pastikan sinkronisasi waktu aktif (A.8.17)"
timedatectl set-ntp true 2>/dev/null || echo "   ! tidak bisa mengaktifkan NTP otomatis, cek chrony/systemd-timesyncd"

chown root:root /etc/kuma-agent/kuma-agent.conf; chmod 0600 /etc/kuma-agent/kuma-agent.conf

systemctl daemon-reload
systemctl enable --now kuma-agent.timer

if [[ $CONF_MERGED == 1 ]]; then
  cat <<'EOF'

PERHATIAN: config ditambah setting baru (lihat blok "Ditambahkan otomatis saat upgrade"
di akhir /etc/kuma-agent/kuma-agent.conf). Monitor Security akan merah karena config berubah.
Periksa, sesuaikan bila perlu, lalu:  sudo kuma-agent.sh ack "Upgrade kuma-agent, tiket ..."
EOF
fi

echo ">> validasi config"
if /usr/local/bin/kuma-agent.sh check-config | sed 's/^/   /'; then :; else
  echo "   Lengkapi/perbaiki config di atas, lalu ulangi: sudo kuma-agent.sh check-config --online"
fi

cat <<'EOF'

Selesai. Langkah berikut:
  1. Edit config & isi KUMA_URL + token:  nano /etc/kuma-agent/kuma-agent.conf
  2. Tes tanpa kirim:                      DRY_RUN=1 kuma-agent.sh
  3. Tes kirim sekali:                      systemctl start kuma-agent.service
  4. Validasi + uji koneksi:              sudo kuma-agent.sh check-config --online
  4b. Kesehatan agent:                     sudo kuma-agent.sh status
  4c. Lihat log:                             journalctl -u kuma-agent -n 50
  5. Cek timer:                             systemctl list-timers kuma-agent.timer
  6. Laporan 30 hari:                       kuma-agent.sh report 30
  7. Verifikasi integritas log:             kuma-agent.sh verify
  8. Tutup review konfigurasi awal:         sudo kuma-agent.sh ack "Konfigurasi awal, tiket ..."

Panduan lengkap: /usr/local/share/doc/kuma-agent/PANDUAN.md
EOF
