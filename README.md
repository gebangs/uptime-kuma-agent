# Kuma Agent — Monitoring VM ke Uptime Kuma

Versi 2.6.0 — disesuaikan dengan kontrol teknis **ISO/IEC 27001:2022 Annex A** (lihat bagian 6). Panduan langkah demi langkah ada di **PANDUAN.md**. Untuk banyak VM gunakan `MONITOR_MODE="compact"` (3 monitor per VM) dan alat di folder `fleet/` (PANDUAN bagian 11).

Agent bash ringan yang jalan tiap menit tepat di detik :00 (systemd timer) dan mengirim status ke
**Uptime Kuma** lewat **Push monitor**. Setiap komponen jadi monitor terpisah:

| Monitor | Yang dicek | DOWN jika | Grafik "ping" berisi |
|---|---|---|---|
| CPU   | pemakaian CPU (sampling 1 detik), iowait, steal | ≥ `CPU_CRIT` % | CPU % |
| RAM   | MemAvailable | ≥ `RAM_CRIT` % | RAM % |
| SWAP  | pemakaian swap | ≥ `SWAP_CRIT` % | swap % |
| DISK  | semua filesystem + inode | salah satu ≥ `DISK_CRIT` / `INODE_CRIT` % | disk % tertinggi |
| LOAD  | load average per core | ≥ `LOAD_CRIT` % | load % per core |
| TIME  | sinkronisasi NTP & offset jam | tidak sinkron / offset > `TIME_MAX_OFFSET_MS` | offset (ms) |
| SECURITY | event keamanan belum ditinjau, integritas audit log, izin config | ada event belum di-ack / log rusak / izin longgar | jumlah event terbuka |
| PM2   | semua proses `pm2 jlist`, deteksi restart | ada app tidak `online` / app wajib hilang / daemon mati | jumlah app online |
| PM2 per app (opsional) | status 1 app | app tidak online | memori app (MB) |
| PHP   | semua service `php*-fpm` + health URL opsional | service mati / health gagal | waktu response (ms) atau jumlah worker |
| NGINX | service, `nginx -t`, URL opsional | service mati / config rusak / HTTP ≥ 500 | waktu response (ms) |

Kalau VM mati total, agent berhenti mengirim → Kuma otomatis menandai **semua** monitor DOWN
setelah heartbeat interval terlewati. Jadi tidak perlu monitor "server hidup" terpisah.

---

## 1. Buat Push monitor di Uptime Kuma

Untuk setiap check (CPU, RAM, SWAP, DISK, LOAD, TIME, PM2, PHP, NGINX, SECURITY):

1. **Add New Monitor** → Monitor Type: **Push**
2. Friendly Name: misal `vm-prod-01 · CPU`
3. Heartbeat Interval: **90** detik (agent kirim tiap 60 detik), Retries: **1–2**, Heartbeat Retry Interval: **60**
4. Salin URL push. Tokennya adalah bagian setelah `/api/push/`
   `https://kuma.domain.com/api/push/`**`Xk3c9aB2Qp`**`?status=up&msg=OK&ping=`
5. Simpan.

Tips: buat **Group** `vm-prod-01` di Kuma lalu masukkan semua monitor ke group itu,
dan pasang notifikasi (Telegram/WA/Email) di tiap monitor.

## 2. Install di VM

```bash
# upload folder ini ke VM, lalu:
cd kuma-agent
sudo bash install.sh
sudo nano /etc/kuma-agent/kuma-agent.conf   # isi KUMA_URL + TOKEN_*
DRY_RUN=1 sudo kuma-agent.sh                # cek hasil tanpa mengirim
sudo systemctl start kuma-agent.service     # kirim sekali, lihat di Kuma
```

## 3. Setting penting

**PM2**: proses PM2 berjalan per user. Isi `PM2_USER` dengan user yang biasa menjalankan
`pm2 list` (misal `deploy`/`ubuntu`). Kalau Node dipasang via **nvm**, isi `PM2_BIN`
dengan path lengkap (`which pm2` dari user tersebut).

```bash
PM2_USER="deploy"
PM2_BIN="/home/deploy/.nvm/versions/node/v20.11.0/bin/pm2"
PM2_APPS="api worker"                 # opsional: app wajib
PM2_IGNORE="cron-manual"              # opsional: app yang memang stopped
PM2_APP_TOKENS="api:TOKEN1 worker:TOKEN2"   # opsional: monitor per app
```

**PHP**: service `php*-fpm` yang enabled otomatis terdeteksi. Untuk cek PHP benar-benar
bisa mengeksekusi, buat file health misalnya `/var/www/html/health.php`:

```php
<?php echo "ok";
```

lalu isi:

```bash
PHP_HEALTH_URL="http://127.0.0.1/health.php"
PHP_HEALTH_EXPECT="ok"
```

**NGINX**: `NGINX_CONFIG_TEST=1` menjalankan `nginx -t`, berguna untuk ketahuan lebih awal
kalau ada config rusak sebelum reload/restart berikutnya gagal.
`NGINX_URL="http://127.0.0.1/"` untuk cek respons HTTP lokal.

## 4. Perintah berguna

```bash
kuma-agent.sh cpu ram          # jalankan check tertentu saja
journalctl -u kuma-agent -f    # log (push gagal muncul di sini)
systemctl list-timers kuma-agent.timer
sudo systemctl disable --now kuma-agent.timer   # matikan
```

## Catatan

- Push monitor Kuma hanya punya status UP/DOWN. Level **WARNING** tetap UP, tapi tulisan
  `WARNING` muncul di pesan heartbeat, jadi terlihat di dashboard.
- Nilai di kolom/grafik "ping" Kuma adalah angka metrik (%, MB, atau ms), bukan latency,
  jadi riwayat CPU/RAM/Disk bisa dilihat langsung di grafik Kuma.
- Dependency: `bash`, `curl`, `jq` (dipasang otomatis oleh installer), `systemd`.
- Semua check berjalan paralel. Satu putaran selesai sekitar 1–3 detik.

## 5. Supaya report di Kuma gampang dibaca

- **Nama monitor**: `vm-prod-01 · CPU (%)`, `vm-prod-01 · PHP (ms)`. Nama VM ikut di notifikasi, satuan menjelaskan grafik "ping".
- **Group per VM**: satu Group `vm-prod-01`. Group otomatis merah kalau satu anaknya DOWN.
- **Tag**: `env: prod`, `role: web`, `jenis: resource|service` lalu filter di daftar monitor.
- **Status Page**: section "Resource" (CPU, RAM, Swap, Disk, Load) dan "Service" (PM2, PHP, Nginx).
- **Retries 1–2** untuk CPU/Load (lonjakan sesaat), **0** untuk PM2/PHP/Nginx (harus segera tahu).
- **Badge** untuk ditempel di wiki/README:
  `https://kuma.domain.com/api/badge/<ID>/ping?suffix=%25` (nilai terakhir, satuan %)
  `https://kuma.domain.com/api/badge/<ID>/uptime/720` (uptime 30 hari)
- Format pesan: `MSG_EMOJI=1` → ✅ / ⚠️ / 🔴 di awal pesan heartbeat & notifikasi.

## 6. Kesesuaian ISO/IEC 27001:2022

| Kontrol Annex A | Implementasi di agent | Bukti untuk auditor |
|---|---|---|
| A.8.16 Monitoring activities | 9 check tiap 60 detik, status UP/DOWN + severity info/warning/critical | Dashboard Kuma, `audit.log` (`type:"check"`) |
| A.8.15 Logging | Audit log JSON per baris di `/var/log/kuma-agent/audit.log`, timestamp ISO 8601 + zona waktu, hostname, run_id, versi agent | `audit.log*`, `kuma-agent.sh verify` |
| A.8.15 Perlindungan log | Hash chain SHA-256: setiap baris memuat hash baris sebelumnya. Perubahan, penghapusan, sisipan, dan pemotongan log terdeteksi. File mode 0640 | Output `kuma-agent.sh verify` |
| A.5.33 Perlindungan rekaman | Retensi 400 hari via logrotate (terkompresi), uninstall tidak menghapus log | `/etc/logrotate.d/kuma-agent` |
| A.8.17 Clock synchronization | Check TIME: NTP wajib sinkron, offset maks 1000 ms | Monitor TIME di Kuma, audit log |
| A.8.6 Capacity management | Ambang WARNING/CRITICAL untuk CPU, RAM, swap, disk, inode, load; laporan min/rata-rata/maks | `kuma-agent.sh report` |
| A.5.25 / A.5.26 Insiden | Perubahan status dicatat sebagai `incident_open` / `incident_close` + notifikasi Kuma | Bagian INSIDEN di laporan |
| A.5.25 Review event keamanan | Monitor SECURITY DOWN sampai event di-`ack` dengan nama peninjau & catatan; log rusak dikarantina sebagai barang bukti | Event `security_ack`, `log_quarantine`, folder `quarantine/` |
| A.8.9 Configuration management | SHA-256 config dicatat (baseline), setiap perubahan → event `config_changed` | Event di laporan & audit log |
| A.5.17 / A.8.2 Rahasia & akses | Token di config milik root mode 0600; izin longgar → event `security` | Event di laporan |
| A.8.24 / A.8.20 Kriptografi & jaringan | Push wajib HTTPS, TLS ≥ 1.2, verifikasi sertifikat (`KUMA_CA_FILE` untuk CA internal); http ditolak kecuali `ALLOW_INSECURE_HTTP=1` | Event `security` bila dilanggar |
| A.8.9 Hardening | Unit systemd: `NoNewPrivileges`, `ProtectSystem=full`, `PrivateTmp`, umask 027 | `systemctl cat kuma-agent.service` |
| Klausul 9.1 Evaluasi kinerja | Laporan ketersediaan, cakupan data, insiden, event keamanan per periode (teks/CSV) | `kuma-agent.sh report 30 csv` |

### Perintah audit

```bash
sudo kuma-agent.sh report 30            # laporan 30 hari (teks)
sudo kuma-agent.sh report 90 csv > laporan-q4.csv   # untuk lampiran management review
sudo kuma-agent.sh verify               # cek integritas audit log
sudo kuma-agent.sh security             # event keamanan belum ditinjau
sudo kuma-agent.sh ack "catatan"        # tandai sudah ditinjau
sudo jq 'select(.type=="event")' /var/log/kuma-agent/audit.log   # semua event
```

Contoh satu baris audit log:

```json
{"ts":"2026-12-03T12:43:36+07:00","epoch":1796276616,"host":"vm-prod-01","run_id":"1796276616-516",
 "agent":"2.1.0","type":"check","check":"pm2","status":"up","severity":"info","value":2,
 "message":"OK PM2 2/2 online, mem 100MB","state_change":"down->up","push":"ok",
 "prev_hash":"63c1e4…","hash":"46eac1…"}
```

### Catatan untuk penerapan
- **Log terpusat:** `LOG_SYSLOG=events` mengirim event penting ke syslog. Teruskan ke log server/SIEM (rsyslog/journald forwarding) agar salinan log berada di luar VM — hash chain lokal tidak melindungi dari root yang menghapus seluruh folder.
- **Retensi:** ubah `rotate 400` di `/etc/logrotate.d/kuma-agent` sesuai kebijakan retensi organisasi.
- **Akses:** pembaca log cukup anggota grup `adm`; jangan beri akses tulis.
- **Kuma:** aktifkan 2FA akun admin Uptime Kuma dan batasi akses dashboard (A.8.5).
- **Jadwal review:** jalankan `report` dan `verify` bulanan dan simpan hasilnya sebagai rekaman.

## Keandalan (production)

- Setiap check dibatasi waktu (`CHECK_TIMEOUT`, bawaan 25 detik). Check yang macet dihentikan dan monitornya dikirim DOWN dengan pesan jelas. Check yang crash juga tetap dikirim DOWN beserta pesan error-nya. Check lain tidak terganggu.
- Kunci anti-jalan-ganda, batas waktu untuk `systemctl`/`timedatectl`, config yang sintaksnya rusak tidak dibaca sama sekali, dan kegagalan menulis audit log terdeteksi tanpa alarm manipulasi palsu.
- Batas resource systemd: CPU 25%, memori 256 MB, I/O prioritas terendah.
- `kuma-agent.sh check-config [--online]` memvalidasi config. `kuma-agent.sh status` menampilkan kesehatan agent.
- Didukung di Ubuntu 18.04–24.04. Detail di `PANDUAN.md` bagian 4a.
