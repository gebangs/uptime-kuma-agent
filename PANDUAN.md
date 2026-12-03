# Panduan Penggunaan Kuma Agent 2.8

Panduan langkah demi langkah dari pemasangan sampai audit. Untuk detail teknis dan pemetaan kontrol ISO/IEC 27001:2022, lihat `README.md`.

Daftar isi:
0. Pengaturan umum Uptime Kuma (sekali saja)
1. Persiapan di Uptime Kuma
2. Instalasi di VM
3. Mengisi konfigurasi
4. Uji coba
4a. Keandalan di production
5. Pemakaian sehari-hari
6. Monitor Security: alur review dan ack
7. Kalau audit log rusak (karantina)
8. Rutinitas bulanan untuk audit ISO 27001
9. Pemecahan masalah
10. Ringkasan perintah
11. Banyak VM (10–500 VM): mode ringkas, provisioning, deploy massal

---

## 0. Pengaturan umum Uptime Kuma (sekali saja)

Lakukan ini sekali di server Kuma, sebelum membuat monitor. Menu **Settings** ada di ikon profil, pojok kanan atas. Nama menu bisa sedikit berbeda antara Kuma 1.x dan 2.x.

| # | Menu | Atur | Alasan |
|---|---|---|---|
| 0.1 | Settings → General | Zona waktu dan Base URL | Jam di notifikasi sama dengan jam di audit log agent |
| 0.2 | Settings → Security | Password kuat + 2FA | Akses admin dilindungi (A.5.17, A.8.5) |
| 0.3 | Settings → Monitor History | Simpan riwayat 400 hari | Riwayat uptime tersedia untuk audit tahunan |
| 0.4 | Settings → Notifications | Telegram/Email, default aktif | Semua monitor otomatis mengirim alert |
| 0.5 | Settings → Tags | Tag `env`, `role`, `jenis` | Filter monitor dengan cepat |
| 0.6 | Settings → Reverse Proxy | Trust proxy | IP dan HTTPS terbaca benar di belakang Nginx |
| 0.7 | Dashboard → Group | Satu group per VM | Dashboard ringkas |
| 0.8 | Status Pages | Halaman untuk tim | Tim bisa melihat status tanpa akun admin |
| 0.9 | Maintenance | Jadwal maintenance | Tidak ada alarm palsu saat maintenance |
| 0.10 | Backup | Folder data Kuma | Riwayat dan konfigurasi tidak hilang (A.8.13) |

### 0.1 General

- **Display Timezone**: `Asia/Jakarta`
- **Server Timezone**: `Asia/Jakarta`
- **Primary Base URL**: `https://kuma.domain.com`. Tanpa ini, link di notifikasi tidak bisa diklik.
- **Search Engine Visibility**: *Discourage search engines from indexing site*
- **Entry Page**: *Dashboard* (atau status page, kalau layar dipakai untuk TV monitoring)

### 0.2 Security

1. **Change Password**: minimal 14 karakter, simpan di password manager tim.
2. **Two Factor Authentication** → **Setup 2FA**. Scan QR dengan aplikasi authenticator, lalu simpan kode cadangannya.
3. Biarkan **Disable Auth** tetap mati. Jangan pernah mematikan login.

Kuma hanya memiliki **satu akun admin**. Jangan bagikan akun ini ke banyak orang. Tim lain cukup melihat lewat Status Page (0.8), dan alert diterima lewat notifikasi (0.4).

Kalau Kuma diakses dari internet, batasi akses ke halaman admin, misalnya hanya dari VPN atau IP kantor, di reverse proxy. Jalur `/api/push/` tetap harus bisa diakses semua VM.

### 0.3 Monitor History

- **Keep monitor history data for**: `400` hari, sama dengan retensi audit log agent. Bawaan Kuma hanya 180 hari.
- Database Kuma akan tumbuh. Kira-kira 12 monitor × 1 heartbeat/menit × 400 hari ≈ 7 juta baris per VM. Untuk lebih dari 20 VM, siapkan disk yang cukup, atau gunakan mode ringkas (bagian 11.1).
- Riwayat ini adalah **cadangan bukti**. Bukti utama tetap audit log di VM (`report`, `verify`).

### 0.4 Notifications

1. **Setup Notification** → pilih **Telegram** (atau Email SMTP, Slack, Teams, dll).
2. Telegram: isi **Bot Token** (dari @BotFather) dan **Chat ID** grup tim ops.
3. Centang **Default enabled**, supaya otomatis aktif di setiap monitor baru.
4. Centang **Apply on all existing monitors**, kalau monitor sudah terlanjur dibuat.
5. Klik **Test**, pastikan pesan masuk, lalu **Save**.

Saran:

- Buat **dua kanal**, misalnya Telegram dan Email. Kalau satu bermasalah, alert tetap sampai.
- Untuk monitor **Security**, tambahkan kanal ke tim keamanan/ISMS. Buka monitornya → **Edit** → **Notifications**, lalu centang kanal tersebut.
- Di monitor penting, isi **Resend Notification if Down X times consecutively** = `10`. Alert diulang tiap ±10 menit selama masalah belum selesai.

### 0.5 Tags

Buat tag berikut sekali di **Settings → Tags**, lalu pakai di setiap monitor:

| Tag | Nilai | Warna |
|---|---|---|
| `env` | `prod`, `stg`, `dev` | Merah untuk prod, kuning untuk stg |
| `role` | `web`, `db`, `cache`, `worker` | Abu-abu |
| `jenis` | `resource`, `service`, `security` | Biru, ungu, oranye |

Di halaman Dashboard, klik ikon filter di atas daftar monitor, lalu pilih tag. Contohnya `jenis: security` untuk melihat semua monitor keamanan dari seluruh VM sekaligus.

### 0.5a Atur tag dari komputer admin (`tag-sync.py`)

Tag dipasang **hanya dari komputer admin**. VM sama sekali tidak terlibat: tidak ada setting tag di VM, tidak ada akses SSH ke VM, dan tidak ada password atau token yang disimpan di mana pun. Cukup Python 3 bawaan, **tanpa `pip install`**.

**1. Satu host**

```bash
cd kuma-agent/fleet

# lihat rencana (default, Kuma tidak diubah)
python3 tag-sync.py --url https://kuma.domain.com --host stg-digit-db --tag env:stg --tag role:db

# terapkan (wajib nomor tiket, lalu ketik "ya" untuk konfirmasi)
python3 tag-sync.py --url https://kuma.domain.com --host stg-digit-db --tag env:stg --tag role:db \
        --apply --ticket CHG-1234
```

Password admin Kuma diketik saat diminta. Kalau akun memakai 2FA, kodenya ditanyakan otomatis.

**2. Banyak host: pakai file inventaris di komputer admin**

Buat `inventaris.csv`:

```csv
host,env,role,tags
stg-digit-db,stg,db,
vm-prod-01,prod,web,tim:payment kritis
vm-prod-02,prod,web,tim:payment
```

- `env` dan `role` menjadi tag `env:...` dan `role:...`.
- Kolom `tags` (opsional) berisi tag tambahan, pisah spasi, format `nama:nilai` atau `nama`.
- `hosts.csv` dari `fleet/` juga bisa dipakai langsung, karena sudah punya kolom `host`, `env`, dan `role`.

```bash
python3 tag-sync.py --url https://kuma.domain.com --inventory inventaris.csv
python3 tag-sync.py --url https://kuma.domain.com --inventory inventaris.csv --apply --ticket CHG-1234
```

Simpan `inventaris.csv` di repositori atau folder ISMS tim, supaya setiap perubahan tag tercatat dan bisa direview.

**Contoh rencana:**

```
Kuma: https://kuma.domain.com  |  host: 1  |  perubahan: 15
  buat tag  role
  stg-digit-db
     + env:stg
     + role:db
  stg-digit-db · CPU (%)
     + env:stg
     + jenis:resource
     + role:db
     - env:prod
  ...
Ini RENCANA saja, Kuma tidak diubah. Terapkan dengan: --apply --ticket <nomor CR>
```

**Monitor mana yang diberi tag?**

1. Monitor bertipe **Group** yang namanya persis sama dengan host, beserta semua monitor di dalamnya.
2. Monitor yang namanya diawali `<host> · `, misalnya `stg-digit-db · CPU (%)`.

Tag `jenis` diisi otomatis dari nama monitor:

- `resource`: CPU, RAM, Swap, Disk, Load, Resource
- `security`: Time, Security
- `service`: PM2, PHP, Nginx, MySQL, Redis, Service

Matikan dengan `--no-jenis`. Monitor milik host lain tidak disentuh. Tag yang kamu pasang manual di dashboard juga dibiarkan. Yang dihapus hanya nilai lama dari tag yang dikelola, misalnya `env:prod` saat inventaris berubah menjadi `env:stg`.

**Pengamanan:**

| Pengamanan | Keterangan |
|---|---|
| Wajib HTTPS | `http://` ditolak. Sertifikat diverifikasi (`--ca-file` untuk CA internal). |
| Certificate pinning (opsional) | `--pin-sha256 <sidik>`: hanya mau konek ke server dengan sertifikat itu. Sidik bisa dilihat dengan `openssl s_client -connect kuma.domain.com:443 </dev/null 2>/dev/null \| openssl x509 -outform der \| sha256sum` |
| Password tidak disimpan | Diketik saat dijalankan. `KUMA_PASSWORD` di environment sengaja diabaikan. Untuk otomasi bisa `--password-file`, tapi hanya diterima kalau mode 600 milik user sendiri. |
| 2FA | Kode ditanyakan otomatis. |
| Default hanya rencana | Perubahan butuh `--apply`, `--ticket`, dan konfirmasi "ya". Untuk otomasi tambahkan `--yes`. |
| Input divalidasi | Nama dan nilai tag hanya boleh huruf, angka, `- _ . /`. |
| Log perubahan | Setiap perubahan dicatat ke `fleet/logs/tag-sync-YYYYMM.jsonl` (mode 600): waktu, operator, user Kuma, tiket, monitor, tag, dan hasilnya. Simpan log ini sebagai rekaman change management. |

### 0.5b Membersihkan cara lama (bila pernah dipasang)

Versi sebelumnya sempat memakai tag dari config VM (`KUMA_TAGS`), user SSH `kumasync` di VM, dan `kuma-tag-sync` di server Kuma. Semua itu sudah tidak dipakai. Kalau pernah dipasang, bersihkan supaya tidak ada akses atau token yang tertinggal.

**Di setiap VM** yang pernah menjalankan `setup-tag-access.sh`:

```bash
sudo rm -f /etc/sudoers.d/kuma-agent-tags
sudo userdel -r kumasync          # menghapus user dan /var/lib/kumasync
id kumasync                       # harus: no such user
```

Baris `KUMA_TAGS` dan `KUMA_TAG_JENIS` di `/etc/kuma-agent/kuma-agent.conf` boleh dihapus. Agent 2.5 tidak memakainya lagi. Setelah itu jalankan `sudo kuma-agent.sh ack "Hapus akses tag-sync lama, tiket ..."`.

**Di server Kuma** yang pernah menjalankan `install-kuma-server.sh`:

```bash
sudo systemctl disable --now kuma-tag-sync.timer
sudo rm -f /etc/systemd/system/kuma-tag-sync.service /etc/systemd/system/kuma-tag-sync.timer
sudo systemctl daemon-reload
sudo rm -f /usr/local/sbin/kuma-tag-sync
sudo rm -rf /opt/kuma-tag-sync
sudo rm -rf /etc/kuma-tag-sync          # berisi token sesi dan SSH key
```

Simpan dulu `/var/log/kuma-tag-sync/audit.log` sebagai rekaman, baru hapus foldernya.

**Penting:** token sesi yang pernah disimpan di `/etc/kuma-tag-sync/session.token` tetap berlaku walaupun file-nya sudah dihapus, kalau sempat tersalin. Untuk membatalkannya, **ganti password admin Kuma** (Settings → Security → Change Password).

### 0.6 Reverse Proxy

Kalau Kuma berada di belakang Nginx atau Cloudflare (dan memang seharusnya begitu, karena agent mewajibkan HTTPS):

- **Trust Proxy**: `Yes`.
- Pastikan reverse proxy meneruskan header WebSocket (`Upgrade`, `Connection`). Kalau tidak, dashboard tidak akan update secara live.

### 0.7 Group per VM

1. **Add New Monitor** → Monitor Type **Group** → Friendly Name `stg-digit-db` (samakan dengan hostname VM).
2. Saat membuat monitor push (bagian 1), pilih group ini di **Monitor Group**.
3. Di dashboard, group bisa dilipat. Satu baris mewakili satu VM, dan group otomatis merah kalau salah satu monitornya DOWN.

Untuk banyak VM, buat juga group induk per lingkungan, misalnya `Production` dan `Staging`, lalu masukkan group VM ke dalamnya.

### 0.8 Status Page untuk tim

1. Menu **Status Pages** → **New Status Page** → nama `Server Status`, slug `server`.
2. **Add Group**, lalu buat dua section:
   - **Resource**: CPU, RAM, Swap, Disk, Load
   - **Service and security**: Time, PM2, PHP, Nginx, MySQL, Redis, Security
3. Tambahkan monitor ke setiap section, lalu **Save**.
4. Opsional: **Show Tags**, **Footer Text** (misalnya kontak tim ops), dan **Custom Domain**.
5. Saat ada gangguan, klik **Create Incident** untuk menulis pengumuman di halaman ini.

Status Page bisa dibuka tanpa login. Jangan tampilkan informasi sensitif. Pertimbangkan juga untuk membatasi aksesnya ke jaringan internal lewat reverse proxy.

### 0.9 Maintenance

Untuk patching, upgrade, atau restart terencana:

1. Menu **Maintenance** → **Schedule Maintenance**.
2. Isi judul, misalnya `Patching bulanan stg-digit-db`, dan pilih **Affected Monitors** (bisa langsung pilih group VM).
3. Pilih strategi:
   - **Single Maintenance Window** untuk sekali jalan,
   - **Recurring - Day of Week** untuk jadwal rutin, misalnya setiap Minggu 01:00–03:00.
4. Pastikan **Timezone** = `Asia/Jakarta`.

Selama maintenance, monitor berwarna biru dan tidak ada notifikasi DOWN. Agent di VM tetap berjalan dan mencatat ke audit log seperti biasa.

### 0.10 Backup Kuma

Menu Backup bawaan Kuma sudah tidak disarankan. Backup folder datanya secara langsung:

```bash
# Kuma di Docker (volume /app/data)
docker stop uptime-kuma
tar czf kuma-backup-$(date +%F).tar.gz -C /var/lib/docker/volumes/uptime-kuma/_data .
docker start uptime-kuma
```

Lokasi volume bisa berbeda. Cek dengan `docker inspect uptime-kuma`. Jadwalkan backup mingguan, simpan di luar server Kuma, dan uji restore minimal sekali setahun.

---

## 1. Persiapan di Uptime Kuma

Buat **10 monitor** per VM, ditambah **MySQL** dan **Redis** kalau server itu menjalankannya (maksimal 12). Gunakan nama dan pengaturan seperti tabel di bawah ini. Ganti `vm-prod-01` dengan hostname VM, karena pesan dari agent diawali `[hostname]`.

| Nama monitor | Tag `jenis` | Heartbeat | Retries |
|---|---|---|---|
| `vm-prod-01 · CPU (%)` | resource | 90 | 2 |
| `vm-prod-01 · RAM (%)` | resource | 90 | 1 |
| `vm-prod-01 · Swap (%)` | resource | 90 | 1 |
| `vm-prod-01 · Disk (%)` | resource | 90 | 1 |
| `vm-prod-01 · Load (%/core)` | resource | 90 | 2 |
| `vm-prod-01 · Time (offset ms)` | security | 90 | 1 |
| `vm-prod-01 · PM2 (app online)` | service | 90 | 1 |
| `vm-prod-01 · PHP (ms)` | service | 90 | 1 |
| `vm-prod-01 · Nginx (ms)` | service | 90 | 1 |
| `vm-prod-01 · MySQL (ms)` *(bila ada)* | service | 90 | 1 |
| `vm-prod-01 · Redis (ms)` *(bila ada)* | service | 90 | 1 |
| `vm-prod-01 · Security` | security | 90 | 1 |

Langkah untuk setiap monitor:

1. Klik **Add New Monitor**.
2. Isi **Monitor Type** dengan **Push**.
3. Isi **Friendly Name** sesuai tabel.
4. Isi **Heartbeat Interval** `90`, **Retries** sesuai tabel, dan **Heartbeat Retry Interval** `60`.
   Agent mengirim tiap 60 detik. Interval 90 memberi kelonggaran supaya kiriman yang telat 1–2 detik tidak tercatat DOWN ("No heartbeat in the time window").
5. Di **Monitor Group**, pilih `vm-prod-01`. Kalau group belum ada, buat dulu monitor bertipe **Group** dengan nama itu.
6. Di **Tags**, tambahkan `env: prod`, `role: web`, dan `jenis: …` sesuai tabel.
7. Di **Notifications**, aktifkan kanal yang dipakai (Telegram, Email, dll).
8. Salin **Push URL**. Tokennya adalah bagian setelah `/api/push/`:
   `https://kuma.domain.com/api/push/`**`aB3kQ9xZ1p`**`?status=up&msg=OK&ping=`
9. Klik **Save**.

Catat semua token tersebut. Token akan diisi di langkah 3.

Pengaturan tambahan yang disarankan:

- **Status Page**: lihat bagian 0.8.
- **Settings → Security**: lihat bagian 0.2.

## 2. Instalasi di VM

```bash
scp kuma-agent.tar.gz admin@vm-prod-01:/tmp/
ssh admin@vm-prod-01
cd /tmp && tar xzf kuma-agent.tar.gz && cd kuma-agent
sudo bash install.sh
```

Installer akan:

- memasang dependency (`curl`, `jq`, `perl`, `logrotate`),
- menyalin script ke `/usr/local/bin/kuma-agent.sh`,
- membuat config `/etc/kuma-agent/kuma-agent.conf` dengan mode 0600,
- membuat folder audit log `/var/log/kuma-agent` dengan retensi 400 hari,
- mengaktifkan NTP dan timer systemd yang berjalan tiap 60 detik.

### 2.1 Instalasi manual (tanpa install.sh)

Pakai cara ini kalau `install.sh` tidak bisa dijalankan, misalnya karena server tidak punya akses internet untuk `apt`, atau ada kebijakan pemasangan manual. Hasilnya sama persis dengan installer.

**Lokasi file:**

| File dari paket | Dipasang ke | Mode | Fungsi |
|---|---|---|---|
| `kuma-agent.sh` | `/usr/local/bin/kuma-agent.sh` | 0755 | Program agent |
| `kuma-agent.conf` | `/etc/kuma-agent/kuma-agent.conf` | 0600, root | Config + token (rahasia) |
| `kuma-agent.service` | `/etc/systemd/system/kuma-agent.service` | 0644 | Service systemd |
| `kuma-agent.timer` | `/etc/systemd/system/kuma-agent.timer` | 0644 | Jadwal tiap menit |
| `kuma-agent.logrotate` | `/etc/logrotate.d/kuma-agent` | 0644 | Retensi audit log 400 hari |
| `merge-config.sh` | dijalankan dari folder paket | – | Menggabungkan setting baru saat upgrade (bagian 2.2) |
| `README.md`, `PANDUAN.md` | `/usr/local/share/doc/kuma-agent/` | 0644 | Dokumentasi |

Folder yang dibuat agent:

| Folder | Mode | Isi |
|---|---|---|
| `/var/lib/kuma-agent` | 0750, root | State agent (status terakhir, hash log, antrean review) |
| `/var/log/kuma-agent` | 0750, root:adm | Audit log (bukti ISO) |
| `/etc/kuma-agent` | 0750, root | Config, plus `mysql.cnf` dan `redis.pass` bila dipakai |

**Langkah (jalankan sebagai root dari folder hasil ekstrak `kuma-agent/`):**

```bash
# 1. Dependency
apt install -y curl jq perl logrotate          # RHEL/Rocky: dnf install -y curl jq perl logrotate

# 2. Program
install -m 0755 kuma-agent.sh /usr/local/bin/kuma-agent.sh

# 3. Config (jangan timpa kalau sudah ada)
install -d -m 0750 /etc/kuma-agent /var/lib/kuma-agent
[ -f /etc/kuma-agent/kuma-agent.conf ] || install -m 0600 kuma-agent.conf /etc/kuma-agent/kuma-agent.conf
chown root:root /etc/kuma-agent/kuma-agent.conf && chmod 0600 /etc/kuma-agent/kuma-agent.conf

# 4. Audit log + retensi
install -d -m 0750 -o root -g adm /var/log/kuma-agent      # bila grup adm tidak ada: -g root
install -m 0644 kuma-agent.logrotate /etc/logrotate.d/kuma-agent   # bila grup adm tidak ada: ganti "root adm" jadi "root root" di file ini

# 5. Dokumentasi
install -d /usr/local/share/doc/kuma-agent
install -m 0644 README.md PANDUAN.md /usr/local/share/doc/kuma-agent/

# 6. Sinkronisasi waktu
timedatectl set-ntp true

# 7. Systemd
install -m 0644 kuma-agent.service kuma-agent.timer /etc/systemd/system/
systemctl daemon-reload
```

Lalu isi config (bagian 3) **sebelum** menyalakan timer:

```bash
nano /etc/kuma-agent/kuma-agent.conf
DRY_RUN=1 kuma-agent.sh                    # cek hasil dulu
systemctl enable --now kuma-agent.timer    # baru nyalakan
systemctl list-timers kuma-agent.timer     # NEXT harus di detik :00
```

**Upgrade manual**: ganti program dan file systemd, lalu gabungkan setting baru ke config lama. Audit log jangan disentuh:

```bash
install -m 0755 kuma-agent.sh /usr/local/bin/kuma-agent.sh
install -m 0644 kuma-agent.service kuma-agent.timer /etc/systemd/system/
bash merge-config.sh kuma-agent.conf /etc/kuma-agent/kuma-agent.conf    # lihat bagian 2.2
systemctl daemon-reload && systemctl restart kuma-agent.timer
kuma-agent.sh --version
```

### 2.2 Upgrade ke versi baru (config lama tetap aman)

Cukup jalankan installer versi baru seperti biasa:

```bash
tar xzf kuma-agent.tar.gz && cd kuma-agent
sudo bash install.sh
```

Yang terjadi pada config `/etc/kuma-agent/kuma-agent.conf`:

| Setting | Yang dilakukan |
|---|---|
| Sudah ada di config lama (token, URL, threshold, PM2_USER, dll) | **Tidak diubah sama sekali**, nilai dan posisinya tetap |
| Baru di versi ini (misalnya `DISABLED_CHECKS`, `TOKEN_MYSQL`) | **Ditambahkan** beserta komentarnya, dengan nilai bawaan |
| Ada di config lama tapi tidak dikenal versi baru | Dibiarkan, hanya dilaporkan |
| Blok `# >>> kuma-agent fleet >>>` dari `deploy.sh` | Tetap paling akhir, sehingga nilainya tetap yang berlaku |

Sebelum diubah, config lama otomatis **dibackup** ke `/etc/kuma-agent/kuma-agent.conf.bak-<tanggal>` (mode 600). Template lengkap versi baru disimpan di `/etc/kuma-agent/kuma-agent.conf.example` sebagai referensi.

Setting baru dikumpulkan di akhir config dalam satu blok:

```bash
# =====================================================================
# Ditambahkan otomatis saat upgrade ke kuma-agent 2.4.0 (2026-12-03T14:47:18+07:00)
# Nilai di bawah adalah bawaan versi baru. Setting lama di atas tidak diubah.
# Ubah sesuai kebutuhan, lalu: sudo kuma-agent.sh ack "Upgrade config ..."
# =====================================================================
# CHECK YANG TIDAK DIPAKAI DI SERVER INI ...
DISABLED_CHECKS=""
...
```

Setelah upgrade:

1. Buka config, periksa blok "Ditambahkan otomatis", dan isi setting baru yang ingin dipakai (misalnya `DISABLED_CHECKS`).
2. Cek hasilnya: `sudo DRY_RUN=1 kuma-agent.sh`
3. Monitor Security akan merah karena config berubah. Tutup dengan:
   `sudo kuma-agent.sh ack "Upgrade kuma-agent ke 2.4.0, tiket CHG-..."`

**Ingin melihat dulu apa yang akan ditambahkan, tanpa mengubah apa pun?**

```bash
sudo bash merge-config.sh kuma-agent.conf /etc/kuma-agent/kuma-agent.conf --dry-run
```

**Ingin kembali ke config sebelum upgrade?**

```bash
ls /etc/kuma-agent/kuma-agent.conf.bak-*
sudo cp -p /etc/kuma-agent/kuma-agent.conf.bak-20261203144718 /etc/kuma-agent/kuma-agent.conf
```

Upgrade lewat `fleet/deploy.sh` memakai cara yang sama, karena `deploy.sh` menjalankan `install.sh` di setiap VM. Bedanya, `deploy.sh` langsung melakukan `ack` dengan nomor tiket yang diberikan.

## 3. Mengisi konfigurasi

```bash
sudo nano /etc/kuma-agent/kuma-agent.conf
```

Minimal isi bagian berikut:

```bash
KUMA_URL="https://kuma.domain.com"

TOKEN_CPU="aB3kQ9xZ1p"
TOKEN_RAM="Lm7Tq2Wc8v"
TOKEN_SWAP="Pz4Yh6Rn0d"
TOKEN_DISK="Kx9Jb1Fs5g"
TOKEN_LOAD="Vn2Ce8Ut3h"
TOKEN_TIME="Rt5Gb7Nm1k"
TOKEN_PM2="Qw5Er7Ty9u"
TOKEN_PHP="Io1Pa3Sd5f"
TOKEN_NGINX="Gh7Jk9Lz2x"
TOKEN_MYSQL="Mq4Ws6Ed8r"         # kosongkan bila server tanpa MySQL/MariaDB
TOKEN_REDIS="Rd2Fg4Hj6k"         # kosongkan bila server tanpa Redis
TOKEN_SECURITY="Zx3Cv5Bn7m"
```

Sesuaikan juga bagian berikut dengan server kamu:

```bash
# PM2: user yang menjalankan pm2 & path pm2 (cek: sudo -u deploy -i which pm2)
PM2_USER="deploy"
PM2_BIN="/home/deploy/.nvm/versions/node/v20.11.0/bin/pm2"
PM2_APPS="api queue-worker"            # app yang wajib online

# PHP: buat file health dulu -> echo '<?php echo "ok";' > /var/www/html/public/health.php
PHP_HEALTH_URL="http://127.0.0.1/health.php"
PHP_HEALTH_EXPECT="ok"

# Nginx
NGINX_URL="http://127.0.0.1/"
```

### PM2 (aplikasi Node.js, misalnya payment gateway)

Untuk aplikasi pembayaran, "proses sedang `online`" saja tidak cukup. Check PM2 memeriksa hal-hal yang biasanya baru ketahuan saat transaksi sudah gagal:

| Kondisi | Status di Kuma |
|---|---|
| Ada instance `errored` / `stopped`, termasuk **satu instance dari cluster** | 🔴 DOWN |
| Jumlah instance online kurang dari `PM2_INSTANCES` (mis. `payment-api:4`) | 🔴 DOWN |
| **Crash loop**: ≥ `PM2_RESTART_CRIT` (5) restart per instance dalam 15 menit, walau statusnya tetap `online` | 🔴 DOWN |
| ≥ `PM2_RESTART_WARN` (2) restart per instance dalam 15 menit | ⚠️ |
| Memori ≥ 85% dari `max_memory_restart` (PM2 akan me-restart paksa, transaksi yang sedang berjalan bisa putus) | ⚠️ |
| Event loop lag p95 ≥ 100 ms (⚠️) / ≥ 1000 ms (🔴): aplikasi hidup tapi lambat merespons | ⚠️ / 🔴 |
| CPU ≥ 90% selama 3 menit berturut-turut | ⚠️ |
| PM2 tidak akan hidup lagi setelah reboot (`pm2 startup` belum dijalankan) | ⚠️ |
| Ada app yang belum di-`pm2 save` (hilang setelah reboot) | ⚠️ |
| PM2 di memori berbeda versi dengan yang terpasang | ⚠️ |
| Daemon PM2 mati / tidak merespons | 🔴 DOWN |

`pm2 reload` saat deploy (1 restart per instance) **tidak** dianggap masalah, karena restart dihitung per instance.

**Contoh config untuk payment gateway:**

```bash
PM2_USER="deploy"
PM2_BIN="/home/deploy/.nvm/versions/node/v20.11.0/bin/pm2"
PM2_APPS="payment-api webhook-worker"          # wajib ada
PM2_INSTANCES="payment-api:4"                  # cluster minimal 4 instance
PM2_APP_TOKENS="payment-api:TOKEN_A webhook-worker:TOKEN_B"   # monitor terpisah per app (disarankan)
PM2_RESTART_WARN=2
PM2_RESTART_CRIT=5
PM2_MEM_MMR_WARN=85
PM2_EL_WARN_MS=100
PM2_EL_CRIT_MS=1000
```

Untuk payment gateway, **buat monitor terpisah per app** lewat `PM2_APP_TOKENS`. Dengan begitu, masalah di `webhook-worker` tidak menutupi masalah baru di `payment-api`, dan setiap app punya riwayat uptime sendiri. Contoh pesan:

```
✅ payment-api 4/4 cluster, mem 1200MB, cpu 5%, el 4.2ms, up 2j, restart 0x/15m
🔴 payment-api 3/4 cluster, ... | errored:1; instance online 3 dari minimal 4
```

**Beberapa PM2 di satu server.** Misalnya payment API di user `deploy`, aplikasi lain di user `webapp`, atau dua PM2 dengan `PM2_HOME` berbeda. Daftarkan semuanya di `PM2_TARGETS`:

```bash
# format: label=user[:pm2_home[:path_pm2]]   (pisah spasi; bagian kosong = bawaan)
PM2_TARGETS="pay=deploy:/srv/pay/.pm2:/home/deploy/.nvm/versions/node/v20.11.0/bin/pm2 web=webapp"
PM2_INSTANCES="pay/payment-api:4"
PM2_APP_TOKENS="pay/payment-api:TOKEN_A web/worker:TOKEN_B"
```

| Bagian | Isi | Kalau dikosongkan |
|---|---|---|
| `label` | Nama pendek, tampil di pesan (`pay/payment-api`) | Nama user |
| `user` | User Linux pemilik PM2 tersebut | Wajib diisi |
| `pm2_home` | Folder PM2_HOME | `~/.pm2` milik user itu |
| `path_pm2` | Path `pm2` (penting kalau tiap user memakai versi Node berbeda lewat nvm) | `PM2_BIN` |

Cara kerjanya:

- Setiap PM2 dicek sendiri-sendiri. Kalau satu PM2 mati, PM2 lain tetap dicek, dan monitor ringkasan menulis misalnya `🔴 PM2 (1/2 daemon) ... | web: pm2 tidak merespon`.
- `pm2 startup` dan `pm2 save` dicek per PM2 (`pm2-deploy.service`, `pm2-webapp.service`).
- Di `PM2_APP_TOKENS`, **label wajib ditulis** (`pay/payment-api`), karena nama app bisa sama di dua PM2. Kalau label tidak ditulis, `check-config` memberi ERROR dan monitornya DOWN dengan pesan jelas, supaya monitor tidak diam-diam pindah ke app lain yang namanya sama.
- `PM2_APPS`, `PM2_IGNORE`, dan `PM2_INSTANCES` boleh memakai `label/app` (satu PM2 saja) atau `app` (semua PM2).
- Kalau `PM2_TARGETS` kosong, yang dipantau hanya satu PM2 dari `PM2_USER`/`PM2_HOME_DIR`/`PM2_BIN`, sama seperti versi sebelumnya.

**Supaya pemantauan PM2 lengkap:**

1. **PM2 hidup lagi setelah reboot.** Jalankan sekali sebagai user PM2:
   ```bash
   pm2 startup systemd      # ikuti perintah sudo yang ditampilkan
   pm2 save                 # ulangi setiap kali menambah/menghapus app
   ```
2. **Batas memori.** Set `max_memory_restart` di `ecosystem.config.js`, supaya agent bisa memperingatkan sebelum PM2 me-restart paksa:
   ```js
   module.exports = { apps: [{ name: "payment-api", script: "dist/server.js",
     exec_mode: "cluster", instances: 4, max_memory_restart: "512M" }] }
   ```
3. **Event loop lag.** Nilainya diambil dari metrik PM2 (`pm2 show payment-api` → bagian *Code metrics*: *Event Loop Latency p95*). PM2 versi baru biasanya sudah menyediakannya. Kalau tidak ada, check ini dilewati tanpa error.

Semua setting PM2 diperiksa oleh `sudo kuma-agent.sh check-config`.

### MySQL / MariaDB

Agent memeriksa MySQL dengan **user khusus monitoring** yang hak aksesnya sekecil mungkin. Jangan pakai user `root` atau user aplikasi (prinsip least privilege, A.8.2).

**1. Buat user monitoring.** Masuk ke MySQL sebagai admin (`sudo mysql`), lalu jalankan:

```sql
CREATE USER 'kuma_monitor'@'localhost' IDENTIFIED BY 'GantiDenganPasswordKuat!' WITH MAX_USER_CONNECTIONS 3;
GRANT PROCESS, REPLICATION CLIENT ON *.* TO 'kuma_monitor'@'localhost';
-- Khusus MariaDB 10.5 ke atas, tambahkan juga (untuk membaca status replikasi):
-- GRANT SLAVE MONITOR ON *.* TO 'kuma_monitor'@'localhost';
FLUSH PRIVILEGES;
```

User ini hanya bisa membaca status server. Ia tidak bisa membaca atau mengubah isi database.

**2. Simpan kredensial di file terpisah** (bukan di `kuma-agent.conf`):

```bash
sudo tee /etc/kuma-agent/mysql.cnf >/dev/null <<'EOF'
[client]
user=kuma_monitor
password="GantiDenganPasswordKuat!"
socket=/run/mysqld/mysqld.sock
EOF
sudo chown root:root /etc/kuma-agent/mysql.cnf
sudo chmod 600 /etc/kuma-agent/mysql.cnf
```

Kalau MySQL berjalan di Docker atau di server lain, ganti baris `socket=` dengan `host=127.0.0.1` (atau IP server DB) dan `port=3306`. Lalu isi `MYSQL_UNIT="none"` di config, supaya agent tidak mencari service systemd.

**3. Pastikan client `mysql` terpasang dan koneksinya berhasil:**

```bash
which mysql || sudo apt install -y default-mysql-client      # atau mariadb-client
sudo mysql --defaults-extra-file=/etc/kuma-agent/mysql.cnf -e "SELECT CURRENT_USER();"
```

**Yang diperiksa dan artinya:**

| Kondisi | Status di Kuma |
|---|---|
| Service `mysql`/`mariadb` mati, atau tidak bisa konek/query | 🔴 DOWN |
| Koneksi terpakai ≥ `MYSQL_CONN_CRIT` (95%) dari `max_connections` | 🔴 DOWN |
| Koneksi terpakai ≥ `MYSQL_CONN_WARN` (80%) | ⚠️ (tetap UP) |
| ≥ `MYSQL_ABORTED_WARN` (10) koneksi gagal/ditolak dalam 1 menit, indikasi salah password massal atau brute force | ⚠️ |
| Server ini replica: replikasi berhenti, atau lag ≥ 300 detik | 🔴 DOWN |
| Server ini replica: lag ≥ 60 detik | ⚠️ |
| Slow query bertambah | Info di pesan (`+3 slow query`) |

Grafik di Kuma menampilkan waktu query (ms). Contoh pesan:

```
✅ MySQL mysql active, koneksi 23/151, running 2, +1 slow query, query 4ms, up 12d, 8.0.36
```

### Redis

**1. Kalau Redis memakai password**, simpan password-nya di file terpisah:

```bash
echo 'PasswordRedisKamu' | sudo tee /etc/kuma-agent/redis.pass >/dev/null
sudo chown root:root /etc/kuma-agent/redis.pass
sudo chmod 600 /etc/kuma-agent/redis.pass
```

Kalau Redis tanpa password, lewati langkah ini.

Pilihan yang lebih aman untuk Redis 6 ke atas adalah user ACL khusus monitoring yang hanya boleh `PING` dan `INFO`:

```bash
redis-cli ACL SETUSER kuma_monitor on '>PasswordMonitor' -@all +ping +info
redis-cli CONFIG REWRITE        # atau ACL SAVE bila memakai file ACL, supaya tetap ada setelah restart
```

Lalu isi `REDIS_USER="kuma_monitor"` di config, dan isi `redis.pass` dengan `PasswordMonitor`.

**2. Sesuaikan config bila perlu:**

```bash
REDIS_HOST="127.0.0.1"
REDIS_PORT=6379
REDIS_TLS=0                 # 1 bila Redis memakai TLS
REDIS_UNIT=""               # kosong = auto-detect; "none" bila Redis di Docker/server lain
```

**3. Pastikan `redis-cli` terpasang dan koneksinya berhasil:**

```bash
which redis-cli || sudo apt install -y redis-tools
sudo sh -c 'REDISCLI_AUTH="$(cat /etc/kuma-agent/redis.pass 2>/dev/null)" redis-cli -h 127.0.0.1 -p 6379 --no-auth-warning PING'   # harus: PONG
```

**Yang diperiksa dan artinya:**

| Kondisi | Status di Kuma |
|---|---|
| Service Redis mati, atau `PING` gagal | 🔴 DOWN |
| Memori ≥ `REDIS_MEM_CRIT` (95%) dari `maxmemory` (atau dari RAM server bila `maxmemory` tidak diset) | 🔴 DOWN |
| Memori ≥ `REDIS_MEM_WARN` (80%) | ⚠️ |
| Penyimpanan ke disk (RDB/AOF) gagal, berisiko kehilangan data | 🔴 DOWN |
| Server ini replica dan koneksi ke master putus | 🔴 DOWN |
| Ada key yang dibuang karena memori penuh (eviction), atau koneksi ditolak | ⚠️ |

Grafik di Kuma menampilkan waktu `PING` (ms). Contoh pesan:

```
✅ Redis redis-server active, mem 182.4M (2.3%), 14 client, ping 1ms, v7.0.15
```

> File `mysql.cnf` dan `redis.pass` berisi password. Kalau izinnya bukan `600` milik root, monitor **Security** akan merah sampai izinnya diperbaiki.

### Server yang tidak memakai Nginx, PHP, PM2, MySQL, Redis, dll

Jangan hapus monitornya di Kuma. Nonaktifkan check-nya di config:

```bash
DISABLED_CHECKS="nginx"            # bisa lebih dari satu: "nginx php pm2 mysql redis"
DISABLED_PUSH=0
```

Pilih salah satu cara tampil di Kuma:

| `DISABLED_PUSH` | Di Kuma | Yang perlu dilakukan |
|---|---|---|
| `0` (disarankan) | Monitor abu-abu **Paused** | Buka monitor Nginx, klik **Pause**. Agent tidak mengirim apa pun untuk monitor ini. |
| `1` | Monitor tetap hijau dengan pesan `⏸️ NGINX dinonaktifkan di server ini` | Tidak perlu apa-apa. Token Nginx tetap diisi. |

Dua cara ini sama-sama:

- tidak menjalankan check Nginx sama sekali,
- tidak menghitung Nginx dalam laporan ketersediaan (`report`) dan group `service` di mode compact,
- mencatat status `disabled` di audit log, sehingga auditor bisa melihat bahwa check itu sengaja dimatikan dan bukan lupa diisi.

Kalau suatu saat Nginx dipasang, hapus `nginx` dari `DISABLED_CHECKS`. Kalau sebelumnya memakai Pause, klik **Resume** di Kuma.

Mengubah `DISABLED_CHECKS` adalah perubahan config, sehingga monitor Security akan merah. Tutup dengan `sudo kuma-agent.sh ack "Nginx tidak dipakai di server ini, tiket ..."`.

Kalau Kuma memakai sertifikat dari CA internal, isi `KUMA_CA_FILE="/etc/ssl/certs/ca-internal.pem"`.

Server yang tidak memakai Nginx, PHP, atau PM2: kosongkan token check tersebut (misalnya `TOKEN_NGINX=""`) dan jangan buat monitornya di Kuma, atau hapus/pause kalau sudah dibuat. Check dengan token kosong otomatis dilewati. Pada `MONITOR_MODE="compact"`, hapus juga nama check itu dari `GROUP_SERVICE` (misalnya `GROUP_SERVICE="pm2 php"`).

> Penting: setiap kali config diubah, monitor **Security** akan DOWN. Ini disengaja, supaya setiap perubahan konfigurasi tercatat dan ditinjau. Lihat langkah 6.

## 4. Uji coba

**a0. Validasi config dan uji koneksi ke Kuma.** Perintah ini tidak mengirim heartbeat apa pun:

```bash
sudo kuma-agent.sh check-config --online
```

Perintah ini memeriksa:

- program pendukung dan izin file,
- salah ketik nama setting,
- format URL dan token,
- **token yang dipakai dua monitor** (penyebab monitor berkedip atau salah tempat),
- ambang batas terbalik (WARN ≥ CRIT),
- user/path PM2 dan file password MySQL/Redis,
- koneksi HTTPS ke Kuma.

Perbaiki semua `ERROR` sebelum lanjut. `install.sh` juga menjalankannya otomatis.

Jalankan langkah berikut secara berurutan.

**a. Uji tanpa mengirim apa pun.** Mode ini juga tidak menulis audit log.

```bash
sudo DRY_RUN=1 kuma-agent.sh
```

Pada server yang sehat, hasilnya seperti ini:

```
up   info     ping=12     [vm-prod-01] ✅ CPU 12.4% (iowait 0.8%, steal 0.0%, 4 core)
up   info     ping=63     [vm-prod-01] ✅ RAM 63.1% (4.9G/7.8G, free 2.9G)
...
up   info     ping=4      [vm-prod-01] ✅ waktu tersinkron NTP, offset 4ms, sumber 0.id.pool.ntp.org, zona WIB +07:00
up   info     ping=2      [vm-prod-01] ✅ PM2 2/2 online, mem 386MB
up   info     ping=4      [vm-prod-01] ✅ MySQL mysql active, koneksi 23/151, running 2, query 4ms, up 12d, 8.0.36
up   info     ping=1      [vm-prod-01] ✅ Redis redis-server active, mem 182.4M (2.3%), 14 client, ping 1ms, v7.0.15
```

Check yang token-nya kosong akan ditandai `skip`. Itu normal untuk layanan yang tidak ada di server tersebut.

Kalau ada baris `down`, baca pesannya lalu perbaiki config.

**b. Kirim sekali ke Kuma.**

```bash
sudo systemctl start kuma-agent.service
```

Setelah itu buka Kuma. Semua monitor harus sudah terisi.

**c. Selesaikan review pertama.** Pada run pertama, monitor Security akan DOWN karena pengisian token tadi tercatat sebagai perubahan config. Tutup dengan:

```bash
sudo kuma-agent.sh ack "Konfigurasi awal kuma-agent, token Kuma diisi, tiket CHG-1001"
```

Dalam ±1 menit semua monitor akan hijau.

## 4a. Keandalan di production

Agent dirancang supaya **satu masalah tidak menjatuhkan monitoring lain**, dan supaya setiap kegagalan terlihat jelas di Kuma, bukan hanya berupa "No heartbeat".

| Kejadian | Yang dilakukan agent | Yang terlihat di Kuma |
|---|---|---|
| Satu check macet (mis. `pm2` hang, MySQL tidak menjawab, D-Bus macet) | Check dihentikan setelah `CHECK_TIMEOUT` detik (bawaan 25), beserta semua proses turunannya. Check lain tetap jalan. | Monitor itu 🔴 `check pm2 tidak selesai dalam 25 detik dan dihentikan`; monitor lain normal |
| Satu check crash / error script | Error ditangkap, check lain tetap jalan | Monitor itu 🔴 `check ram gagal dijalankan (exit 1): <pesan error>` |
| `systemctl` / `timedatectl` macet | Setiap pemanggilan dibatasi `CMD_TIMEOUT` detik (bawaan 10) | Check terkait 🔴 dengan pesan jelas, bukan menggantung |
| Run sebelumnya belum selesai | Run baru dilewati (kunci `flock`). Kalau bertumpuk 3x berturut-turut, dicatat sebagai event | Tidak ada push ganda atau status saling timpa |
| Config salah sintaks (mis. tanda kutip tidak ditutup) | Config **tidak dibaca sama sekali**, agent berhenti dengan pesan baris yang salah | Semua monitor "No heartbeat", lalu `journalctl -u kuma-agent` menunjukkan baris yang salah |
| Disk penuh, audit log tidak bisa ditulis | Push ke Kuma tetap jalan. Hash log tidak dimajukan, jadi tidak ada alarm manipulasi palsu setelah disk lega | Monitor Security 🔴 `audit log GAGAL ditulis sejak ...` |
| Kuma lambat / tidak bisa dihubungi | Setiap push maksimal ±18 detik (timeout 8 detik, 1x ulang), lalu dicatat `push_failed` | Monitor "No heartbeat" sampai Kuma pulih |
| Agent dibunuh paksa / VM restart di tengah run | Sisa file run dibersihkan otomatis di run berikutnya | Tidak ada efek |
| Banyak VM mengirim bersamaan | Setiap VM menunda 0–`PUSH_SPREAD_SEC` detik (bawaan 10), tetap per hostname | Beban Kuma tersebar, jarak antar-heartbeat tetap 60 detik |

**Batas resource** (di `kuma-agent.service`), supaya agent tidak pernah mengganggu aplikasi di server:

| Batas | Nilai |
|---|---|
| CPU | maksimal 25% satu core (`CPUQuota=25%`) |
| Memori | maksimal 256 MB (`MemoryMax=256M`) |
| Jumlah proses/thread | maksimal 128 (`TasksMax=128`) |
| Prioritas I/O | terendah (`IOSchedulingClass=idle`), plus `Nice=10` |
| Waktu run | maksimal 55 detik (`TimeoutStartSec=55`) |

**Setting keandalan** di `/etc/kuma-agent/kuma-agent.conf` (otomatis ditambahkan saat upgrade):

```bash
CHECK_TIMEOUT=25      # 5-35 detik
PUSH_SPREAD_SEC=10    # 0-15 detik; CHECK_TIMEOUT + PUSH_SPREAD_SEC maksimal 40
CMD_TIMEOUT=10        # batas waktu systemctl / timedatectl
```

### Memeriksa kesehatan agent

```bash
sudo kuma-agent.sh status
```

```
kuma-agent 2.6.0 — host stg-digit-db — mode detail
Timer      : active, run berikutnya Thu 2026-12-03 19:01:00 WIB
Run terakhir: 2026-12-03T19:00:07+07:00 (21 detik lalu), durasi 4 detik (termasuk jeda sebar 3 detik)

  cpu        up    info      OK CPU 12.0% (iowait 0.2%, steal 0.0%, 4 core)
  mysql      up    info      OK MySQL mysql active, koneksi 23/151, ...
  pm2        down  critical  CRITICAL check pm2 tidak selesai dalam 25 detik dan dihentikan (proses macet?)
  ...

MASALAH  check dihentikan karena macet: pm2
```

Perintah ini keluar dengan kode 1 kalau agent bermasalah: run terakhir lebih dari 3 menit lalu, ada check macet, run bertumpuk, atau audit log gagal ditulis. Kode ini bisa dipakai untuk pemeriksaan otomatis lain.

### Monitor berkedip "No heartbeat in the time window"

Kalau di Kuma muncul DOWN "No heartbeat in the time window" lalu UP **di detik yang sama**, agent sebenarnya mengirim, hanya beberapa detik lebih lambat dari batas Kuma. Penyebabnya hampir selalu **Heartbeat Interval 60 detik**, sama persis dengan jarak kiriman agent, tanpa retry.

Aturannya: **Heartbeat Interval minimal 90 detik dan Retries minimal 1** untuk setiap monitor push. Dengan itu, kiriman yang telat sampai 30 detik tidak dianggap gangguan. Kalau VM benar-benar mati, DOWN tetap muncul dalam ±2,5 menit.

`fleet/kuma-doctor.py` memeriksa dan memperbaiki semua monitor sekaligus, dari komputer admin (Python 3 bawaan, tanpa `pip install`):

```bash
cd kuma-agent/fleet
python3 kuma-doctor.py --url https://kuma.domain.com                                  # laporan saja
python3 kuma-doctor.py --url https://kuma.domain.com --fix --ticket CHG-1234          # interval 90 + retries 1
python3 kuma-doctor.py --url https://kuma.domain.com --fix --rename --ticket CHG-1234 # + ganti nama sesuai VM pengirim
```

Yang diperiksa untuk setiap monitor push:

| Temuan | Arti | Diperbaiki `--fix`? |
|---|---|---|
| `interval 60s terlalu ketat` | Kiriman telat 1 detik langsung DOWN | Ya, jadi 90 detik (atur dengan `--interval`) |
| `retries 0` | Tidak ada toleransi satu kali terlambat | Ya, jadi 1 |
| `Nx DOWN palsu 'No heartbeat'` | Riwayat kedipan karena kiriman telat beberapa detik | Hilang sendiri setelah interval diperbaiki |
| `Nx tidak ada kiriman` | Gangguan sungguhan: VM/agent mati, atau token salah | Tidak, perlu dicek manual |
| `TOKEN DIPAKAI >1 VM` | Dua VM mengirim ke monitor yang sama, status saling timpa | Tidak. Buat monitor terpisah untuk tiap VM, isi token barunya di config VM yang bersangkutan |
| `nama 'vm-prod-01' tapi data dari VM 'stg-digit-app'` | Nama monitor tidak sesuai VM pengirim | Ya, dengan `--rename` |

Pengamanannya sama dengan `tag-sync.py`: wajib HTTPS, password diketik dan tidak disimpan, 2FA ditanyakan, perubahan butuh `--fix --ticket` dan konfirmasi "ya", serta dicatat di `fleet/logs/kuma-doctor-YYYYMM.jsonl`.

Jalankan `kuma-doctor.py` (tanpa `--fix`) setelah menambah VM atau monitor baru, dan sebulan sekali bersama rutinitas audit di bagian 8.

### Kompatibilitas

| Ubuntu | Status | Catatan |
|---|---|---|
| 24.04 | Didukung | |
| 22.04 | Didukung | |
| 20.04 | Didukung | |
| 18.04 | Didukung | systemd 237: status sinkron waktu dibaca dari `timedatectl status`. Dengan `systemd-timesyncd`, offset waktu tidak tersedia (tampil `?ms`). Pasang `chrony` kalau butuh nilai offset. jq 1.5 didukung. |
| 16.04 atau lebih lama | Tidak didukung | bash 4.3 dan systemd 229 terlalu lama; sudah lama tidak menerima update keamanan |

Sinkronisasi waktu dibaca berurutan dari `timedatectl` → `chronyc` → `ntpq` (ntpd), tergantung yang terpasang.

## 5. Pemakaian sehari-hari

Di hari biasa tidak ada yang perlu dikerjakan. Agent berjalan sendiri tiap menit. Kalau ada notifikasi masuk:

| Notifikasi | Tindakan |
|---|---|
| 🔴 CPU / RAM / Load | Cek proses berat (`top`, `pm2 monit`). Kalau lonjakannya rutin, naikkan kapasitas VM. |
| 🔴 Disk | Bersihkan log atau file lama, atau perbesar disk. Cek dengan `df -h` dan `du -sh /var/log/*`. |
| ⚠️ di pesan (status masih hijau) | Belum darurat. Rencanakan tindakan sebelum mencapai batas CRITICAL. |
| 🔴 Time | Cek NTP: `timedatectl`, lalu `chronyc tracking` atau `systemctl restart systemd-timesyncd`. |
| 🔴 PM2 `errored` / instance kurang | `pm2 logs <app> --lines 100` untuk melihat penyebab, lalu `pm2 restart <app>`. |
| 🔴 PM2 `crash loop` | Aplikasi terus crash walau tampak `online`. Cek `pm2 logs <app> --err --lines 200`. Penyebab umum: koneksi DB/Redis gagal, env var hilang setelah deploy, atau port bentrok. Kalau terjadi setelah deploy, rollback dulu. |
| ⚠️ PM2 memori dekat `max_memory_restart` | Kemungkinan memory leak. Cek tren di grafik Kuma, lalu jadwalkan `pm2 reload <app>` di luar jam sibuk sambil diselidiki. |
| ⚠️/🔴 PM2 event loop lag | Aplikasi lambat merespons (query lambat, proses sinkron berat). Cek `pm2 monit`, log, dan slow query MySQL. |
| ⚠️ PM2 startup / belum `pm2 save` | Jalankan `pm2 startup systemd` dan `pm2 save` sebagai user PM2. Tanpa ini, app tidak kembali setelah reboot. |
| 🔴 PHP | `systemctl status php8.3-fpm`, cek `/var/log/php8.3-fpm.log`. |
| 🔴 Nginx | `nginx -t` untuk melihat baris config yang salah, `systemctl status nginx`. |
| 🔴 MySQL tidak bisa konek | `systemctl status mysql`, cek `/var/log/mysql/error.log`, dan pastikan disk tidak penuh. |
| 🔴/⚠️ MySQL koneksi tinggi | `SHOW PROCESSLIST;` untuk melihat siapa yang memakai koneksi. Cek connection pool aplikasi, atau naikkan `max_connections`. |
| ⚠️ MySQL koneksi gagal/ditolak | Cek log aplikasi (password salah setelah deploy?) dan log MySQL untuk IP asing. Bisa jadi percobaan brute force, laporkan ke tim keamanan. |
| 🔴 MySQL replikasi | `SHOW REPLICA STATUS\G` (atau `SHOW SLAVE STATUS\G`), baca `Last_IO_Error` / `Last_SQL_Error`. |
| 🔴 Redis PING gagal | `systemctl status redis-server`, `redis-cli PING`, cek `/var/log/redis/redis-server.log`. |
| 🔴/⚠️ Redis memori / eviction | `redis-cli INFO memory`. Cek key besar dengan `redis-cli --bigkeys`, atur TTL, atau naikkan `maxmemory`. |
| 🔴 Redis RDB/AOF gagal | Biasanya disk penuh atau izin folder data. Cek `df -h` dan log Redis. |
| 🔴 Security | Ikuti langkah 6. |
| Monitor Nginx/PHP/PM2 merah di server yang memang tidak memakainya | Isi `DISABLED_CHECKS` (bagian 3), lalu Pause monitornya di Kuma. |
| Semua monitor VM DOWN bersamaan | VM mati, hang, atau jaringannya putus. Cek dari console provider. |

Jadwalkan **Maintenance** di Kuma (Maintenance → Add) sebelum upgrade atau restart terencana, supaya tidak muncul alarm palsu.

Untuk mengecek manual kapan saja:

```bash
sudo DRY_RUN=1 kuma-agent.sh             # semua check
sudo DRY_RUN=1 kuma-agent.sh pm2 nginx   # check tertentu
journalctl -u kuma-agent -n 50           # log service (push gagal, error)
```

## 6. Monitor Security: alur review dan ack

Monitor Security menjadi **DOWN** jika salah satu kondisi ini terjadi:

| Penyebab | Contoh pesan di Kuma |
|---|---|
| Config diubah | `🔴 1 event belum ditinjau: config_changed 09:14 → jalankan: kuma-agent.sh ack "catatan"` |
| Izin file config terlalu terbuka | `🔴 izin config tidak aman \| 1 event belum ditinjau: security 10:02` |
| Audit log diubah, dihapus, atau dipotong | `🔴 audit log TIDAK UTUH (baris 3: hash tidak cocok -> isi baris diubah)` |
| Percobaan koneksi non-HTTPS | `🔴 1 event belum ditinjau: security 11:20` |

Kalau monitor Security DOWN, ikuti alur ini:

**1. Lihat apa yang terjadi.**

```bash
sudo kuma-agent.sh security
```
```
Event keamanan menunggu review (1):
  2026-12-03T09:14:22+07:00  WARNING  config_changed
      Config berubah sejak run sebelumnya
```

**2. Selidiki.** Siapa yang mengubah, apakah perubahannya sah, dan apakah ada tiket change request-nya. Untuk perubahan config, bandingkan dengan backup atau riwayat git, dan cek `last` serta `journalctl _COMM=sudo`.

**3. Perbaiki kalau perlu.** Contohnya `sudo chmod 600 /etc/kuma-agent/kuma-agent.conf`, atau kembalikan config yang tidak sah.

**4. Tandai sudah ditinjau**, dengan catatan yang jelas:

```bash
sudo kuma-agent.sh ack "Perubahan RAM_WARN 85->80 oleh tim infra, disetujui, tiket CHG-1023"
```

Aturan ack:

- Wajib dijalankan dengan `sudo` (root).
- Catatan wajib diisi, minimal 10 karakter. Tulis apa yang dicek dan nomor tiketnya.
- Nama peninjau diambil otomatis dari user yang menjalankan sudo.
- Semua event yang ditutup, nama peninjau, dan catatannya tersimpan di audit log sebagai event `security_ack`. Ini yang ditunjukkan ke auditor.

> Ack tidak menghapus masalah yang masih berlangsung. Misalnya, kalau izin config masih 644, monitor tetap DOWN walaupun sudah di-ack. Perbaiki penyebabnya dulu.

## 7. Kalau audit log rusak (karantina)

Kalau monitor Security menunjukkan `audit log TIDAK UTUH`, artinya ada yang mengubah atau menghapus isi log. Perlakukan ini sebagai **insiden keamanan**:

1. **Jangan** hapus atau edit log. Laporkan ke tim keamanan atau ISMS dan buat tiket insiden.
2. Lihat detail kerusakannya:
   ```bash
   sudo kuma-agent.sh verify
   ```
3. Amankan file yang rusak sebagai barang bukti, lalu mulai log baru:
   ```bash
   sudo kuma-agent.sh quarantine "Investigasi INC-0042: baris 3 diubah manual"
   ```
   File dipindah ke `/var/log/kuma-agent/quarantine/` dalam mode read-only, beserta file `.sha256`-nya.
4. Setelah investigasi selesai, tutup event-nya:
   ```bash
   sudo kuma-agent.sh ack "INC-0042 selesai: <ringkasan temuan & tindakan>"
   ```

## 8. Rutinitas bulanan untuk audit ISO 27001

Lakukan di awal setiap bulan dan simpan hasilnya sebagai rekaman (misalnya di folder ISMS atau sistem dokumen):

```bash
# 1. Pastikan log utuh
sudo kuma-agent.sh verify > verify-$(hostname)-$(date +%Y%m).txt

# 2. Laporan bulan lalu (teks untuk dibaca, CSV untuk lampiran)
sudo kuma-agent.sh report 30     > laporan-$(hostname)-$(date +%Y%m).txt
sudo kuma-agent.sh report 30 csv > laporan-$(hostname)-$(date +%Y%m).csv

# 3. Pastikan tidak ada event yang menggantung
sudo kuma-agent.sh security
```

Cara membaca laporan:

```
CHECK           SAMPEL  CAKUPAN  TERSEDIA WARNING  INSIDEN      MIN    RATA2     MAKS
cpu              43187    99.9%  100.000%      12        0        3     21.4       97
disk             43187    99.9%  100.000%    8640        0       71     79.2       83
pm2              43187    99.9%   99.861%       0        3        2      2.9        3
```

- **CAKUPAN** di bawah 100% berarti ada periode agent atau VM tidak berjalan. Pastikan alasannya tercatat (maintenance atau insiden).
- **TERSEDIA** adalah persentase waktu layanan dalam keadaan UP. Bandingkan dengan target SLA.
- **WARNING** yang tinggi (contoh: disk) adalah masukan untuk **capacity planning** (A.8.6).
- **INSIDEN** harus cocok dengan catatan insiden di bagian bawah laporan dan dengan tiket.
- Bagian **EVENT KEAMANAN** harus lengkap dengan `security_ack` dan catatannya.

Untuk tinjauan tahunan atau management review, buat laporan 365 hari dengan `report 365 csv`.

## 9. Pemecahan masalah

| Gejala | Penyebab dan solusi |
|---|---|
| `check X tidak selesai dalam 25 detik dan dihentikan` | Ada perintah yang macet di check itu. Jalankan `sudo DRY_RUN=1 kuma-agent.sh X` untuk melihat langsung. Untuk PM2: cek `sudo -u <PM2_USER> pm2 list`. Untuk MySQL/Redis: cek koneksi manual. |
| `check X gagal dijalankan (exit N): ...` | Error di dalam check. Pesan error-nya ikut ditampilkan; detail lengkap di `journalctl -u kuma-agent -n 50`. Kirim pesannya ke tim yang merawat agent. |
| `Run sebelumnya masih berjalan, run ini dilewati` di journal | Ada run yang macet lebih dari 1 menit. Cek `sudo kuma-agent.sh status` dan `ps aux \| grep kuma-agent`. |
| `Config rusak (kesalahan sintaks)` | Perbaiki baris yang disebut (biasanya tanda kutip tidak ditutup), lalu `sudo kuma-agent.sh check-config`. |
| Security 🔴 `audit log GAGAL ditulis` | Disk penuh atau izin `/var/log/kuma-agent` berubah. Cek `df -h /var/log`. Alert hilang sendiri setelah log bisa ditulis lagi. |
| Semua monitor tidak pernah terisi | Cek `journalctl -u kuma-agent -n 50`. Biasanya `KUMA_URL` salah, sertifikat tidak dipercaya (isi `KUMA_CA_FILE`), atau firewall memblok. |
| `KUMA_URL harus HTTPS` | Ganti URL ke `https://`. Pakai `ALLOW_INSECURE_HTTP=1` hanya untuk jaringan internal tertutup, dan catat sebagai risiko. |
| PM2 `tidak merespon` | `PM2_USER` atau `PM2_BIN` salah. Cek dengan `sudo -u deploy -i which pm2`. |
| PHP `health HTTP 404` | File `health.php` belum ada atau URL-nya salah. |
| MySQL `Access denied for user` | Password atau host di `mysql.cnf` salah, atau user dibuat untuk host lain (`'kuma_monitor'@'%'` vs `@'localhost'`). Tes dengan perintah di bagian 3. |
| MySQL `client mysql/mariadb tidak terinstall` | `sudo apt install default-mysql-client` (atau `mariadb-client`). |
| MySQL `service ... tidak ditemukan` padahal MySQL ada di Docker | Isi `MYSQL_UNIT="none"` dan `host=`/`port=` di `mysql.cnf`. |
| MySQL replikasi `lag tidak diketahui` | `Seconds_Behind_Source` bernilai NULL, biasanya karena replikasi tersendat. Cek `SHOW REPLICA STATUS\G`. |
| Server replica, tapi info replikasi tidak muncul di pesan | User monitoring belum punya hak baca replikasi. Tambahkan `REPLICATION CLIENT` (MariaDB 10.5+: `SLAVE MONITOR`). |
| Redis `NOAUTH Authentication required` | Redis memakai password, tapi `redis.pass` belum dibuat atau isinya salah. |
| Redis `WRONGPASS` / `NOPERM` | Password atau user ACL salah, atau user ACL belum diberi izin `+ping +info`. |
| Redis `redis-cli tidak terinstall` | `sudo apt install redis-tools`. |
| Security merah: `izin mysql.cnf/redis.pass tidak aman` | `sudo chown root:root <file> && sudo chmod 600 <file>`. |
| Time selalu DOWN | NTP tidak aktif: `sudo timedatectl set-ntp true`, lalu pasang chrony (`apt install chrony`). |
| Security DOWN setelah upgrade agent | Normal, config atau versi berubah. Jalankan `security`, lalu `ack` dengan catatan upgrade. |
| Monitor berkedip DOWN/UP, pesan "No heartbeat in the time window" | Heartbeat Interval di Kuma terlalu ketat. Jalankan `fleet/kuma-doctor.py --fix` (bagian 4a) untuk mengubah semua monitor ke interval 90 dan retries 1. Pastikan juga timer memakai `OnCalendar` (`sudo kuma-agent.sh check-config`). |
| `verify` gagal setelah logrotate diubah | Jangan pakai `copytruncate` di logrotate. Kembalikan ke file bawaan `/etc/logrotate.d/kuma-agent`. |

## 10. Ringkasan perintah

| Perintah | Fungsi |
|---|---|
| `sudo DRY_RUN=1 kuma-agent.sh [check…]` | Uji tanpa kirim dan tanpa log |
| `sudo kuma-agent.sh [check…]` | Jalankan dan kirim sekarang |
| `sudo kuma-agent.sh security` | Lihat event keamanan yang belum ditinjau |
| `sudo kuma-agent.sh ack "catatan"` | Tandai event sudah ditinjau (tercatat di audit log) |
| `sudo kuma-agent.sh check-config [--online]` | Validasi config (dan uji koneksi ke Kuma), tanpa mengirim heartbeat |
| `sudo kuma-agent.sh status` | Kesehatan agent: run terakhir, durasi, check macet, status tiap check |
| `sudo kuma-agent.sh verify` | Cek integritas seluruh audit log |
| `sudo kuma-agent.sh quarantine "catatan"` | Amankan audit log yang rusak, mulai log baru |
| `sudo kuma-agent.sh report [hari] [csv]` | Laporan ketersediaan, kapasitas, insiden, dan keamanan |
| `kuma-agent.sh --version` | Versi agent |
| `systemctl list-timers kuma-agent.timer` | Cek jadwal run berikutnya |
| `sudo systemctl stop/start kuma-agent.timer` | Hentikan atau jalankan lagi agent |
| `sudo bash uninstall.sh [--purge]` | Hapus agent (audit log tetap disimpan) |
| `python3 fleet/provision.py …` | Buat group, monitor, tag, dan status page untuk banyak VM |
| `fleet/deploy.sh hosts.csv tokens/ --ticket …` | Pasang atau update agent ke banyak VM lewat SSH |

Nama check: `cpu ram swap disk load time pm2 php nginx mysql redis security`

Contoh cek satu layanan: `sudo DRY_RUN=1 kuma-agent.sh mysql redis`

---

## 11. Banyak VM (10–500 VM)

Untuk 50 VM, mode detail berarti 500 monitor. Itu terlalu banyak untuk dibuat manual dan sulit dipantau. Untuk kasus ini gunakan tiga alat di bawah.

### 11.1 Mode ringkas: 3 monitor per VM

Dengan `MONITOR_MODE="compact"`, setiap VM cukup punya 3 monitor:

| Monitor | Isi | Nilai di grafik |
|---|---|---|
| `vm-prod-01 · Resource` | cpu, ram, swap, disk, load | persentase tertinggi |
| `vm-prod-01 · Service` | pm2, php, nginx (sesuai VM) | jumlah masalah |
| `vm-prod-01 · Security` | event keamanan, integritas log, sinkronisasi waktu | jumlah masalah |

Pesannya tetap menyebut penyebab persisnya:

```
🔴 1 masalah | 🔴 RAM 96.1% (7.5G/7.8G, free 0.3G) | ✅ cpu 23% · swap 4% · disk 71% · load 38%
⚠️ 1 peringatan | ⚠️ DISK max 83% (/) | ✅ cpu 12% · ram 61% · swap 0% · load 20%
🔴 1 masalah | 🔴 PM2 2/3 online | bermasalah: queue-worker(errored) | ✅ nginx
✅ semua normal | pm2 · php · nginx
```

50 VM jadi 150 monitor. **Audit log di tiap VM tetap mencatat setiap check secara detail**, jadi bukti ISO 27001 dan `report` tidak berkurang.

### 11.2 Siapkan daftar VM

Di laptop admin atau jump host (bukan di VM), lakukan ini:

```bash
tar xzf kuma-agent.tar.gz && cd kuma-agent/fleet
pip install -r requirements.txt
cp hosts.csv.example hosts.csv        # isi 50 VM
cp common.conf.example common.conf    # setting yang sama untuk semua VM
```

Isi `hosts.csv`:

```
host,env,role,services,ssh
vm-prod-01,prod,web,pm2 php nginx,deploy@10.0.1.11
vm-prod-02,prod,api,pm2 nginx,deploy@10.0.1.12
...
```

### 11.3 Buat semua monitor di Kuma otomatis

```bash
python3 provision.py --url https://kuma.domain.com --hosts hosts.csv --plan       # cek rencana
export KUMA_PASSWORD='...'
python3 provision.py --url https://kuma.domain.com --user admin --hosts hosts.csv \
        --notification "Telegram Ops"                                             # eksekusi
```

Script ini membuat struktur berikut di Kuma:

```
prod                         ← group environment (merah bila ada VM bermasalah)
├── vm-prod-01               ← group VM
│   ├── vm-prod-01 · Resource
│   ├── vm-prod-01 · Service
│   └── vm-prod-01 · Security
├── vm-prod-02
│   └── ...
staging
└── ...
```

Script juga:

- memasang tag `env`, `role`, `jenis`, dan `managed-by` ke semua monitor,
- memasang notifikasi yang dipilih,
- membuat **status page per environment**, misalnya `/status/server-prod`, dengan section Keamanan, Layanan, dan Resource,
- menulis token per VM ke `tokens/<host>.env` (mode 600, **rahasia**).

Aman dijalankan ulang. Monitor yang sudah ada tidak dibuat ganda dan tokennya tidak berubah. Untuk **menambah VM**, cukup tambahkan baris di `hosts.csv` lalu jalankan lagi.

Opsi lain:

- `--mode detail` membuat 10 monitor per VM (monitor service mengikuti kolom `services`).
- `--otp 123456` dipakai bila akun Kuma memakai 2FA.
- `--status-page none` melewati pembuatan status page.

> Catatan: `provision.py` dibuat berdasarkan API Uptime Kuma 2.x (dicek terhadap kode versi 2.5.13). Coba dulu dengan 2–3 VM sebelum menjalankan untuk 50 VM.

### 11.4 Pasang agent ke semua VM

Syarat: login SSH memakai key, dan user SSH bisa `sudo` tanpa password.

```bash
./deploy.sh hosts.csv tokens/ --ticket CHG-2001 --common common.conf --dry-run   # cek rencana
./deploy.sh hosts.csv tokens/ --ticket CHG-2001 --common common.conf             # eksekusi, 10 VM paralel
```

Hasilnya seperti ini:

```
OK     vm-prod-01
OK     vm-prod-02
OK*    vm-prod-07  (terpasang, 1 monitor DOWN saat uji — lihat deploy-logs/.../vm-prod-07.log)
GAGAL  vm-prod-12  (exit 255 — ssh: connect to host 10.0.1.22 port 22: Connection timed out)
Selesai: 48 berhasil, 1 gagal.
```

- `OK*` berarti agent terpasang, tapi ada check yang DOWN (misalnya PM2_USER salah). Baca log VM tersebut.
- Untuk mengulang VM yang gagal: `./deploy.sh hosts.csv tokens/ --ticket CHG-2001 --common common.conf --only vm-prod-12`.
- Nomor `--ticket` wajib diisi. Nomor ini tercatat di config dan di audit log tiap VM, dan perubahan config dari deploy langsung di-ack atas nama tiket tersebut.
- Setting dari deploy ditaruh di blok `# >>> kuma-agent fleet >>>` di akhir config. Deploy ulang hanya mengganti blok itu.

**Update agent ke versi baru:** ekstrak paket baru, lalu jalankan `deploy.sh` yang sama dengan tiket baru.

### 11.5 Cara memantau 50 VM di Kuma

- **Dashboard:** tutup (collapse) group environment. Kalau semua hijau, yang terlihat hanya `prod` dan `staging`. Kalau ada yang merah, buka group-nya dan VM yang bermasalah langsung terlihat.
- **Filter tag:** `jenis: security` menampilkan 50 monitor Security sekaligus. Ini berguna untuk review keamanan harian. `role: db` menampilkan semua server database.
- **Status page per environment:** untuk layar NOC atau tim. Section Keamanan dan Layanan sengaja ditaruh paling atas.
- **Notifikasi:** pakai **Resend Notification** untuk monitor Security dan Service, supaya masalah yang belum ditangani diingatkan lagi.
- **Laporan bulanan:** jalankan `report` di semua VM sekaligus:
  ```bash
  while IFS=, read -r host env role svc ssh; do
    [[ "$host" == host || "$host" == \#* ]] && continue
    ssh -n "${ssh:-$host}" "sudo kuma-agent.sh report 30 csv" | sed "1!s/^/$host,/;1s/^/host,/" > "laporan-$host.csv"
  done < hosts.csv
  ```
