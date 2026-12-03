# Panduan Penggunaan Kuma Agent 2.1

Panduan langkah demi langkah dari pemasangan sampai audit. Untuk detail teknis dan pemetaan kontrol ISO/IEC 27001:2022, lihat `README.md`.

Daftar isi:
1. Persiapan di Uptime Kuma
2. Instalasi di VM
3. Mengisi konfigurasi
4. Uji coba
5. Pemakaian sehari-hari
6. Monitor Security: alur review dan ack
7. Kalau audit log rusak (karantina)
8. Rutinitas bulanan untuk audit ISO 27001
9. Pemecahan masalah
10. Ringkasan perintah

---

## 1. Persiapan di Uptime Kuma

Buat **10 monitor** per VM. Gunakan nama dan pengaturan seperti tabel di bawah ini.

| Nama monitor | Tag `jenis` | Heartbeat | Retries |
|---|---|---|---|
| `vm-prod-01 · CPU (%)` | resource | 60 | 2 |
| `vm-prod-01 · RAM (%)` | resource | 60 | 1 |
| `vm-prod-01 · Swap (%)` | resource | 60 | 1 |
| `vm-prod-01 · Disk (%)` | resource | 60 | 1 |
| `vm-prod-01 · Load (%/core)` | resource | 60 | 2 |
| `vm-prod-01 · Time (offset ms)` | security | 60 | 1 |
| `vm-prod-01 · PM2 (app online)` | service | 60 | 0 |
| `vm-prod-01 · PHP (ms)` | service | 60 | 0 |
| `vm-prod-01 · Nginx (ms)` | service | 60 | 0 |
| `vm-prod-01 · Security` | security | 60 | 0 |

Langkah untuk setiap monitor:

1. Klik **Add New Monitor**.
2. Isi **Monitor Type** dengan **Push**.
3. Isi **Friendly Name** sesuai tabel.
4. Isi **Heartbeat Interval** `60` dan **Retries** sesuai tabel.
5. Di **Monitor Group**, pilih `vm-prod-01`. Kalau group belum ada, buat dulu monitor bertipe **Group** dengan nama itu.
6. Di **Tags**, tambahkan `env: prod`, `role: web`, dan `jenis: …` sesuai tabel.
7. Di **Notifications**, aktifkan kanal yang dipakai (Telegram, Email, dll).
8. Salin **Push URL**. Tokennya adalah bagian setelah `/api/push/`:
   `https://kuma.domain.com/api/push/`**`aB3kQ9xZ1p`**`?status=up&msg=OK&ping=`
9. Klik **Save**.

Catat 10 token tersebut. Token akan diisi di langkah 3.

Pengaturan tambahan yang disarankan:

- **Status Page**: buat dua section, "Resource" (CPU, RAM, Swap, Disk, Load) dan "Service and security" (Time, PM2, PHP, Nginx, Security).
- **Settings → Security**: aktifkan 2FA untuk akun admin Kuma.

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

Kalau Kuma memakai sertifikat dari CA internal, isi `KUMA_CA_FILE="/etc/ssl/certs/ca-internal.pem"`.

> Penting: setiap kali config diubah, monitor **Security** akan DOWN. Ini disengaja, supaya setiap perubahan konfigurasi tercatat dan ditinjau. Lihat langkah 6.

## 4. Uji coba

Jalankan tiga langkah berikut secara berurutan.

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
```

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

## 5. Pemakaian sehari-hari

Di hari biasa tidak ada yang perlu dikerjakan. Agent berjalan sendiri tiap menit. Kalau ada notifikasi masuk:

| Notifikasi | Tindakan |
|---|---|
| 🔴 CPU / RAM / Load | Cek proses berat (`top`, `pm2 monit`). Kalau lonjakannya rutin, naikkan kapasitas VM. |
| 🔴 Disk | Bersihkan log atau file lama, atau perbesar disk. Cek dengan `df -h` dan `du -sh /var/log/*`. |
| ⚠️ di pesan (status masih hijau) | Belum darurat. Rencanakan tindakan sebelum mencapai batas CRITICAL. |
| 🔴 Time | Cek NTP: `timedatectl`, lalu `chronyc tracking` atau `systemctl restart systemd-timesyncd`. |
| 🔴 PM2 | `pm2 logs <app> --lines 100` untuk melihat penyebab, lalu `pm2 restart <app>`. |
| 🔴 PHP | `systemctl status php8.3-fpm`, cek `/var/log/php8.3-fpm.log`. |
| 🔴 Nginx | `nginx -t` untuk melihat baris config yang salah, `systemctl status nginx`. |
| 🔴 Security | Ikuti langkah 6. |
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
| Semua monitor tidak pernah terisi | Cek `journalctl -u kuma-agent -n 50`. Biasanya `KUMA_URL` salah, sertifikat tidak dipercaya (isi `KUMA_CA_FILE`), atau firewall memblok. |
| `KUMA_URL harus HTTPS` | Ganti URL ke `https://`. Pakai `ALLOW_INSECURE_HTTP=1` hanya untuk jaringan internal tertutup, dan catat sebagai risiko. |
| PM2 `tidak merespon` | `PM2_USER` atau `PM2_BIN` salah. Cek dengan `sudo -u deploy -i which pm2`. |
| PHP `health HTTP 404` | File `health.php` belum ada atau URL-nya salah. |
| Time selalu DOWN | NTP tidak aktif: `sudo timedatectl set-ntp true`, lalu pasang chrony (`apt install chrony`). |
| Security DOWN setelah upgrade agent | Normal, config atau versi berubah. Jalankan `security`, lalu `ack` dengan catatan upgrade. |
| `verify` gagal setelah logrotate diubah | Jangan pakai `copytruncate` di logrotate. Kembalikan ke file bawaan `/etc/logrotate.d/kuma-agent`. |

## 10. Ringkasan perintah

| Perintah | Fungsi |
|---|---|
| `sudo DRY_RUN=1 kuma-agent.sh [check…]` | Uji tanpa kirim dan tanpa log |
| `sudo kuma-agent.sh [check…]` | Jalankan dan kirim sekarang |
| `sudo kuma-agent.sh security` | Lihat event keamanan yang belum ditinjau |
| `sudo kuma-agent.sh ack "catatan"` | Tandai event sudah ditinjau (tercatat di audit log) |
| `sudo kuma-agent.sh verify` | Cek integritas seluruh audit log |
| `sudo kuma-agent.sh quarantine "catatan"` | Amankan audit log yang rusak, mulai log baru |
| `sudo kuma-agent.sh report [hari] [csv]` | Laporan ketersediaan, kapasitas, insiden, dan keamanan |
| `kuma-agent.sh --version` | Versi agent |
| `systemctl list-timers kuma-agent.timer` | Cek jadwal run berikutnya |
| `sudo systemctl stop/start kuma-agent.timer` | Hentikan atau jalankan lagi agent |
| `sudo bash uninstall.sh [--purge]` | Hapus agent (audit log tetap disimpan) |

Nama check: `cpu ram swap disk load time pm2 php nginx security`
