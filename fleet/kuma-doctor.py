#!/usr/bin/env python3
"""
kuma-doctor.py — periksa & perbaiki keandalan monitor push di Uptime Kuma.

Dijalankan dari komputer admin. Hanya memakai Python 3 bawaan (kuma_api.py).

Yang diperiksa untuk setiap monitor push:
  1. Heartbeat Interval terlalu ketat (< 90 detik). Agent mengirim tiap 60 detik;
     interval 60 berarti kiriman yang telat 1 detik saja langsung DOWN
     ("No heartbeat in the time window") lalu UP lagi = alarm palsu.
  2. Retries 0: tidak ada toleransi satu kali terlambat.
  3. Kedipan palsu 24 jam terakhir: "No heartbeat" yang diikuti kiriman sukses
     dalam beberapa detik (bukan gangguan sungguhan).
  4. Token dipakai lebih dari satu VM: pesan heartbeat datang dari >1 hostname,
     status saling timpa.
  5. Nama monitor tidak sesuai VM pengirim (mis. "vm-prod-01 · PHP" padahal
     datanya dari stg-digit-app).

Pemakaian:
    python3 kuma-doctor.py --url https://kuma.domain.com                  # laporan (tidak mengubah apa pun)
    python3 kuma-doctor.py --url ... --fix --ticket CHG-1234              # perbaiki interval & retries
    python3 kuma-doctor.py --url ... --fix --rename --ticket CHG-1234     # + ganti nama sesuai VM pengirim
    python3 kuma-doctor.py --url ... --match stg-digit-app                # hanya monitor yang namanya memuat teks ini

Pengamanan sama dengan tag-sync.py: wajib HTTPS, password diketik (tidak disimpan),
2FA ditanyakan otomatis, perubahan butuh --fix + --ticket + konfirmasi, semua
perubahan dicatat ke logs/kuma-doctor-YYYYMM.jsonl (mode 600).
"""
import argparse, datetime, getpass, json, os, re, stat, sys, time, urllib.parse
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kuma_api import Kuma, KumaError, KumaOTPRequired  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SEP = " · "
HOST_RE = re.compile(r"^\[([^\]]+)\]")
NOHB = "no heartbeat"


def die(msg):
    sys.exit(f"ERROR: {msg}")


def read_password(a):
    if a.password_file:
        st = os.stat(a.password_file)
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            die(f"{a.password_file} harus milik user ini dengan mode 600")
        with open(a.password_file) as f:
            return f.readline().rstrip("\n")
    if not sys.stdin.isatty():
        die("password harus diketik di terminal (atau --password-file dengan mode 600)")
    return getpass.getpass(f"Password Kuma untuk '{a.user}': ")


def connect(a):
    pw = read_password(a)

    def client():
        return Kuma(a.url, cafile=a.ca_file, pin_sha256=a.pin_sha256, timeout=60)
    k = client()
    try:
        try:
            k.connect(a.user, pw, None)
        except KumaOTPRequired:
            if not sys.stdin.isatty():
                die("akun memakai 2FA; jalankan di terminal")
            otp = input("Kode 2FA (6 digit): ").strip()
            k = client()
            k.connect(a.user, pw, otp)
    except (KumaError, OSError) as e:
        die(f"tidak bisa konek ke Kuma: {e}")
    return k


def parse_time(t):
    if not t:
        return None
    t = str(t).replace("T", " ").replace("Z", "")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.datetime.strptime(t[:26], fmt)
        except ValueError:
            pass
    return None


def analyse_beats(beats):
    """Kembalikan (kedipan_palsu, gangguan_nyata, Counter host pengirim)."""
    beats = sorted(beats, key=lambda b: str(b.get("time")))
    hosts = Counter()
    false_flaps = real = 0
    for i, b in enumerate(beats):
        msg = (b.get("msg") or "").strip()
        m = HOST_RE.match(msg)
        if m:
            hosts[m.group(1)] += 1
        if msg.lower().startswith(NOHB):
            t0 = parse_time(b.get("time"))
            nxt = next((x for x in beats[i + 1:] if not (x.get("msg") or "").lower().startswith(NOHB)), None)
            t1 = parse_time(nxt.get("time")) if nxt else None
            if t0 and t1 and (t1 - t0).total_seconds() <= 15 and nxt.get("status") == 1:
                false_flaps += 1
            else:
                real += 1
    return false_flaps, real, hosts


def main():
    ap = argparse.ArgumentParser(description="Periksa & perbaiki keandalan monitor push Uptime Kuma")
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password-file")
    ap.add_argument("--ca-file")
    ap.add_argument("--pin-sha256")
    ap.add_argument("--match", help="hanya monitor yang namanya memuat teks ini")
    ap.add_argument("--hours", type=int, default=24, help="rentang riwayat yang dianalisis (jam, bawaan 24)")
    ap.add_argument("--interval", type=int, default=90, help="Heartbeat Interval target (detik, bawaan 90)")
    ap.add_argument("--fix", action="store_true", help="perbaiki interval/retries (tanpa ini hanya laporan)")
    ap.add_argument("--rename", action="store_true", help="bersama --fix: ganti nama monitor sesuai VM pengirim")
    ap.add_argument("--ticket")
    ap.add_argument("--yes", action="store_true")
    ap.add_argument("--allow-http", action="store_true")
    a = ap.parse_args()

    if urllib.parse.urlsplit(a.url).scheme != "https" and not a.allow_http:
        die("URL Kuma harus https://")
    if not 75 <= a.interval <= 600:
        die("--interval harus 75-600 detik (agent mengirim tiap 60 detik)")
    if a.fix and not (a.ticket and re.match(r"^[A-Za-z0-9_.:/-]{3,40}$", a.ticket)):
        die("--fix wajib disertai --ticket <nomor change request>")
    if a.rename and not a.fix:
        die("--rename hanya bersama --fix")

    k = connect(a)
    mons = [m for m in k.monitors.values()
            if m.get("type") == "push" and (not a.match or a.match in (m.get("name") or ""))]
    if not mons:
        die("tidak ada monitor push yang cocok")

    print(f"Memeriksa {len(mons)} monitor push, riwayat {a.hours} jam terakhir...\n")
    plan, report = [], []
    token_hosts = {}
    for m in sorted(mons, key=lambda x: x.get("name") or ""):
        issues, changes = [], {}
        name = m.get("name") or f"#{m['id']}"
        if not m.get("active", True):
            report.append((name, ["dijeda (Paused), dilewati"]))
            continue
        iv, rt = int(m.get("interval") or 0), int(m.get("maxretries") or 0)
        if iv < a.interval:
            issues.append(f"interval {iv}s terlalu ketat (agent kirim tiap 60s) -> {a.interval}s")
            changes["interval"] = a.interval
            changes["retryInterval"] = 60
        if rt < 1:
            issues.append("retries 0 -> 1 (toleransi 1x terlambat)")
            changes["maxretries"] = 1
        try:
            res = k.call("getMonitorBeats", m["id"], a.hours)
            beats = res.get("data", []) if isinstance(res, dict) else []
        except KumaError as e:
            beats = []
            issues.append(f"riwayat tidak bisa dibaca ({e})")
        flaps, real, hosts = analyse_beats(beats)
        if flaps:
            issues.append(f"{flaps}x DOWN palsu 'No heartbeat' (kiriman telat beberapa detik)")
        if real:
            issues.append(f"{real}x tidak ada kiriman (VM/agent mati atau token salah?)")
        if len(hosts) > 1:
            issues.append("TOKEN DIPAKAI >1 VM: " + ", ".join(f"{h} ({n}x)" for h, n in hosts.most_common())
                          + " -> beri tiap VM monitor & token sendiri")
        elif len(hosts) == 1:
            h = next(iter(hosts))
            if SEP in name:
                prefix, rest = name.split(SEP, 1)
                if prefix != h:
                    issues.append(f"nama '{prefix}' tapi data dari VM '{h}'")
                    if a.rename:
                        changes["name"] = f"{h}{SEP}{rest}"
        tok = m.get("pushToken")
        if tok:
            token_hosts.setdefault(tok, []).append(name)
        report.append((name, issues))
        if changes:
            plan.append((m, changes))

    for tok, names in token_hosts.items():
        if len(names) > 1:
            print(f"!! Token sama dipakai beberapa monitor: {', '.join(names)}")

    ok = 0
    for name, issues in report:
        if issues:
            print(f"  {name}")
            for i in issues:
                print(f"     - {i}")
        else:
            ok += 1
    print(f"\n{ok} monitor sehat, {len(report) - ok} perlu perhatian, {len(plan)} bisa diperbaiki otomatis.")
    print("Catatan: DOWN palsu / gangguan di atas adalah riwayat; tetap terlihat sampai keluar dari rentang --hours.")

    if not plan:
        k.close()
        return
    if not a.fix:
        print("\nTerapkan perbaikan interval/retries dengan: --fix --ticket <nomor CR>  (tambah --rename untuk ganti nama)")
        k.close()
        return
    print("\nRencana perubahan:")
    for m, ch in plan:
        print(f"  {m['name']}: " + ", ".join(f"{kk}={v}" for kk, v in ch.items()))
    if not a.yes:
        if not sys.stdin.isatty():
            die("konfirmasi butuh terminal; pakai --yes untuk otomasi")
        if input(f"\nTerapkan {len(plan)} perubahan (tiket {a.ticket})? ketik 'ya': ").strip().lower() != "ya":
            print("Dibatalkan.")
            k.close()
            return

    logdir = os.path.join(HERE, "logs")
    os.makedirs(logdir, mode=0o700, exist_ok=True)
    logpath = os.path.join(logdir, time.strftime("kuma-doctor-%Y%m.jsonl"))
    fd = os.open(logpath, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    done = err = 0
    with os.fdopen(fd, "a") as log:
        for m, ch in plan:
            before = {kk: m.get(kk) for kk in ch}
            try:
                full = k.call("getMonitor", m["id"])["monitor"]
                full.update(ch)
                k.call("editMonitor", full)
                done += 1
                ok_, msg = True, ""
            except KumaError as e:
                err += 1
                ok_, msg = False, str(e)
                print(f"  gagal {m['name']}: {e}")
            log.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "operator": getpass.getuser(),
                                  "kuma_user": a.user, "ticket": a.ticket, "kuma": a.url, "monitor_id": m["id"],
                                  "monitor": m["name"], "before": before, "after": ch, "ok": ok_, "error": msg},
                                 ensure_ascii=False) + "\n")
    k.close()
    print(f"\nSelesai: {done} monitor diperbaiki, {err} gagal. Log: {logpath}")
    sys.exit(1 if err else 0)


if __name__ == "__main__":
    main()
