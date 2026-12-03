#!/usr/bin/env python3
"""
tag-sync.py — atur tag Uptime Kuma dari KOMPUTER ADMIN saja.

Tag didefinisikan terpusat di komputer admin (file inventaris atau argumen),
lalu dipasang ke monitor milik tiap host di Kuma. VM tidak terlibat sama sekali:
tidak ada SSH ke VM, tidak ada setting tag di VM, dan data dari VM tidak dipakai
untuk mengubah Kuma.

Hanya memakai Python 3 bawaan (kuma_api.py di folder ini), tanpa `pip install`.

Pengamanan:
  * wajib HTTPS (sertifikat diverifikasi; CA internal lewat --ca-file;
    opsional certificate pinning lewat --pin-sha256)
  * password diketik saat dijalankan (tidak lewat environment variable);
    alternatif --password-file hanya diterima bila mode 600 milik user sendiri
  * kode 2FA ditanyakan otomatis bila akun memakai 2FA
  * default hanya MENAMPILKAN RENCANA; perubahan butuh --apply, --ticket, dan konfirmasi
  * setiap perubahan dicatat ke logs/tag-sync-YYYYMM.jsonl (mode 600)
  * hanya monitor milik host yang disebut yang disentuh; tag lain yang dipasang
    manual tidak dihapus (kecuali nilai lama dari nama tag yang dikelola)

Pemakaian:
    # satu host
    python3 tag-sync.py --url https://kuma.domain.com --host stg-digit-db --tag env:stg --tag role:db
    python3 tag-sync.py ... --apply --ticket CHG-1234

    # banyak host dari file inventaris (CSV, baris diawali # diabaikan):
    #   host,env,role,tags
    #   stg-digit-db,stg,db,
    #   vm-prod-01,prod,web,tim:payment kritis
    python3 tag-sync.py --url https://kuma.domain.com --inventory hosts.csv
    python3 tag-sync.py --url https://kuma.domain.com --inventory hosts.csv --apply --ticket CHG-1234

Monitor milik host dikenali dari:
  1. monitor bertipe Group bernama persis sama dengan host, beserta semua isinya
  2. monitor yang namanya diawali "<host> · " (mis. "stg-digit-db · CPU (%)")
Tag jenis:resource / service / security ditentukan dari nama monitor (CPU, RAM,
Swap, Disk, Load, Resource -> resource; Time, Security -> security; PM2, PHP, Nginx,
MySQL, Redis, Service -> service). Matikan dengan --no-jenis.
"""
import argparse, csv, getpass, json, os, re, stat, sys, time, urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kuma_api import Kuma, KumaError, KumaOTPRequired  # noqa: E402  (hanya library bawaan Python)

SEP = " · "
TAG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
VAL_RE = re.compile(r"^[A-Za-z0-9_./-]{0,60}$")
JENIS = [
    ("resource", ("cpu", "ram", "swap", "disk", "load", "resource")),
    ("security", ("time", "security")),
    ("service", ("pm2", "php", "nginx", "mysql", "redis", "service")),
]
COLORS = {
    "env": "#2563EB", "role": "#7C3AED", "jenis": "#059669", "managed-by": "#6B7280",
    "prod": "#DC2626", "production": "#DC2626", "stg": "#EA580C", "staging": "#EA580C",
    "dev": "#16A34A", "resource": "#2563EB", "service": "#7C3AED", "security": "#DB2777",
}
DEFAULT_COLOR = "#6B7280"
HERE = os.path.dirname(os.path.abspath(__file__))


def die(msg):
    sys.exit(f"ERROR: {msg}")


def parse_tag(t):
    name, _, val = t.partition(":")
    if not TAG_RE.match(name) or not VAL_RE.match(val):
        die(f"tag tidak valid: '{t}' (huruf, angka, - _ . ; format nama atau nama:nilai)")
    return name, val


def read_inventory(path):
    with open(path, newline="") as f:
        lines = [ln for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
    rows = list(csv.DictReader(lines))
    if not rows or "host" not in (rows[0].keys() if rows else []):
        die(f"{path}: butuh kolom 'host' di baris judul (contoh: host,env,role,tags)")
    out = {}
    for r in rows:
        host = (r.get("host") or "").strip()
        if not host:
            continue
        tags = []
        for col in ("env", "role"):
            v = (r.get(col) or "").strip()
            if v:
                tags.append(parse_tag(f"{col}:{v}"))
        for t in (r.get("tags") or "").split():
            tags.append(parse_tag(t))
        if host in out:
            die(f"{path}: host ganda '{host}'")
        out[host] = tags
    return out


def read_password(a):
    if a.password_file:
        st = os.stat(a.password_file)
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            die(f"{a.password_file} harus milik user ini dengan mode 600 (sekarang {oct(stat.S_IMODE(st.st_mode))})")
        with open(a.password_file) as f:
            return f.readline().rstrip("\n")
    if os.environ.get("KUMA_PASSWORD"):
        print("Catatan: KUMA_PASSWORD di environment diabaikan demi keamanan; password ditanyakan langsung.")
    if not sys.stdin.isatty():
        die("password harus diketik di terminal (atau pakai --password-file dengan mode 600)")
    return getpass.getpass(f"Password Kuma untuk '{a.user}': ")


def jenis_of(name):
    suffix = name.split(SEP, 1)[1].lower() if SEP in name else name.lower()
    for j, keys in JENIS:
        if any(suffix.startswith(k) for k in keys):
            return j
    return None


def host_monitors(monitors, host):
    groups = [m for m in monitors.values() if m.get("type") == "group" and m.get("name") == host]
    gids = {m["id"] for m in groups}
    members = {m["id"]: m for m in monitors.values()
               if (m.get("parent") in gids) or (m.get("name") or "").startswith(host + SEP)}
    for g in groups:
        members.pop(g["id"], None)
    return groups, list(members.values())


def main():
    ap = argparse.ArgumentParser(description="Atur tag Uptime Kuma dari komputer admin (tanpa menyentuh VM)")
    ap.add_argument("--url", required=True, help="URL Kuma, wajib https://")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password-file", help="file berisi password (mode 600). Default: ditanyakan")
    ap.add_argument("--ca-file", help="CA bundle bila sertifikat Kuma dari CA internal")
    ap.add_argument("--pin-sha256", help="sidik SHA-256 sertifikat Kuma (certificate pinning), opsional")
    ap.add_argument("--inventory", help="CSV: host,env,role,tags")
    ap.add_argument("--host", action="append", default=[], help="nama host (boleh berulang, pakai bersama --tag)")
    ap.add_argument("--tag", action="append", default=[], help="tag untuk --host, mis. env:stg (boleh berulang)")
    ap.add_argument("--no-jenis", action="store_true", help="jangan pasang tag jenis otomatis")
    ap.add_argument("--no-group", action="store_true", help="jangan pasang tag ke monitor group host")
    ap.add_argument("--apply", action="store_true", help="terapkan perubahan (tanpa ini hanya rencana)")
    ap.add_argument("--ticket", help="nomor change request, wajib bersama --apply")
    ap.add_argument("--yes", action="store_true", help="lewati konfirmasi (untuk otomasi)")
    ap.add_argument("--allow-http", action="store_true", help="izinkan http:// (TIDAK disarankan)")
    a = ap.parse_args()

    # ---- validasi input
    if urllib.parse.urlsplit(a.url).scheme != "https" and not a.allow_http:
        die("URL Kuma harus https:// (password admin dikirim lewat koneksi ini)")
    if a.apply and not (a.ticket and re.match(r"^[A-Za-z0-9_.:/-]{3,40}$", a.ticket)):
        die("--apply wajib disertai --ticket <nomor change request>, mis. --ticket CHG-1234")
    inv = read_inventory(a.inventory) if a.inventory else {}
    if a.host:
        tags = [parse_tag(t) for t in a.tag]
        for h in a.host:
            inv[h] = tags
    elif a.tag:
        die("--tag harus dipakai bersama --host")
    if not inv:
        die("isi --inventory atau --host/--tag")

    # ---- login (password tidak pernah disimpan)
    pw = read_password(a)
    def new_client():
        return Kuma(a.url, cafile=a.ca_file, pin_sha256=a.pin_sha256)
    k = new_client()
    try:
        try:
            k.connect(a.user, pw, None)
        except KumaOTPRequired:
            if not sys.stdin.isatty():
                die("akun Kuma memakai 2FA; jalankan di terminal supaya kode bisa diketik")
            otp = input("Kode 2FA (6 digit): ").strip()
            k = new_client()
            k.connect(a.user, pw, otp)
    except (KumaError, OSError) as e:
        die(f"tidak bisa konek ke Kuma: {e}")
    finally:
        pw = None  # noqa: F841

    tags = k.tags()
    tag_by_id = {t["id"]: t for t in tags.values()}

    # ---- susun rencana
    plan = []        # (aksi, monitor, nama_tag, nilai)
    missing_tags = set()
    for host, htags in sorted(inv.items()):
        groups, members = host_monitors(k.monitors, host)
        if not groups and not members:
            print(f"! {host}: tidak ada group atau monitor '{host}{SEP}...' di Kuma, dilewati")
            continue
        managed_host = {n for n, _ in htags}
        targets = [(g, list(htags), managed_host) for g in ([] if a.no_group else groups)]
        for m in members:
            want = list(htags)
            managed = set(managed_host)
            if not a.no_jenis:
                j = jenis_of(m["name"])
                managed.add("jenis")
                if j:
                    want.append(("jenis", j))
            targets.append((m, want, managed))
        for mon, want, managed in targets:
            cur = {(tag_by_id.get(t.get("tag_id"), {}).get("name", t.get("name")), t.get("value") or "")
                   for t in (mon.get("tags") or [])}
            wantset = set(want)
            for n, v in sorted(wantset - cur):
                plan.append(("tambah", mon, n, v))
                if n not in tags:
                    missing_tags.add(n)
            for n, v in sorted(cur - wantset):
                if n in managed:
                    plan.append(("hapus", mon, n, v))

    # ---- tampilkan rencana
    print(f"\nKuma: {a.url}  |  host: {len(inv)}  |  perubahan: {len(plan)}")
    for n in sorted(missing_tags):
        print(f"  buat tag  {n}")
    last = None
    for act, mon, n, v in plan:
        if mon["name"] != last:
            print(f"  {mon['name']}")
            last = mon["name"]
        print(f"     {'+' if act == 'tambah' else '-'} {n}{':' + v if v else ''}")
    if not plan:
        print("  tidak ada perubahan, semua tag sudah sesuai")
        k.close()
        return
    if not a.apply:
        print("\nIni RENCANA saja, Kuma tidak diubah. Terapkan dengan: --apply --ticket <nomor CR>")
        k.close()
        return
    if not a.yes:
        if not sys.stdin.isatty():
            die("konfirmasi butuh terminal; pakai --yes untuk otomasi")
        if input(f"\nTerapkan {len(plan)} perubahan (tiket {a.ticket})? ketik 'ya': ").strip().lower() != "ya":
            print("Dibatalkan, tidak ada yang diubah.")
            k.close()
            return

    # ---- terapkan + catat
    logdir = os.path.join(HERE, "logs")
    os.makedirs(logdir, mode=0o700, exist_ok=True)
    logpath = os.path.join(logdir, time.strftime("tag-sync-%Y%m.jsonl"))
    fd = os.open(logpath, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    operator = getpass.getuser()
    done = err = 0
    with os.fdopen(fd, "a") as log:
        def record(action, mon, n, v, ok, msg=""):
            log.write(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "operator": operator, "kuma_user": a.user,
                "ticket": a.ticket, "kuma": a.url, "action": action, "monitor_id": mon["id"] if mon else None,
                "monitor": mon["name"] if mon else None, "tag": n, "value": v, "ok": ok, "error": msg},
                ensure_ascii=False) + "\n")
        for n in sorted(missing_tags):
            try:
                t = k.add_tag(n, COLORS.get(n, DEFAULT_COLOR))
                tags[n] = t
                tag_by_id[t["id"]] = t
                record("buat_tag", None, n, "", True)
            except KumaError as e:
                record("buat_tag", None, n, "", False, str(e))
                die(f"gagal membuat tag {n}: {e}")
        for act, mon, n, v in plan:
            try:
                if act == "tambah":
                    k.add_monitor_tag(tags[n]["id"], mon["id"], v)
                else:
                    k.delete_monitor_tag(tags[n]["id"], mon["id"], v)
                record(act, mon, n, v, True)
                done += 1
            except KumaError as e:
                record(act, mon, n, v, False, str(e))
                print(f"  gagal {act} {n}:{v} di {mon['name']}: {e}")
                err += 1
    k.close()
    print(f"\nSelesai: {done} perubahan diterapkan, {err} gagal. Log: {logpath}")
    sys.exit(1 if err else 0)


if __name__ == "__main__":
    main()
