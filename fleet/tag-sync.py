#!/usr/bin/env python3
"""
tag-sync.py — pasang tag di Uptime Kuma sesuai KUMA_TAGS di config tiap VM.

Tag ditulis di /etc/kuma-agent/kuma-agent.conf pada masing-masing VM, misalnya
    KUMA_TAGS="env:stg role:db"
lalu script ini (dijalankan dari komputer admin) membaca tag tersebut lewat SSH
dengan `sudo kuma-agent.sh tags` dan memasangnya ke monitor yang sesuai di Kuma.

Monitor dicocokkan lewat sidik SHA-256 token push, jadi berlaku untuk monitor
yang dibuat manual maupun lewat provision.py, apa pun namanya. Token asli tidak
pernah dikirim dari VM, dan password admin Kuma tidak pernah disimpan di VM.

Pemakaian:
    pip install -r requirements.txt
    export KUMA_PASSWORD='...'

    # satu / beberapa VM lewat SSH
    python3 tag-sync.py --url https://kuma.domain.com --ssh admin@10.0.2.15
    python3 tag-sync.py --url ... --ssh admin@10.0.2.15 --ssh admin@10.0.2.16

    # semua VM di hosts.csv (kolom ssh, atau nama host)
    python3 tag-sync.py --url ... --hosts hosts.csv

    # tanpa SSH: di VM jalankan `sudo kuma-agent.sh tags > stg-digit-db.json`,
    # salin file-nya ke komputer admin, lalu:
    python3 tag-sync.py --url ... --json stg-digit-db.json

    # lihat perubahan saja, tidak mengubah apa pun di Kuma
    python3 tag-sync.py --url ... --hosts hosts.csv --plan

Aturan sinkronisasi:
  * tag di KUMA_TAGS dipasang ke semua monitor VM itu dan ke group VM-nya
  * jenis:resource / jenis:service / jenis:security dipasang per monitor (KUMA_TAG_JENIS=1)
  * untuk nama tag yang dikelola (yang ada di KUMA_TAGS, dan "jenis"), nilai lama
    yang tidak sesuai config dihapus. Tag lain yang dipasang manual dibiarkan.
"""
import argparse, csv, getpass, hashlib, json, os, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from provision import Kuma, TAG_COLORS  # noqa: E402

DEFAULT_COLOR = "#6B7280"
COLORS = dict(TAG_COLORS, **{
    "prod": "#DC2626", "production": "#DC2626", "stg": "#EA580C", "staging": "#EA580C",
    "dev": "#16A34A", "db": "#6B7280", "web": "#6B7280",
    "resource": "#2563EB", "service": "#7C3AED", "security": "#DB2777",
})


def ssh_targets_from_csv(path):
    out = []
    with open(path, newline="") as f:
        rows = [r for r in csv.reader(f) if r and not r[0].strip().startswith("#")]
    if rows and rows[0][0].strip().lower() == "host":
        rows = rows[1:]
    for r in rows:
        r = [c.strip() for c in r] + [""] * 5
        if r[0]:
            out.append(r[4] or r[0])
    return out


def fetch_ssh(target, timeout):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={timeout}", target,
           "sudo -n /usr/local/bin/kuma-agent.sh tags"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 30)
    except subprocess.TimeoutExpired:
        raise RuntimeError("timeout SSH")
    if p.returncode != 0:
        msg = (p.stderr or p.stdout).strip().splitlines()
        raise RuntimeError(msg[-1] if msg else f"exit {p.returncode}")
    return json.loads(p.stdout)


def validate(d, src):
    if not isinstance(d, dict) or "monitors" not in d or "tags" not in d:
        raise RuntimeError(f"{src}: bukan output `kuma-agent.sh tags` (agent minimal versi 2.4.0)")
    return d


def main():
    ap = argparse.ArgumentParser(description="Sinkronkan tag Uptime Kuma dari KUMA_TAGS di tiap VM")
    ap.add_argument("--url", required=True, help="URL Kuma, mis. https://kuma.domain.com")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--otp", help="kode 2FA 6 digit bila akun Kuma memakai 2FA")
    ap.add_argument("--ssh", action="append", default=[], help="target SSH, mis. admin@10.0.2.15 (boleh berulang)")
    ap.add_argument("--hosts", help="hosts.csv (kolom ssh atau host dipakai sebagai target SSH)")
    ap.add_argument("--json", action="append", default=[], help="file hasil `sudo kuma-agent.sh tags` (boleh berulang)")
    ap.add_argument("--ssh-timeout", type=int, default=10)
    ap.add_argument("--no-group", action="store_true", help="jangan pasang tag ke group VM")
    ap.add_argument("--plan", action="store_true", help="tampilkan perubahan saja, tidak mengubah Kuma")
    a = ap.parse_args()

    # 1. kumpulkan data dari VM
    targets = list(a.ssh) + (ssh_targets_from_csv(a.hosts) if a.hosts else [])
    if not targets and not a.json:
        sys.exit("Isi minimal satu --ssh, --hosts, atau --json")
    data, failed = [], []
    for t in targets:
        try:
            data.append(validate(fetch_ssh(t, a.ssh_timeout), t))
            print(f"[ok]    {t}: tag dibaca")
        except Exception as e:  # noqa: BLE001
            failed.append(t)
            print(f"[gagal] {t}: {e}")
    for f in a.json:
        try:
            with open(f) as fh:
                data.append(validate(json.load(fh), f))
            print(f"[ok]    {f}: tag dibaca")
        except Exception as e:  # noqa: BLE001
            failed.append(f)
            print(f"[gagal] {f}: {e}")
    if not data:
        sys.exit("Tidak ada data VM yang berhasil dibaca.")

    # 2. konek ke Kuma (password tidak pernah disimpan)
    pw = os.environ.get("KUMA_PASSWORD") or getpass.getpass(f"Password Kuma untuk {a.user}: ")
    k = Kuma(a.url)
    k.connect(a.user, pw, a.otp)
    tags = k.tags()                                  # nama -> {id, name, color}
    tag_by_id = {t["id"]: t for t in tags.values()}
    by_hash = {}
    for m in k.monitors.values():
        tok = m.get("pushToken")
        if tok:
            by_hash[hashlib.sha256(tok.encode()).hexdigest()] = m

    stats = {"add": 0, "del": 0, "new_tag": 0, "unmatched": 0}
    plan = "[rencana] " if a.plan else ""

    def tag_id(name):
        if name not in tags:
            stats["new_tag"] += 1
            print(f"  {plan}buat tag '{name}'")
            if a.plan:
                tags[name] = {"id": f"baru:{name}", "name": name}
            else:
                t = k.add_tag(name, COLORS.get(name, DEFAULT_COLOR))
                tags[name] = t
                tag_by_id[t["id"]] = t
        return tags[name]["id"]

    def sync(mon, desired, managed):
        current = set()
        for t in mon.get("tags") or []:
            current.add((t.get("tag_id"), t.get("value") or ""))
        want = {(tag_id(n), v) for n, v in desired}
        for tid, v in sorted(want - current, key=str):
            name = tags_name(tid)
            print(f"  {plan}+ {mon['name']}: {name}{':' + v if v else ''}")
            stats["add"] += 1
            if not a.plan:
                k.add_monitor_tag(tid, mon["id"], v)
        for tid, v in sorted(current - want, key=str):
            name = tags_name(tid)
            if name in managed:
                print(f"  {plan}- {mon['name']}: {name}{':' + v if v else ''}")
                stats["del"] += 1
                if not a.plan:
                    k.call("deleteMonitorTag", tid, mon["id"], v)

    def tags_name(tid):
        if tid in tag_by_id:
            return tag_by_id[tid]["name"]
        return str(tid).replace("baru:", "")

    # 3. pasang tag per VM
    for d in data:
        host_tags = [(t["name"], t.get("value") or "") for t in d["tags"]]
        managed = {n for n, _ in host_tags} | ({"jenis"} if d.get("tag_jenis") else set())
        print(f"\n== {d['host']}  ({' '.join(n + (':' + v if v else '') for n, v in host_tags) or 'tanpa KUMA_TAGS'})")
        parents = set()
        for mon in d["monitors"]:
            m = by_hash.get(mon["token_sha256"])
            if not m:
                stats["unmatched"] += 1
                print(f"  ! monitor untuk check '{mon['check']}' tidak ditemukan di Kuma (token tidak cocok)")
                continue
            desired = list(host_tags) + ([("jenis", mon["jenis"])] if d.get("tag_jenis") else [])
            sync(m, desired, managed)
            if m.get("parent"):
                parents.add(m["parent"])
        if not a.no_group and len(parents) == 1:
            g = k.monitors.get(int(next(iter(parents))))
            if g and g.get("type") == "group":
                sync(g, host_tags, {n for n, _ in host_tags})

    k.close()
    print(f"\n{'Rencana' if a.plan else 'Selesai'}: {stats['add']} tag dipasang, {stats['del']} tag lama dihapus, "
          f"{stats['new_tag']} tag baru dibuat, {stats['unmatched']} monitor tidak cocok"
          + (f", {len(failed)} VM gagal dibaca" if failed else ""))
    if a.plan:
        print("Jalankan tanpa --plan untuk menerapkan.")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
