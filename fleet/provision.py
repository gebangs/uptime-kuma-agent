#!/usr/bin/env python3
"""
provision.py — buat semua group, push monitor, tag, dan status page di Uptime Kuma
untuk banyak VM sekaligus, lalu tulis file token per VM untuk kuma-agent.

Dibuat berdasarkan API socket.io Uptime Kuma 2.x (dicek terhadap kode 2.5.13).
Aman dijalankan berulang: monitor yang sudah ada (nama + parent sama) dipakai ulang,
tokennya tidak berubah.

Pemakaian:
    pip install "python-socketio[client]" websocket-client
    export KUMA_PASSWORD='...'
    python3 provision.py --url https://kuma.domain.com --user admin --hosts hosts.csv
    python3 provision.py ... --mode detail          # 10 monitor per VM
    python3 provision.py ... --notification Telegram --notification "Email Ops"
    python3 provision.py ... --plan                 # tampilkan rencana saja, tidak konek

Format hosts.csv (baris diawali # diabaikan):
    host,env,role,services
    vm-prod-01,prod,web,pm2 php nginx
    vm-prod-02,prod,api,pm2 nginx
    vm-stg-01,staging,web,php nginx
"""
import argparse, csv, getpass, os, secrets, string, sys, threading, time

# ---------------------------------------------------------------- definisi monitor
# (kode, label, jenis, retries, token-var)
COMPACT = [
    ("resource", "Resource", "resource", 1, "TOKEN_RESOURCE"),
    ("service",  "Service",  "service",  0, "TOKEN_SERVICE"),
    ("security", "Security", "security", 0, "TOKEN_SECURITY"),
]
DETAIL = [
    ("cpu",      "CPU (%)",            "resource", 2, "TOKEN_CPU"),
    ("ram",      "RAM (%)",            "resource", 1, "TOKEN_RAM"),
    ("swap",     "Swap (%)",           "resource", 1, "TOKEN_SWAP"),
    ("disk",     "Disk (%)",           "resource", 1, "TOKEN_DISK"),
    ("load",     "Load (%/core)",      "resource", 2, "TOKEN_LOAD"),
    ("time",     "Time (offset ms)",   "security", 1, "TOKEN_TIME"),
    ("pm2",      "PM2 (app online)",   "service",  0, "TOKEN_PM2"),
    ("php",      "PHP (ms)",           "service",  0, "TOKEN_PHP"),
    ("nginx",    "Nginx (ms)",         "service",  0, "TOKEN_NGINX"),
    ("security", "Security",           "security", 0, "TOKEN_SECURITY"),
]
SERVICE_CHECKS = {"pm2", "php", "nginx"}
TAG_COLORS = {"env": "#2563EB", "role": "#7C3AED", "jenis": "#059669", "managed-by": "#6B7280"}
SEP = " · "


def gen_token(n=32):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def base_monitor(**kw):
    """Field minimum yang dikirim frontend Kuma 2.x untuk monitor baru."""
    m = {
        "type": "push", "name": "", "parent": None, "description": "",
        # Agent mengirim tiap 60 detik. Interval 90 + 1x retry memberi kelonggaran untuk
        # kiriman yang telat beberapa detik (tanpa ini: DOWN/UP "No heartbeat" palsu).
        "interval": 90, "retryInterval": 60, "resendInterval": 0, "maxretries": 1,
        "upsideDown": False, "active": True,
        "notificationIDList": {},
        "accepted_statuscodes": ["200-299"],
        "kafkaProducerBrokers": [], "kafkaProducerSaslOptions": {"mechanism": "None"},
        "rabbitmqNodes": [], "conditions": [],
    }
    m.update(kw)
    return m


def read_hosts(path):
    hosts = []
    with open(path, newline="") as f:
        rows = [r for r in csv.reader(f) if r and not r[0].strip().startswith("#")]
    if rows and rows[0][0].strip().lower() == "host":
        rows = rows[1:]
    for i, r in enumerate(rows, 1):
        r = [c.strip() for c in r] + ["", "", ""]
        host, env, role, services = r[0], r[1] or "prod", r[2] or "server", r[3]
        if not host:
            continue
        svc = [s for s in services.split() if s in SERVICE_CHECKS] if services else ["pm2", "php", "nginx"]
        hosts.append({"host": host, "env": env, "role": role, "services": svc})
    names = [h["host"] for h in hosts]
    dup = {n for n in names if names.count(n) > 1}
    if dup:
        sys.exit(f"Host ganda di {path}: {', '.join(sorted(dup))}")
    return hosts


def wanted_monitors(h, mode):
    """Daftar monitor untuk satu VM (mode detail: monitor service mengikuti kolom services)."""
    if mode == "compact":
        return COMPACT
    return [d for d in DETAIL if d[0] not in SERVICE_CHECKS or d[0] in h["services"]]


# ---------------------------------------------------------------- klien Kuma
class Kuma:
    def __init__(self, url, timeout=30):
        import socketio
        self.url, self.timeout = url.rstrip("/"), timeout
        self.sio = socketio.Client(reconnection=False, ssl_verify=True)
        self.monitors, self.notifications = {}, []
        self._ml = threading.Event()
        self.sio.on("monitorList", self._on_monitor_list)
        self.sio.on("updateMonitorIntoList", self._on_update)
        self.sio.on("notificationList", lambda d: setattr(self, "notifications", d or []))

    def _on_monitor_list(self, data):
        self.monitors = {int(k): v for k, v in (data or {}).items()}
        self._ml.set()

    def _on_update(self, data):
        for k, v in (data or {}).items():
            self.monitors[int(k)] = v

    def call(self, event, *args):
        data = None if not args else (args[0] if len(args) == 1 else tuple(args))
        res = self.sio.call(event, data, timeout=self.timeout)
        if isinstance(res, dict) and res.get("ok") is False:
            raise RuntimeError(f"{event}: {res.get('msg')}")
        return res

    def connect(self, user, password, otp=None):
        self.sio.connect(self.url, transports=["websocket"], wait_timeout=self.timeout)
        data = {"username": user, "password": password, "token": otp or ""}
        res = self.sio.call("login", data, timeout=self.timeout)
        if res.get("tokenRequired"):
            sys.exit("Akun memakai 2FA: tambahkan --otp <kode 6 digit>")
        if not res.get("ok"):
            sys.exit(f"Login gagal: {res.get('msg')}")
        self.refresh()

    def refresh(self):
        self._ml.clear()
        self.call("getMonitorList")
        if not self._ml.wait(self.timeout):
            raise RuntimeError("monitorList tidak diterima dari server")

    def find(self, name, parent):
        for m in self.monitors.values():
            if m.get("name") == name and (m.get("parent") or None) == (parent or None):
                return m
        return None

    def add(self, monitor):
        res = self.call("add", monitor)
        return int(res["monitorID"])

    def tags(self):
        return {t["name"]: t for t in self.call("getTags")["tags"]}

    def add_tag(self, name, color):
        return self.call("addTag", {"name": name, "color": color})["tag"]

    def add_monitor_tag(self, tag_id, monitor_id, value):
        self.call("addMonitorTag", tag_id, monitor_id, value)

    def close(self):
        try:
            self.sio.disconnect()
        except Exception:
            pass


# ---------------------------------------------------------------- proses utama
def main():
    ap = argparse.ArgumentParser(description="Provisioning Uptime Kuma untuk kuma-agent (banyak VM)")
    ap.add_argument("--url", required=True, help="URL Kuma, mis. https://kuma.domain.com")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--otp", help="kode 2FA bila akun memakai 2FA")
    ap.add_argument("--hosts", required=True, help="file hosts.csv")
    ap.add_argument("--mode", choices=["compact", "detail"], default="compact")
    ap.add_argument("--notification", action="append", default=[],
                    help="nama notifikasi Kuma yang dipasang ke semua monitor (bisa berulang)")
    ap.add_argument("--status-page", choices=["env", "none"], default="env",
                    help="buat 1 status page per environment (default) atau tidak")
    ap.add_argument("--out", default="tokens", help="folder keluaran token (default ./tokens)")
    ap.add_argument("--plan", action="store_true", help="tampilkan rencana saja tanpa konek ke Kuma")
    a = ap.parse_args()

    hosts = read_hosts(a.hosts)
    envs = sorted({h["env"] for h in hosts})
    total = sum(len(wanted_monitors(h, a.mode)) for h in hosts)
    print(f"{len(hosts)} VM, {len(envs)} environment ({', '.join(envs)}), mode {a.mode}: "
          f"{len(envs)} group env + {len(hosts)} group VM + {total} push monitor")

    if a.plan:
        for env in envs:
            print(f"\n[group] {env}")
            for h in [x for x in hosts if x["env"] == env]:
                mons = ", ".join(d[1] for d in wanted_monitors(h, a.mode))
                print(f"  [group] {h['host']}  (role {h['role']})  ->  {mons}")
        return

    pw = os.environ.get("KUMA_PASSWORD") or getpass.getpass(f"Password Kuma untuk {a.user}: ")
    k = Kuma(a.url)
    k.connect(a.user, pw, a.otp)
    print(f"Login OK. {len(k.monitors)} monitor sudah ada di Kuma.")

    notif_ids = {}
    if a.notification:
        byname = {n["name"]: n["id"] for n in k.notifications}
        for n in a.notification:
            if n not in byname:
                sys.exit(f"Notifikasi '{n}' tidak ditemukan. Yang ada: {', '.join(byname) or '-'}")
            notif_ids[str(byname[n])] = True

    tags = k.tags()
    def tag_id(name):
        if name not in tags:
            tags[name] = k.add_tag(name, TAG_COLORS.get(name, "#6B7280"))
        return tags[name]["id"]

    def ensure(name, parent, mtype, extra_tags, retries=0, desc=""):
        existing = k.find(name, parent)
        if existing:
            return existing["id"], existing.get("pushToken"), False
        token = gen_token() if mtype == "push" else None
        if mtype == "push":
            retries = max(1, retries)      # minimal 1x retry untuk monitor push
        mid = k.add(base_monitor(type=mtype, name=name, parent=parent, maxretries=retries,
                                 pushToken=token, notificationIDList=notif_ids, description=desc))
        for tname, tval in extra_tags:
            k.add_monitor_tag(tag_id(tname), mid, tval)
        return mid, token, True

    os.makedirs(a.out, exist_ok=True)
    os.chmod(a.out, 0o700)
    created = reused = 0
    rows, sp_groups = [], {}

    for env in envs:
        env_id, _, new = ensure(env, None, "group", [("env", env), ("managed-by", "kuma-agent")],
                                desc=f"Semua VM environment {env}")
        created += new; reused += not new
        for h in [x for x in hosts if x["env"] == env]:
            vm_id, _, new = ensure(h["host"], env_id, "group",
                                   [("env", env), ("role", h["role"]), ("managed-by", "kuma-agent")],
                                   desc=f"VM {h['host']} ({h['role']})")
            created += new; reused += not new
            tokens = {}
            for code, label, jenis, retries, var in wanted_monitors(h, a.mode):
                name = f"{h['host']}{SEP}{label}"
                mid, token, new = ensure(name, vm_id, "push",
                                         [("env", env), ("role", h["role"]), ("jenis", jenis),
                                          ("managed-by", "kuma-agent")], retries)
                created += new; reused += not new
                if not token:
                    k.refresh(); token = (k.monitors.get(mid) or {}).get("pushToken")
                if not token:
                    print(f"  ! token {name} tidak bisa dibaca, isi manual dari Kuma", file=sys.stderr)
                tokens[var] = token or ""
                sp_groups.setdefault(env, {}).setdefault(jenis, []).append(mid)
                rows.append([h["host"], env, h["role"], code, name, mid, token or ""])

            # file token per VM (dibaca deploy.sh)
            path = os.path.join(a.out, f"{h['host']}.env")
            with open(path, "w") as f:
                f.write(f"# token kuma-agent untuk {h['host']} — dibuat provision.py {time.strftime('%Y-%m-%d %H:%M')}\n")
                f.write(f'KUMA_URL="{a.url.rstrip("/")}"\nMONITOR_MODE="{a.mode}"\n')
                if a.mode == "compact":
                    f.write(f'GROUP_SERVICE="{" ".join(h["services"])}"\n')
                for var, tok in tokens.items():
                    f.write(f'{var}="{tok}"\n')
            os.chmod(path, 0o600)
            print(f"  {h['host']:<24} {len(tokens)} monitor  -> {path}")
        k.refresh()

    # ringkasan token
    with open(os.path.join(a.out, "tokens.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["host", "env", "role", "check", "monitor", "monitor_id", "push_token"])
        w.writerows(rows)
    os.chmod(os.path.join(a.out, "tokens.csv"), 0o600)

    # status page per environment
    if a.status_page == "env":
        for env, groups in sp_groups.items():
            slug = "server-" + "".join(c if c.isalnum() else "-" for c in env.lower())
            try:
                cfg = k.call("getStatusPage", slug)["config"]
            except RuntimeError:
                k.call("addStatusPage", f"Server {env}", slug)
                cfg = k.call("getStatusPage", slug)["config"]
            cfg.update({"title": f"Server {env}", "showTags": True,
                        "description": f"Status {len(set(r[0] for r in rows if r[1] == env))} VM environment {env}. Dikelola otomatis oleh kuma-agent provision."})
            order = ["security", "service", "resource"]
            title = {"security": "Keamanan", "service": "Layanan", "resource": "Resource"}
            public = [{"name": title[j], "monitorList": [{"id": i} for i in groups[j]]}
                      for j in order if j in groups]
            k.call("saveStatusPage", slug, cfg, cfg.get("icon") or "/icon.svg", public)
            print(f"Status page: {a.url.rstrip('/')}/status/{slug}")

    k.close()
    print(f"\nSelesai: {created} dibuat, {reused} sudah ada (dipakai ulang).")
    print(f"Token per VM: {a.out}/<host>.env  |  ringkasan: {a.out}/tokens.csv  (RAHASIA, mode 600)")
    print(f"Lanjut: ./deploy.sh {a.hosts} {a.out}")


if __name__ == "__main__":
    main()
