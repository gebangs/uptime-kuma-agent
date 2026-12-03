"""
kuma_api.py — klien API Uptime Kuma tanpa library tambahan (hanya Python 3 bawaan).

Uptime Kuma tidak punya REST API untuk mengelola monitor/tag; dashboard-nya sendiri
memakai socket.io lewat WebSocket. Modul ini berbicara protokol yang sama
(Engine.IO v4 + Socket.IO v5 di atas WebSocket), jadi tidak perlu `pip install`.

Dipakai oleh tag-sync.py. Mendukung https (verifikasi sertifikat aktif, CA sendiri
lewat cafile) dan proxy HTTP CONNECT dari variabel https_proxy / no_proxy.
"""
import base64, hashlib, itertools, json, os, socket, ssl, struct, time, urllib.parse

__all__ = ["Kuma", "KumaError", "KumaAuthError", "KumaOTPRequired"]


class KumaError(RuntimeError):
    pass


class KumaAuthError(KumaError):
    """Login ditolak (password/token salah atau kedaluwarsa)."""


class KumaOTPRequired(KumaError):
    """Akun Kuma memakai 2FA dan kode OTP belum/salah diberikan."""


# ---------------------------------------------------------------- WebSocket minimal (RFC 6455)
class _WebSocket:
    GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    def __init__(self, url, origin, timeout=30, cafile=None, pin_sha256=None):
        u = urllib.parse.urlsplit(url)
        self.secure = u.scheme in ("wss", "https")
        host, port = u.hostname, u.port or (443 if self.secure else 80)
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        self.timeout = timeout
        sock = self._open(host, port)
        if self.secure:
            ctx = ssl.create_default_context(cafile=cafile)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            sock = ctx.wrap_socket(sock, server_hostname=host)
            if pin_sha256:
                got = hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
                want = pin_sha256.replace(":", "").strip().lower()
                if got != want:
                    sock.close()
                    raise KumaError(f"sertifikat Kuma tidak cocok dengan pin (didapat sha256 {got})")
        elif pin_sha256:
            raise KumaError("--pin-sha256 hanya berlaku untuk https")
        self.sock, self.buf = sock, b""
        key = base64.b64encode(os.urandom(16)).decode()
        hosthdr = host if port in (80, 443) else f"{host}:{port}"
        req = (f"GET {path} HTTP/1.1\r\nHost: {hosthdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nOrigin: {origin}\r\n"
               f"User-Agent: kuma-agent-tag-sync\r\n\r\n")
        self.sock.sendall(req.encode())
        head = self._read_until(b"\r\n\r\n").decode("latin-1")
        status = head.split("\r\n", 1)[0]
        if " 101 " not in status + " ":
            raise KumaError(f"WebSocket ditolak server: {status}")
        expect = base64.b64encode(hashlib.sha1((key + self.GUID).encode()).digest()).decode()
        if expect.lower() not in head.lower():
            raise KumaError("WebSocket: Sec-WebSocket-Accept tidak cocok")

    def _open(self, host, port):
        proxy = None
        env = os.environ
        p = (env.get("https_proxy") or env.get("HTTPS_PROXY")) if self.secure else (env.get("http_proxy") or env.get("HTTP_PROXY"))
        no = [x.strip().lstrip(".") for x in (env.get("no_proxy") or env.get("NO_PROXY") or "").split(",") if x.strip()]
        if p and not any(host == n or host.endswith("." + n) or n == "*" for n in no):
            proxy = urllib.parse.urlsplit(p if "://" in p else "http://" + p)
        if not proxy:
            return socket.create_connection((host, port), timeout=self.timeout)
        s = socket.create_connection((proxy.hostname, proxy.port or 8080), timeout=self.timeout)
        hdr = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        if proxy.username:
            cred = base64.b64encode(f"{urllib.parse.unquote(proxy.username)}:{urllib.parse.unquote(proxy.password or '')}".encode()).decode()
            hdr += f"Proxy-Authorization: Basic {cred}\r\n"
        s.sendall((hdr + "\r\n").encode())
        self.sock, self.buf = s, b""
        resp = self._read_until(b"\r\n\r\n").decode("latin-1").split("\r\n", 1)[0]
        if " 200" not in resp:
            raise KumaError(f"Proxy menolak koneksi: {resp}")
        return s

    def _read_until(self, marker):
        while marker not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise KumaError("koneksi ditutup server")
            self.buf += chunk
        head, self.buf = self.buf.split(marker, 1)
        return head

    def _readn(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self.buf)))
            if not chunk:
                raise KumaError("koneksi ditutup server")
            self.buf += chunk
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def _send_frame(self, opcode, payload):
        n = len(payload)
        hdr = bytes([0x80 | opcode])
        if n < 126:
            hdr += bytes([0x80 | n])
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack("!Q", n)
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(hdr + mask + masked)

    def send(self, text):
        self._send_frame(0x1, text.encode())

    def recv(self):
        parts = []
        while True:
            b1, b2 = self._readn(2)
            fin, opcode = b1 & 0x80, b1 & 0x0F
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack("!H", self._readn(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._readn(8))[0]
            mask = self._readn(4) if b2 & 0x80 else None
            data = self._readn(n)
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise KumaError("koneksi ditutup server")
            if opcode == 0x9:
                self._send_frame(0xA, data)
                continue
            if opcode == 0xA:
                continue
            parts.append(data)
            if fin:
                return b"".join(parts).decode("utf-8")

    def close(self):
        try:
            self._send_frame(0x8, b"")
            self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------- klien Kuma (socket.io)
class Kuma:
    """Antarmuka sama dengan klien di provision.py: connect, call, monitors, tags, ..."""

    def __init__(self, url, timeout=30, cafile=None, pin_sha256=None):
        self.url, self.timeout, self.cafile, self.pin = url.rstrip("/"), timeout, cafile, pin_sha256
        self.monitors, self.notifications = {}, []
        self._ids = itertools.count()
        self._got_monitor_list = False
        self.ws = None
        self.session_token = None

    # -- transport
    def _handle(self, pkt, want_ack=None):
        """Proses 1 paket. Kembalikan data ack bila ini ack yang ditunggu."""
        if pkt == "2":                       # ping dari server -> pong
            self.ws.send("3")
            return None
        if not pkt.startswith("4"):
            return None
        sp = pkt[1:]
        if sp.startswith("2"):               # event
            body = sp[1:]
            i = 0
            while i < len(body) and body[i].isdigit():
                i += 1
            ev = json.loads(body[i:])
            name, args = ev[0], ev[1:]
            if name == "monitorList":
                self.monitors = {int(k): v for k, v in (args[0] or {}).items()}
                self._got_monitor_list = True
            elif name == "updateMonitorIntoList":
                for k, v in (args[0] or {}).items():
                    self.monitors[int(k)] = v
            elif name == "notificationList":
                self.notifications = args[0] or []
            return None
        if sp.startswith("3"):               # ack
            body = sp[1:]
            i = 0
            while i < len(body) and body[i].isdigit():
                i += 1
            if want_ack is not None and int(body[:i]) == want_ack:
                return ("ack", json.loads(body[i:]))
            return None
        if sp.startswith("4"):
            raise KumaError(f"socket.io connect error: {sp[1:]}")
        if sp.startswith("1"):
            raise KumaError("diputus oleh server")
        return None

    def _pump(self, until, timeout=None):
        end = time.monotonic() + (timeout or self.timeout)
        while time.monotonic() < end:
            r = until(self.ws.recv())
            if r is not None:
                return r
        raise KumaError("timeout menunggu respons Kuma")

    # -- API
    def _open(self):
        u = urllib.parse.urlsplit(self.url)
        scheme = "wss" if u.scheme == "https" else "ws"
        origin = f"{u.scheme}://{u.netloc}"
        base = (u.path or "").rstrip("/")
        self.ws = _WebSocket(f"{scheme}://{u.netloc}{base}/socket.io/?EIO=4&transport=websocket",
                             origin, self.timeout, self.cafile, self.pin)
        if not self.ws.recv().startswith("0"):
            raise KumaError("handshake Engine.IO gagal")
        self.ws.send("40")

        def connected(pkt):
            if pkt.startswith("40"):
                return True
            self._handle(pkt)
            return None
        self._pump(connected)

    def connect(self, user=None, password=None, otp=None, token=None):
        """Login dengan password (+OTP), atau dengan token sesi dari login sebelumnya.
        Setelah login password berhasil, token sesi tersedia di self.session_token."""
        self._open()
        if token:
            res = self.call("loginByToken", token, check=False)
            if not (isinstance(res, dict) and res.get("ok")):
                self.close()
                raise KumaAuthError("token sesi Kuma ditolak atau kedaluwarsa (password admin diganti?)")
        else:
            res = self.call("login", {"username": user, "password": password, "token": otp or ""}, check=False)
            if isinstance(res, dict) and res.get("tokenRequired"):
                self.close()
                raise KumaOTPRequired("Akun memakai 2FA: kode OTP diperlukan")
            if not (isinstance(res, dict) and res.get("ok")):
                self.close()
                raise KumaAuthError(f"Login gagal: {(res or {}).get('msg') if isinstance(res, dict) else res}")
            self.session_token = res.get("token")
        self.refresh()

    def call(self, event, *args, check=True):
        aid = next(self._ids)
        self.ws.send(f"42{aid}" + json.dumps([event, *args], separators=(",", ":")))
        _, data = self._pump(lambda pkt: self._handle(pkt, want_ack=aid))
        res = data[0] if len(data) == 1 else data
        if check and isinstance(res, dict) and res.get("ok") is False:
            raise KumaError(f"{event}: {res.get('msg')}")
        return res

    def refresh(self):
        self._got_monitor_list = False
        try:
            self.call("getMonitorList")
        except KumaError:
            pass                              # versi lama: monitorList dikirim otomatis setelah login
        if not self._got_monitor_list:
            def wait_monitor_list(pkt):
                self._handle(pkt)
                return True if self._got_monitor_list else None
            self._pump(wait_monitor_list)
        if not self._got_monitor_list:
            raise KumaError("daftar monitor tidak diterima dari Kuma")

    def tags(self):
        return {t["name"]: t for t in self.call("getTags")["tags"]}

    def add_tag(self, name, color):
        return self.call("addTag", {"name": name, "color": color, "new": True})["tag"]

    def add_monitor_tag(self, tag_id, monitor_id, value):
        self.call("addMonitorTag", tag_id, monitor_id, value)

    def delete_monitor_tag(self, tag_id, monitor_id, value):
        self.call("deleteMonitorTag", tag_id, monitor_id, value)

    def close(self):
        if self.ws:
            self.ws.close()
