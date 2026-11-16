#!/usr/bin/env python3
"""psiphon-outbound web panel.

Turn countries on/off (a stopped country uses no RAM) and watch the health of
each one: service state, RAM, uptime, restarts and a real request through its
SOCKS port that reports exit IP, exit country and latency.

Standard library only. Runs as root (it has to start/stop systemd units).
  panel.py                  run the server
  panel.py --setup          create panel.json on first install (prints login)
  panel.py --info           print address
  panel.py --reset-password new random password
"""
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http import cookies
from urllib.parse import parse_qs, urlparse

APP_DIR = os.environ.get("APP_DIR", "/opt/psiphon-outbound")
COUNTRIES_FILE = os.path.join(APP_DIR, "countries.conf")
DISABLED_FILE = os.path.join(APP_DIR, "disabled.conf")
PANEL_CONF = os.path.join(APP_DIR, "panel.json")
CLI = os.environ.get("POB_CLI", "/usr/local/bin/psiphon-outbound")
UNIT = "psiphon-outbound@{}.service"

CC_RE = re.compile(r"^[A-Z]{2}$")
STARTUP_GRACE = 120          # seconds a fresh instance gets before "down" counts
HEAL_AFTER_FAILS = 3         # consecutive failed checks before auto-restart
HEAL_COOLDOWN = 600          # min seconds between two auto-restarts of one country
SESSION_TTL = 7 * 86400
MAX_BODY = 64 * 1024

DEFAULTS = {
    "listen": "0.0.0.0",
    "port": 0,
    "base_path": "",
    "username": "admin",
    "password_hash": "",
    "salt": "",
    "check_interval": 300,
    "autoheal": True,
    "cert_file": "",
    "key_file": "",
}


# --------------------------------------------------------------------- config
def load_conf():
    conf = dict(DEFAULTS)
    try:
        with open(PANEL_CONF) as f:
            conf.update(json.load(f))
    except FileNotFoundError:
        pass
    return conf


def save_conf(conf):
    tmp = PANEL_CONF + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(conf, f, indent=2)
    os.replace(tmp, PANEL_CONF)


def hash_pw(password, salt_hex):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 200_000).hex()


def set_password(conf, password):
    conf["salt"] = secrets.token_hex(16)
    conf["password_hash"] = hash_pw(password, conf["salt"])


def port_free(port):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", port))
            return True
        except OSError:
            return False


def server_ip():
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split()
        return out[0] if out else "SERVER_IP"
    except Exception:
        return "SERVER_IP"


def panel_url(conf):
    scheme = "https" if conf.get("cert_file") else "http"
    host = server_ip() if conf["listen"] in ("0.0.0.0", "::", "") else conf["listen"]
    return f"{scheme}://{host}:{conf['port']}/{conf['base_path']}/"


def cli_setup():
    conf = load_conf()
    if conf["password_hash"]:
        cli_info()
        return
    used = {p for _, p in read_countries()} | {p + 1000 for _, p in read_countries()}
    while True:
        port = secrets.randbelow(10000) + 20000
        if port not in used and port_free(port):
            break
    conf["port"] = port
    conf["base_path"] = secrets.token_hex(6)
    password = secrets.token_urlsafe(12)
    set_password(conf, password)
    save_conf(conf)
    print("\n=== psiphon-outbound web panel ===")
    print(f"URL:      {panel_url(conf)}")
    print(f"Username: {conf['username']}")
    print(f"Password: {password}")
    print("(save this password - it is stored only as a hash)\n")


def cli_info():
    conf = load_conf()
    if not conf["password_hash"]:
        sys.exit("panel not set up yet: run with --setup")
    print(f"URL:      {panel_url(conf)}")
    print(f"Username: {conf['username']}")
    print("Password: (hidden)  reset with: psiphon-outbound panel-password")


def cli_reset_password():
    conf = load_conf()
    password = secrets.token_urlsafe(12)
    set_password(conf, password)
    save_conf(conf)
    print(f"URL:      {panel_url(conf)}")
    print(f"Username: {conf['username']}")
    print(f"Password: {password}")


# ------------------------------------------------------------------ system io
def read_countries():
    out = []
    try:
        with open(COUNTRIES_FILE) as f:
            for line in f:
                parts = line.split("#", 1)[0].split()
                if len(parts) >= 2 and CC_RE.match(parts[0].upper()) and parts[1].isdigit():
                    out.append((parts[0].upper(), int(parts[1])))
    except FileNotFoundError:
        pass
    return out


def read_disabled():
    try:
        with open(DISABLED_FILE) as f:
            return {l.strip().upper() for l in f if l.strip()}
    except FileNotFoundError:
        return set()


def run(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError as e:
        return 127, "", str(e)


def systemd_info(ccs):
    """ActiveState, memory, uptime, restarts for every unit in one call."""
    info = {}
    if not ccs:
        return info
    units = [UNIT.format(cc) for cc in ccs]
    props = "Id,ActiveState,SubState,MainPID,MemoryCurrent,NRestarts,ActiveEnterTimestampMonotonic"
    _, out, _ = run(["systemctl", "show", "-p", props, *units], timeout=20)
    now = time.monotonic()
    for block in out.strip().split("\n\n"):
        kv = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        m = re.match(r"psiphon-outbound@([A-Z]{2})\.service", kv.get("Id", ""))
        if not m:
            continue
        mem = None
        try:
            v = int(kv.get("MemoryCurrent", ""))
            if v < 1 << 60:
                mem = v
        except ValueError:
            pass
        pid = int(kv.get("MainPID", "0") or 0)
        if mem is None and pid:
            mem = rss_of(pid)
        uptime = None
        try:
            ts = int(kv.get("ActiveEnterTimestampMonotonic", "0"))
            if ts and kv.get("ActiveState") == "active":
                uptime = max(0, int(now - ts / 1e6))
        except ValueError:
            pass
        info[m.group(1)] = {
            "active": kv.get("ActiveState", "unknown"),
            "sub": kv.get("SubState", ""),
            "pid": pid,
            "mem": mem,
            "restarts": int(kv.get("NRestarts", "0") or 0),
            "uptime": uptime,
        }
    return info


def rss_of(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return None


def listening_ports():
    _, out, _ = run(["ss", "-Hltn"], timeout=10)
    res = {}
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 4 and ":" in cols[3]:
            addr, _, port = cols[3].rpartition(":")
            if port.isdigit():
                res[int(port)] = addr
    return res


def meminfo():
    vals = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                vals[k] = int(v.split()[0]) * 1024
    except OSError:
        pass
    return {"total": vals.get("MemTotal"), "available": vals.get("MemAvailable")}


def probe(port):
    """Real request through the SOCKS port -> exit ip, country, latency."""
    targets = [
        ("https://www.cloudflare.com/cdn-cgi/trace", "trace"),
        ("http://ip-api.com/line/?fields=countryCode,query", "ipapi"),
    ]
    err = "no response"
    for url, kind in targets:
        t0 = time.monotonic()
        code, out, stderr = run(
            ["curl", "-s", "-S", "-m", "20", "--socks5-hostname", f"127.0.0.1:{port}", url], timeout=25)
        ms = int((time.monotonic() - t0) * 1000)
        if code == 0 and out.strip():
            if kind == "trace":
                kv = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
                if kv.get("ip"):
                    return {"ok": True, "ip": kv["ip"], "cc": kv.get("loc", "").upper(), "latency": ms}
            else:
                lines = out.strip().splitlines()
                if len(lines) >= 2:
                    return {"ok": True, "ip": lines[1], "cc": lines[0].upper(), "latency": ms}
        err = (stderr.strip().splitlines() or [err])[-1][:200]
    return {"ok": False, "error": err}


# ----------------------------------------------------------------- the state
class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.health = {}        # cc -> dict
        self.pool = ThreadPoolExecutor(max_workers=6)
        self.wake = threading.Event()
        self.events = []        # recent notable events (auto-heal, toggles)

    def event(self, msg):
        with self.lock:
            self.events.insert(0, {"t": int(time.time()), "msg": msg})
            del self.events[30:]

    def h(self, cc):
        return self.health.setdefault(cc, {"fails": 0, "checking": False, "last_heal": 0})

    def check(self, cc, port):
        with self.lock:
            hh = self.h(cc)
            if hh["checking"]:
                return
            hh["checking"] = True
        try:
            r = probe(port)
        except Exception as e:  # never let the checker thread die
            r = {"ok": False, "error": str(e)[:200]}
        with self.lock:
            hh = self.h(cc)
            hh["checking"] = False
            hh["checked_at"] = int(time.time())
            if r["ok"]:
                hh.update(ok=True, ip=r["ip"], exit_cc=r["cc"], latency=r["latency"], error="", fails=0)
            else:
                hh.update(ok=False, ip="", exit_cc="", latency=None, error=r["error"], fails=hh["fails"] + 1)
        if not r["ok"]:
            self.maybe_heal(cc)

    def maybe_heal(self, cc):
        conf = CONF
        if not conf.get("autoheal") or cc in read_disabled():
            return
        info = systemd_info([cc]).get(cc, {})
        with self.lock:
            hh = self.h(cc)
            if hh["fails"] < HEAL_AFTER_FAILS:
                return
            if (info.get("uptime") or 0) < STARTUP_GRACE and info.get("active") == "active":
                return
            if time.time() - hh["last_heal"] < HEAL_COOLDOWN:
                return
            hh["last_heal"] = time.time()
            hh["fails"] = 0
        run(["systemctl", "restart", UNIT.format(cc)], timeout=60)
        self.event(f"{cc}: auto-restart after {HEAL_AFTER_FAILS} failed checks")

    def check_many(self, ccs=None):
        disabled = read_disabled()
        for cc, port in read_countries():
            if cc in disabled or (ccs and cc not in ccs):
                continue
            self.pool.submit(self.check, cc, port)

    def check_later(self, cc, delay=60):
        t = threading.Timer(delay, lambda: self.check_many({cc}))
        t.daemon = True
        t.start()

    def loop(self):
        time.sleep(20)
        while True:
            self.check_many()
            self.wake.wait(max(60, int(CONF.get("check_interval", 300))))
            self.wake.clear()

    def snapshot(self):
        countries = read_countries()
        disabled = read_disabled()
        sd = systemd_info([cc for cc, _ in countries])
        ports = listening_ports()
        rows = []
        total_mem = 0
        with self.lock:
            for cc, port in countries:
                s = sd.get(cc, {})
                hh = dict(self.health.get(cc, {}))
                enabled = cc not in disabled
                active = s.get("active", "unknown")
                if s.get("mem") and active == "active":
                    total_mem += s["mem"]
                uptime = s.get("uptime")
                # one status the UI can colour directly
                if not enabled:
                    status = "off"
                elif active not in ("active", "activating", "reloading"):
                    status = "failed"
                elif hh.get("ok") and hh.get("exit_cc") == cc:
                    status = "ok"
                elif hh.get("ok"):
                    status = "mismatch"
                elif uptime is not None and uptime < STARTUP_GRACE:
                    status = "starting"
                elif "checked_at" not in hh:
                    status = "unknown"
                else:
                    status = "down"
                rows.append({
                    "cc": cc, "port": port, "enabled": enabled, "status": status,
                    "active": active, "listen": ports.get(port, ""),
                    "mem": s.get("mem") if active == "active" else None,
                    "uptime": uptime, "restarts": s.get("restarts", 0),
                    "ip": hh.get("ip", ""), "exit_cc": hh.get("exit_cc", ""),
                    "latency": hh.get("latency"), "error": hh.get("error", ""),
                    "fails": hh.get("fails", 0), "checked_at": hh.get("checked_at"),
                    "checking": hh.get("checking", False),
                })
            events = list(self.events)
        return {
            "countries": rows,
            "psiphon_mem": total_mem,
            "system": meminfo(),
            "settings": {"check_interval": CONF["check_interval"], "autoheal": CONF["autoheal"]},
            "events": events,
            "now": int(time.time()),
        }


STATE = State()
CONF = load_conf()
SESSIONS = {}                   # token -> expiry
LOGIN_FAILS = {}                # ip -> [count, locked_until]
SESS_LOCK = threading.Lock()


def outbounds(only_enabled):
    disabled = read_disabled()
    return [
        {"tag": f"psiphon-{cc}", "protocol": "socks",
         "settings": {"servers": [{"address": "127.0.0.1", "port": port}]}}
        for cc, port in read_countries() if not (only_enabled and cc in disabled)
    ]


# ------------------------------------------------------------------- http
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "pob"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    # -- helpers
    def send(self, code, body, ctype="application/json; charset=utf-8", headers=()):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; "
                         "form-action 'none'")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def sub_path(self):
        """Path below the secret base path, or None (-> 404)."""
        u = urlparse(self.path)
        prefix = "/" + CONF["base_path"]
        if u.path == prefix:
            return "", u
        if u.path.startswith(prefix + "/"):
            return u.path[len(prefix):], u
        return None, u

    def token(self):
        c = cookies.SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except cookies.CookieError:
            return None
        m = c.get("pob_sess")
        return m.value if m else None

    def authed(self):
        t = self.token()
        if not t:
            return False
        with SESS_LOCK:
            exp = SESSIONS.get(t)
            if exp and exp > time.time():
                return True
            SESSIONS.pop(t, None)
        return False

    def cookie(self, value, max_age):
        secure = "; Secure" if CONF.get("cert_file") else ""
        return ("Set-Cookie", f"pob_sess={value}; Path=/{CONF['base_path']}/; HttpOnly; "
                              f"SameSite=Strict; Max-Age={max_age}{secure}")

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise ValueError("body too large")
        raw = self.rfile.read(n) if n else b"{}"
        data = json.loads(raw or b"{}")
        if not isinstance(data, dict):
            raise ValueError("bad body")
        return data

    def cc_arg(self, data):
        cc = str(data.get("cc", "")).upper()
        if not CC_RE.match(cc) or cc not in {c for c, _ in read_countries()}:
            raise ValueError("unknown country")
        return cc

    # -- GET
    def do_GET(self):
        sub, u = self.sub_path()
        if sub is None:
            return self.send(404, "not found", "text/plain")
        if sub == "":
            return self.send(302, "", "text/plain", [("Location", f"/{CONF['base_path']}/")])
        if sub == "/":
            return self.send(200, PAGE, "text/html; charset=utf-8")
        if not self.authed():
            return self.send(401, {"error": "auth"})
        q = parse_qs(u.query)
        if sub == "/api/state":
            return self.send(200, STATE.snapshot())
        if sub == "/api/outbounds":
            only = q.get("enabled", ["0"])[0] == "1"
            return self.send(200, outbounds(only))
        if sub == "/api/logs":
            cc = q.get("cc", [""])[0].upper()
            if not CC_RE.match(cc):
                return self.send(400, {"error": "bad cc"})
            _, out, _ = run(["journalctl", "-u", UNIT.format(cc), "-n", "120", "--no-pager",
                             "-o", "short-iso"], timeout=20)
            return self.send(200, {"cc": cc, "log": out[-60000:]})
        return self.send(404, {"error": "not found"})

    do_HEAD = do_GET

    # -- POST
    def do_POST(self):
        sub, _ = self.sub_path()
        if sub is None:
            return self.send(404, "not found", "text/plain")
        if self.headers.get("X-Requested-With") != "pob":
            return self.send(403, {"error": "csrf"})
        try:
            data = self.body_json()
        except Exception:
            return self.send(400, {"error": "bad request"})

        if sub == "/api/login":
            return self.login(data)
        if not self.authed():
            return self.send(401, {"error": "auth"})
        try:
            return self.action(sub, data)
        except ValueError as e:
            return self.send(400, {"error": str(e)})

    def login(self, data):
        ip = self.client_address[0]
        now = time.time()
        with SESS_LOCK:
            cnt, until = LOGIN_FAILS.get(ip, [0, 0])
            if until > now:
                return self.send(429, {"error": f"locked {int(until - now)}s"})
        user = str(data.get("username", ""))
        pw = str(data.get("password", ""))
        ok = hmac.compare_digest(user, CONF["username"]) and CONF["password_hash"] and \
            hmac.compare_digest(hash_pw(pw, CONF["salt"]), CONF["password_hash"])
        with SESS_LOCK:
            if not ok:
                cnt += 1
                # 5 wrong tries -> this IP is locked out for 5 minutes
                LOGIN_FAILS[ip] = [0, now + 300] if cnt >= 5 else [cnt, 0]
                return self.send(403, {"error": "wrong username or password"})
            LOGIN_FAILS.pop(ip, None)
            t = secrets.token_urlsafe(32)
            SESSIONS[t] = now + SESSION_TTL
        return self.send(200, {"ok": True}, headers=[self.cookie(t, SESSION_TTL)])

    def action(self, sub, data):
        if sub == "/api/logout":
            with SESS_LOCK:
                SESSIONS.pop(self.token(), None)
            return self.send(200, {"ok": True}, headers=[self.cookie("x", 0)])

        if sub == "/api/toggle":
            cc = self.cc_arg(data)
            on = bool(data.get("enabled"))
            code, out, err = run([CLI, "enable" if on else "disable", cc], timeout=90)
            if code != 0:
                return self.send(500, {"error": (err or out).strip()[-300:]})
            with STATE.lock:
                STATE.health.pop(cc, None)
            STATE.event(f"{cc}: {'enabled' if on else 'disabled'} from panel")
            if on:
                STATE.check_later(cc, 45)
                STATE.check_later(cc, 120)
            return self.send(200, {"ok": True})

        if sub == "/api/bulk":
            act = data.get("action")
            if act not in ("enable", "disable"):
                raise ValueError("bad action")

            def job():
                run([CLI, act, "all"], timeout=600)
                with STATE.lock:
                    STATE.health.clear()
                if act == "enable":
                    threading.Timer(90, STATE.check_many).start()
            threading.Thread(target=job, daemon=True).start()
            STATE.event(f"all countries: {act}d from panel")
            return self.send(200, {"ok": True})

        if sub == "/api/check":
            if data.get("cc"):
                STATE.check_many({self.cc_arg(data)})
            else:
                STATE.check_many()
            return self.send(200, {"ok": True})

        if sub == "/api/restart":
            cc = self.cc_arg(data)
            if cc in read_disabled():
                raise ValueError("country is disabled")
            run(["systemctl", "restart", UNIT.format(cc)], timeout=60)
            with STATE.lock:
                STATE.health.pop(cc, None)
            STATE.event(f"{cc}: restarted from panel")
            STATE.check_later(cc, 45)
            return self.send(200, {"ok": True})

        if sub == "/api/settings":
            if "check_interval" in data:
                iv = int(data["check_interval"])
                if not 60 <= iv <= 86400:
                    raise ValueError("interval must be 60-86400 seconds")
                CONF["check_interval"] = iv
            if "autoheal" in data:
                CONF["autoheal"] = bool(data["autoheal"])
            pw = str(data.get("new_password") or "")
            if pw:
                if len(pw) < 8:
                    raise ValueError("password must be at least 8 characters")
                set_password(CONF, pw)
                with SESS_LOCK:
                    keep = self.token()
                    for t in list(SESSIONS):
                        if t != keep:
                            SESSIONS.pop(t)
            save_conf(CONF)
            STATE.wake.set()
            return self.send(200, {"ok": True})

        return self.send(404, {"error": "not found"})


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve():
    if not CONF["password_hash"] or not CONF["port"]:
        sys.exit(f"panel not configured: run  python3 {sys.argv[0]} --setup")
    Server.address_family = socket.AF_INET6 if ":" in CONF["listen"] else socket.AF_INET
    httpd = Server((CONF["listen"], int(CONF["port"])), Handler)
    if CONF.get("cert_file") and CONF.get("key_file"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CONF["cert_file"], CONF["key_file"])
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=STATE.loop, daemon=True).start()
    print(f"panel listening on {CONF['listen']}:{CONF['port']}/{CONF['base_path']}/", flush=True)
    httpd.serve_forever()


# ---------------------------------------------------------------------- page
PAGE = r"""<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Psiphon Outbound</title>
<style>
:root{--bg:#f4f5f7;--card:#fff;--fg:#1d2330;--muted:#6b7385;--line:#e3e6ec;--acc:#3563e9;
--ok:#16a34a;--warn:#d97706;--bad:#dc2626;--info:#2563eb;--off:#9aa1ad;--chip:#eef1f6}
@media (prefers-color-scheme:dark){:root{--bg:#0f1218;--card:#181c24;--fg:#e6e9ef;--muted:#8d95a5;
--line:#272c37;--acc:#6b8cff;--chip:#222833;--off:#5d6470}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 Tahoma,"Vazirmatn","Segoe UI",sans-serif}
button,input,select{font:inherit;color:inherit}
.wrap{max-width:1200px;margin:0 auto;padding:16px}
header{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:14px}
h1{font-size:18px;margin:0}
.btn{border:1px solid var(--line);background:var(--card);border-radius:8px;padding:6px 12px;cursor:pointer}
.btn:hover{border-color:var(--acc)}
.btn.pri{background:var(--acc);border-color:var(--acc);color:#fff}
.btn.sm{padding:3px 9px;font-size:12px}
.btn:disabled{opacity:.5;cursor:default}
.bar{display:flex;flex-wrap:wrap;gap:8px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:14px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 12px}
.stat b{display:block;font-size:20px}
.stat span{color:var(--muted);font-size:12px}
.meter{height:6px;background:var(--chip);border-radius:3px;margin-top:6px;overflow:hidden}
.meter i{display:block;height:100%;background:var(--acc)}
.tools{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.tools input{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px 10px;min-width:160px}
.seg{display:flex;border:1px solid var(--line);border-radius:8px;overflow:hidden}
.seg button{border:0;background:var(--card);padding:6px 10px;cursor:pointer}
.seg button.on{background:var(--acc);color:#fff}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px;display:flex;flex-direction:column;gap:8px}
.card.off{opacity:.65}
.top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.name{display:flex;align-items:center;gap:8px}
.flag{font-size:22px;line-height:1}
.name b{font-size:15px}
.name small{color:var(--muted)}
.badge{font-size:12px;padding:2px 8px;border-radius:99px;color:#fff;white-space:nowrap}
.s-ok{background:var(--ok)}.s-mismatch{background:var(--warn)}.s-down,.s-failed{background:var(--bad)}
.s-starting{background:var(--info)}.s-off,.s-unknown{background:var(--off)}
dl{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;margin:0;font-size:12.5px}
dt{color:var(--muted)}dd{margin:0;text-align:left;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
bdi{unicode-bidi:isolate;direction:ltr}
.err{color:var(--bad);font-size:12px;direction:ltr;text-align:left;word-break:break-all}
.acts{display:flex;gap:6px;flex-wrap:wrap}
.sw{position:relative;width:42px;height:24px;flex:none}
.sw input{opacity:0;width:0;height:0}
.sw span{position:absolute;inset:0;background:var(--off);border-radius:99px;cursor:pointer;transition:.2s}
.sw span:before{content:"";position:absolute;width:18px;height:18px;top:3px;right:3px;background:#fff;border-radius:50%;transition:.2s}
.sw input:checked+span{background:var(--ok)}
.sw input:checked+span:before{transform:translateX(-18px)}
.sw input:disabled+span{opacity:.5;cursor:wait}
.modal{position:fixed;inset:0;background:#0008;display:none;align-items:center;justify-content:center;padding:16px;z-index:9}
.modal.open{display:flex}
.box{background:var(--card);border-radius:12px;padding:16px;width:min(760px,100%);max-height:90vh;display:flex;flex-direction:column;gap:10px}
.box h3{margin:0;font-size:16px}
.box pre,.box textarea{direction:ltr;text-align:left;background:var(--bg);border:1px solid var(--line);border-radius:8px;
padding:10px;margin:0;overflow:auto;font:12px/1.45 ui-monospace,Consolas,monospace;min-height:200px;flex:1;white-space:pre-wrap}
.box textarea{resize:vertical;min-height:300px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.row label{min-width:150px;color:var(--muted)}
.row input[type=number],.row input[type=password]{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:6px 10px;width:200px}
#login{max-width:340px;margin:12vh auto;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;display:none;flex-direction:column;gap:10px}
#login input{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px 10px;direction:ltr}
#app{display:none}
.toast{position:fixed;bottom:16px;left:16px;background:var(--fg);color:var(--bg);padding:8px 14px;border-radius:8px;opacity:0;transition:.3s;pointer-events:none;z-index:10}
.toast.show{opacity:.95}
.events{margin-top:16px;font-size:12px;color:var(--muted)}
.events div{padding:2px 0}
.spin{display:inline-block;animation:sp 1s linear infinite}@keyframes sp{to{transform:rotate(360deg)}}
@media (max-width:520px){.grid{grid-template-columns:1fr}.row label{min-width:0}}
</style>
</head>
<body>
<form id="login" onsubmit="doLogin(event)">
  <h1>ورود به پنل سایفون</h1>
  <input id="lu" placeholder="username" autocomplete="username" required>
  <input id="lp" type="password" placeholder="password" autocomplete="current-password" required>
  <button class="btn pri">ورود</button>
  <div id="lerr" class="err"></div>
</form>

<div id="app" class="wrap">
  <header>
    <h1>پنل Psiphon Outbound</h1>
    <div class="bar">
      <button class="btn" onclick="checkAll()">بررسی سلامت همه</button>
      <button class="btn" onclick="showOutbounds()">Outbounds برای x-ui</button>
      <button class="btn" onclick="openSettings()">تنظیمات</button>
      <button class="btn" onclick="logout()">خروج</button>
    </div>
  </header>

  <div class="stats" id="stats"></div>

  <div class="tools">
    <input id="q" placeholder="جستجو (DE، آلمان، 40007)" oninput="render()">
    <div class="seg" id="seg">
      <button data-f="all" class="on">همه</button>
      <button data-f="on">روشن</button>
      <button data-f="off">خاموش</button>
      <button data-f="bad">مشکل‌دار</button>
    </div>
    <span style="flex:1"></span>
    <button class="btn" onclick="bulk('enable')">روشن کردن همه</button>
    <button class="btn" onclick="bulk('disable')">خاموش کردن همه</button>
  </div>

  <div class="grid" id="grid"></div>
  <div class="events" id="events"></div>
</div>

<div class="modal" id="m-out"><div class="box">
  <h3>Outbounds برای x-ui / 3x-ui</h3>
  <div class="row"><label><input type="checkbox" id="onlyEn" onchange="showOutbounds()"> فقط کشورهای روشن</label></div>
  <textarea id="outTxt" readonly></textarea>
  <div class="row"><button class="btn pri" onclick="copyOut()">کپی</button><button class="btn" onclick="closeM()">بستن</button></div>
</div></div>

<div class="modal" id="m-log"><div class="box">
  <h3 id="logTitle">لاگ</h3>
  <pre id="logTxt"></pre>
  <div class="row"><button class="btn" onclick="closeM()">بستن</button></div>
</div></div>

<div class="modal" id="m-set"><div class="box">
  <h3>تنظیمات</h3>
  <div class="row"><label>فاصله‌ی بررسی خودکار (ثانیه)</label><input type="number" id="sInt" min="60" max="86400"></div>
  <div class="row"><label>ری‌استارت خودکار کشورهای قطع</label><label class="sw"><input type="checkbox" id="sHeal"><span></span></label></div>
  <div class="row"><label>رمز جدید (اختیاری)</label><input type="password" id="sPw" placeholder="حداقل ۸ کاراکتر" autocomplete="new-password"></div>
  <div style="color:var(--muted);font-size:12px">ری‌استارت خودکار: اگر کشوری روشن ۳ بار پشت‌سرهم قطع باشد، سرویسش ری‌استارت می‌شود (حداکثر هر ۱۰ دقیقه یک بار).</div>
  <div class="row"><button class="btn pri" onclick="saveSettings()">ذخیره</button><button class="btn" onclick="closeM()">بستن</button></div>
</div></div>

<div class="toast" id="toast"></div>

<script>
const NAMES={AT:"اتریش",BE:"بلژیک",BG:"بلغارستان",CA:"کانادا",CH:"سوئیس",CZ:"چک",DE:"آلمان",DK:"دانمارک",
EE:"استونی",ES:"اسپانیا",FI:"فنلاند",FR:"فرانسه",GB:"انگلیس",HR:"کرواسی",HU:"مجارستان",IE:"ایرلند",IN:"هند",
IT:"ایتالیا",JP:"ژاپن",LV:"لتونی",NL:"هلند",NO:"نروژ",PL:"لهستان",PT:"پرتغال",RO:"رومانی",RS:"صربستان",
SE:"سوئد",SG:"سنگاپور",SK:"اسلواکی",US:"آمریکا",TR:"ترکیه",AE:"امارات",AU:"استرالیا",BR:"برزیل",KR:"کره جنوبی",
HK:"هنگ‌کنگ",MX:"مکزیک",ZA:"آفریقای جنوبی",LT:"لیتوانی",LU:"لوکزامبورگ",GR:"یونان",UA:"اوکراین",AR:"آرژانتین",CL:"شیلی"};
const ST={ok:"سالم",mismatch:"کشور متفاوت",down:"قطع",failed:"سرویس متوقف",starting:"در حال اتصال",off:"خاموش",unknown:"بررسی نشده"};
let S=null,filter="all",busy={};
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const flag=cc=>/^[A-Z]{2}$/.test(cc)?String.fromCodePoint(...[...cc].map(c=>127397+c.charCodeAt(0))):"";
const mb=b=>b==null?"-":(b/1048576).toFixed(0)+" MB";
const gb=b=>b==null?"-":(b/1073741824).toFixed(2)+" GB";
function dur(s){if(s==null)return"-";if(s<60)return s+"s";if(s<3600)return Math.floor(s/60)+"m";
 if(s<86400)return Math.floor(s/3600)+"h "+Math.floor(s%3600/60)+"m";return Math.floor(s/86400)+"d "+Math.floor(s%86400/3600)+"h";}
function ago(t){if(!t||!S)return"-";return "<bdi>"+dur(S.now-t)+"</bdi> پیش";}
function toast(m){const t=$("toast");t.textContent=m;t.classList.add("show");clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove("show"),2500);}

async function api(path,body){
  const o=body===undefined?{}:{method:"POST",headers:{"Content-Type":"application/json","X-Requested-With":"pob"},body:JSON.stringify(body)};
  const r=await fetch("api/"+path,o);
  if(r.status==401){showLogin();throw new Error("auth");}
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(j.error||("HTTP "+r.status));
  return j;
}
function showLogin(){$("app").style.display="none";$("login").style.display="flex";}
async function doLogin(e){
  e.preventDefault();$("lerr").textContent="";
  try{await api("login",{username:$("lu").value,password:$("lp").value});$("lp").value="";
    $("login").style.display="none";$("app").style.display="block";load();}
  catch(x){$("lerr").textContent=x.message;}
}
async function logout(){try{await api("logout",{})}catch(e){}showLogin();}

async function load(){
  try{S=await api("state");$("login").style.display="none";$("app").style.display="block";render();}
  catch(e){if(e.message!="auth")console.error(e);}
}

function render(){
  if(!S)return;
  const C=S.countries,on=C.filter(c=>c.enabled),ok=C.filter(c=>c.status=="ok"),
        bad=C.filter(c=>["down","failed","mismatch"].includes(c.status));
  const sys=S.system,used=sys.total&&sys.available!=null?sys.total-sys.available:null;
  const pct=used&&sys.total?Math.round(used/sys.total*100):0;
  $("stats").innerHTML=
   `<div class="stat"><b><bdi>${on.length} / ${C.length}</bdi></b><span>کشور روشن</span></div>
    <div class="stat"><b style="color:var(--ok)">${ok.length}</b><span>سالم</span></div>
    <div class="stat"><b style="color:var(--bad)">${bad.length}</b><span>مشکل‌دار</span></div>
    <div class="stat"><b><bdi>${mb(S.psiphon_mem)}</bdi></b><span>رم مصرفی سایفون</span></div>
    <div class="stat"><b><bdi>${gb(used)} / ${gb(sys.total)}</bdi></b><span>رم سرور (${pct}%)</span><div class="meter"><i style="width:${pct}%"></i></div></div>`;
  const q=$("q").value.trim().toLowerCase();
  const list=C.filter(c=>{
    if(filter=="on"&&!c.enabled)return false;
    if(filter=="off"&&c.enabled)return false;
    if(filter=="bad"&&!["down","failed","mismatch"].includes(c.status))return false;
    if(q&&!(c.cc.toLowerCase().includes(q)||(NAMES[c.cc]||"").includes(q)||String(c.port).includes(q)))return false;
    return true;});
  $("grid").innerHTML=list.map(c=>{
    const b=busy[c.cc];
    const exit=c.exit_cc?`<bdi>${flag(c.exit_cc)} ${esc(c.exit_cc)} · ${esc(c.ip)}</bdi>`:"-";
    return `<div class="card ${c.enabled?"":"off"}">
      <div class="top"><div class="name"><span class="flag">${flag(c.cc)}</span>
        <div><b>${esc(NAMES[c.cc]||c.cc)}</b> <small><bdi>${esc(c.cc)} · 127.0.0.1:${c.port}</bdi></small></div></div>
        <label class="sw" title="روشن/خاموش"><input type="checkbox" ${c.enabled?"checked":""} ${b?"disabled":""}
          onchange="toggle('${c.cc}',this.checked)"><span></span></label></div>
      <div><span class="badge s-${c.status}">${c.checking?'<span class="spin">⟳</span> ':""}${ST[c.status]||c.status}</span></div>
      ${c.enabled?`<dl>
        <dt>خروجی</dt><dd>${exit}</dd>
        <dt>تأخیر</dt><dd><bdi>${c.latency!=null?c.latency+" ms":"-"}</bdi></dd>
        <dt>رم</dt><dd><bdi>${mb(c.mem)}</bdi></dd>
        <dt>آپتایم</dt><dd><bdi>${dur(c.uptime)}</bdi></dd>
        <dt>ری‌استارت‌ها</dt><dd>${c.restarts}</dd>
        <dt>آخرین بررسی</dt><dd>${ago(c.checked_at)}${c.fails?` · ${c.fails} خطا`:""}</dd>
      </dl>${c.error&&c.status!="ok"?`<div class="err">${esc(c.error)}</div>`:""}
      <div class="acts">
        <button class="btn sm" onclick="check('${c.cc}')" ${c.checking?"disabled":""}>بررسی</button>
        <button class="btn sm" onclick="restart('${c.cc}')">ری‌استارت</button>
        <button class="btn sm" onclick="logs('${c.cc}')">لاگ</button>
      </div>`:`<div style="color:var(--muted);font-size:12px">خاموش است و رمی مصرف نمی‌کند. پورت ${c.port} برایش رزرو می‌ماند.</div>`}
    </div>`;}).join("")||`<div style="color:var(--muted)">موردی نیست</div>`;
  $("events").innerHTML=S.events.length?"<b>رویدادها</b>"+S.events.slice(0,10).map(e=>
    `<div>${new Date(e.t*1000).toLocaleString("fa-IR")} — ${esc(e.msg)}</div>`).join(""):"";
}

$("seg").onclick=e=>{const f=e.target.dataset.f;if(!f)return;filter=f;
  [...$("seg").children].forEach(b=>b.classList.toggle("on",b.dataset.f==f));render();};

async function toggle(cc,on){
  busy[cc]=1;render();
  try{await api("toggle",{cc,enabled:on});toast(`${NAMES[cc]||cc} ${on?"روشن شد":"خاموش شد"}`);}
  catch(e){toast("خطا: "+e.message);}
  delete busy[cc];load();
}
async function bulk(a){
  if(!confirm(a=="enable"?"همه‌ی کشورها روشن شوند؟":"همه‌ی کشورها خاموش شوند؟"))return;
  try{await api("bulk",{action:a});toast("در حال انجام…");}catch(e){toast("خطا: "+e.message);}
  setTimeout(load,3000);
}
async function check(cc){try{await api("check",{cc});toast("بررسی "+(NAMES[cc]||cc)+"…");setTimeout(load,800);}catch(e){toast(e.message);}}
async function checkAll(){try{await api("check",{});toast("بررسی همه شروع شد…");setTimeout(load,800);}catch(e){toast(e.message);}}
async function restart(cc){
  if(!confirm(`سرویس ${NAMES[cc]||cc} ری‌استارت شود؟`))return;
  try{await api("restart",{cc});toast("ری‌استارت شد");}catch(e){toast("خطا: "+e.message);}load();
}
async function logs(cc){
  $("logTitle").textContent="لاگ "+(NAMES[cc]||cc);$("logTxt").textContent="…";$("m-log").classList.add("open");
  try{const j=await api("logs?cc="+cc);$("logTxt").textContent=j.log||"(خالی)";
    const p=$("logTxt");p.scrollTop=p.scrollHeight;}catch(e){$("logTxt").textContent=e.message;}
}
async function showOutbounds(){
  $("m-out").classList.add("open");
  try{const j=await api("outbounds?enabled="+($("onlyEn").checked?1:0));$("outTxt").value=JSON.stringify(j,null,2);}
  catch(e){$("outTxt").value=e.message;}
}
async function copyOut(){
  const t=$("outTxt");
  try{await navigator.clipboard.writeText(t.value);}catch(e){t.select();document.execCommand("copy");}
  toast("کپی شد");
}
function openSettings(){$("sInt").value=S.settings.check_interval;$("sHeal").checked=S.settings.autoheal;$("sPw").value="";$("m-set").classList.add("open");}
async function saveSettings(){
  const b={check_interval:+$("sInt").value,autoheal:$("sHeal").checked};
  if($("sPw").value)b.new_password=$("sPw").value;
  try{await api("settings",b);toast("ذخیره شد");closeM();load();}catch(e){toast("خطا: "+e.message);}
}
function closeM(){document.querySelectorAll(".modal.open").forEach(m=>m.classList.remove("open"));}
document.querySelectorAll(".modal").forEach(m=>m.onclick=e=>{if(e.target==m)closeM();});
document.addEventListener("keydown",e=>{if(e.key=="Escape")closeM();});

load();
setInterval(()=>{if($("app").style.display=="block"&&!document.hidden)load();},4000);
</script>
</body>
</html>
"""


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if arg == "--setup":
        cli_setup()
    elif arg == "--info":
        cli_info()
    elif arg == "--reset-password":
        cli_reset_password()
    elif arg in ("", "--serve"):
        serve()
    else:
        sys.exit(__doc__)
