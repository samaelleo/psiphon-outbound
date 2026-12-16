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
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC_FILES = {"Vazirmatn.woff2": "font/woff2", "TwemojiCountryFlags.woff2": "font/woff2"}
CLI = os.environ.get("POB_CLI", "/usr/local/bin/psiphon-outbound")
UNIT = "psiphon-outbound@{}.service"

CC_RE = re.compile(r"^[A-Z]{2}$")
USER_RE = re.compile(r"^[A-Za-z0-9_.@-]{3,32}$")
PATH_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
STARTUP_GRACE = 120          # seconds a fresh instance gets before "down" counts
HEAL_AFTER_FAILS = 3         # consecutive failed checks before auto-restart
HEAL_COOLDOWN = 600          # min seconds between two auto-restarts of one country
GEM_ROTATE_MAX = 3           # max consecutive auto-rotates for Gemini per cycle
GEM_ROTATE_COOLDOWN = 3600   # cooldown seconds after exhausting GEM_ROTATE_MAX
SESSION_TTL = 7 * 86400
MAX_BODY = 64 * 1024
MAX_EVENTS = 60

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
    "gemini_api_key": "",
    "auto_gemini": False,
    "gemini_interval": 1800,
    "auto_gemini_rotate": False,
}

UNSUPPORTED_GOOGLE_CC = {
    "IR", "RU", "BY", "CN", "HK", "MO", "KP", "SY", "CU",
    "SD", "SS", "AF", "VE", "MM", "ER", "CF", "SO", "YE", "LY", "ZZ",
}

GOOGLE_TERMS_COUNTRY_TO_CC = {
    "germany": "DE", "united states": "US", "united kingdom": "GB", "netherlands": "NL",
    "france": "FR", "canada": "CA", "austria": "AT", "belgium": "BE", "bulgaria": "BG",
    "switzerland": "CH", "czechia": "CZ", "czech republic": "CZ", "denmark": "DK",
    "estonia": "EE", "spain": "ES", "finland": "FI", "croatia": "HR", "hungary": "HU",
    "ireland": "IE", "india": "IN", "italy": "IT", "japan": "JP", "latvia": "LV",
    "norway": "NO", "poland": "PL", "portugal": "PT", "romania": "RO", "serbia": "RS",
    "sweden": "SE", "singapore": "SG", "slovakia": "SK", "türkiye": "TR", "turkey": "TR",
    "united arab emirates": "AE", "australia": "AU", "brazil": "BR", "south korea": "KR",
    "hong kong": "HK", "mexico": "MX", "south africa": "ZA", "lithuania": "LT",
    "luxembourg": "LU", "greece": "GR", "ukraine": "UA", "argentina": "AR", "chile": "CL",
    "iran": "IR", "russia": "RU", "belarus": "BY", "china": "CN", "north korea": "KP",
    "syria": "SY", "cuba": "CU", "sudan": "SD", "south sudan": "SS", "afghanistan": "AF",
    "venezuela": "VE", "myanmar": "MM", "myanmar (burma)": "MM", "eritrea": "ER",
    "central african republic": "CF", "somalia": "SO", "yemen": "YE", "libya": "LY",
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


def check_pw(conf, password):
    return bool(conf["password_hash"]) and hmac.compare_digest(
        hash_pw(password, conf["salt"]), conf["password_hash"])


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


def _curl_http(port, url, headers=(), timeout=15, data=None):
    cmd = [
        "curl", "-s", "-S", "-m", str(timeout),
        "--socks5-hostname", f"127.0.0.1:{port}",
        "-w", "\n%{http_code}\t%{redirect_url}",
    ]
    for h in headers:
        cmd.extend(["-H", h])
    if data is not None:
        cmd.extend(["-X", "POST", "-d", data])
    cmd.append(url)
    code, out, stderr = run(cmd, timeout=timeout + 5)
    if code != 0:
        err = (stderr.strip().splitlines() or ["connection failed"])[-1][:160]
        return None, "", "", err
    body, _, meta = out.rpartition("\n")
    http_s, _, redir = meta.partition("\t")
    return (int(http_s) if http_s.strip().isdigit() else 0), redir.strip(), body, ""


def extract_google_cc(html):
    """Extract Google's server-detected GeoIP country code from Gemini WIZ_global_data."""
    m = re.search(r"WIZ_global_data\s*=\s*(\{.*?\});", html, re.S)
    if not m:
        return ""
    try:
        v = str(json.loads(m.group(1)).get("vXmutd", ""))
    except Exception:
        return ""
    cm = re.search(r'"([A-Z]{2})"', v)
    return cm.group(1) if cm else ""


def extract_terms_country(html):
    """Extract Country version from policies.google.com/terms -> (name, cc)."""
    m = re.search(r"Country version:\s*</a>\s*([^<\n]+)", html)
    if not m:
        return "", ""
    name = m.group(1).strip()
    cc = GOOGLE_TERMS_COUNTRY_TO_CC.get(name.lower(), "")
    return name, cc


def probe_gemini(port, api_key=""):
    """Check Gemini Web (gemini.google.com + Google GeoIP), Gemini API, and Google IP Trust via SOCKS."""
    ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
          "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
    w_code, w_redir, w_body, w_err = _curl_http(
        port, "https://gemini.google.com/app",
        (f"User-Agent: {ua}", "Accept-Language: en-US,en;q=0.9"))
    google_cc = ""
    if w_code is None:
        web = {"status": "down", "code": 0, "detail": w_err}
    elif w_code == 403:
        web = {"status": "403", "code": 403, "detail": "HTTP 403"}
    elif w_code in (301, 302, 303, 307, 308):
        low = w_redir.lower()
        if "accounts.google.com" in low or "gemini.google.com" in low:
            web = {"status": "ok", "code": w_code, "detail": f"HTTP {w_code}"}
        else:
            web = {"status": "geo", "code": w_code, "detail": f"redirect {w_code}"}
    elif w_code == 200:
        google_cc = extract_google_cc(w_body)
        low = w_body[:32000].lower()
        if ("isn't currently supported" in low or "not available in your country" in low
                or "available-regions" in low):
            web = {"status": "geo", "code": 200, "detail": "region blocked", "google_cc": google_cc}
        elif google_cc in UNSUPPORTED_GOOGLE_CC:
            web = {"status": "geo", "code": 200,
                   "detail": f"Google GeoIP: {google_cc}", "google_cc": google_cc}
        else:
            web = {"status": "ok", "code": 200,
                   "detail": f"Google: {google_cc}" if google_cc else "HTTP 200",
                   "google_cc": google_cc}
    else:
        web = {"status": "blocked", "code": w_code, "detail": f"HTTP {w_code}"}

    key = (api_key or "").strip()

    def _classify_api(code, body, err):
        if code is None:
            return {"status": "down", "code": 0, "detail": err}, None
        j = None
        msg, st, reasons = "", "", set()
        try:
            j = json.loads(body)
            e = j.get("error", {}) if isinstance(j, dict) else {}
            msg = str(e.get("message", ""))
            st = str(e.get("status", ""))
            reasons = {d.get("reason", "") for d in e.get("details", []) if isinstance(d, dict)}
        except Exception:
            pass
        if code == 200:
            return {"status": "ok", "code": 200, "detail": "OK (key verified)"}, j
        if "User location is not supported" in msg or st == "FAILED_PRECONDITION":
            return {"status": "geo", "code": code, "detail": "location unsupported"}, j
        if "API_KEY_INVALID" in reasons or "API key not valid" in msg:
            if key:
                return {"status": "badkey", "code": code, "detail": "invalid API key"}, j
            if web["status"] == "geo":
                return {"status": "geo", "code": code,
                        "detail": f"Google GeoIP: {google_cc or 'unsupported'}"}, j
            return {"status": "ok", "code": code, "detail": "GFE OK (no key)"}, j
        if code == 403:
            return {"status": "403", "code": 403, "detail": "HTTP 403"}, j
        return {"status": "blocked" if code >= 400 else "down",
                "code": code, "detail": (msg or f"HTTP {code}")[:120]}, j

    if key:
        a_code, _, a_body, a_err = _curl_http(
            port, "https://generativelanguage.googleapis.com/v1beta/models?pageSize=20",
            (f"x-goog-api-key: {key}",))
        api, parsed = _classify_api(a_code, a_body, a_err)
        if api["status"] == "ok" and isinstance(parsed, dict):
            model_name = ""
            for m in parsed.get("models", []):
                if not isinstance(m, dict):
                    continue
                name = str(m.get("name", ""))
                methods = m.get("supportedGenerationMethods", [])
                if name.startswith("models/gemini") and ("countTokens" in methods or "generateContent" in methods):
                    model_name = name
                    break
            if model_name:
                c_code, _, c_body, c_err = _curl_http(
                    port, f"https://generativelanguage.googleapis.com/v1beta/{model_name}:countTokens",
                    (f"x-goog-api-key: {key}", "Content-Type: application/json"),
                    data='{"contents":[{"parts":[{"text":"hi"}]}]}')
                api, _ = _classify_api(c_code, c_body, c_err)
                if api["status"] == "ok":
                    api["detail"] = f"OK ({model_name.split('/')[-1]})"
    else:
        a_code, _, a_body, a_err = _curl_http(
            port, "https://generativelanguage.googleapis.com/v1beta/models?key=pob_probe")
        api, _ = _classify_api(a_code, a_body, a_err)

    # Google IP reputation / Captcha (/sorry) + Legal Country (policies.google.com/terms)
    s_code, s_redir, s_body, s_err = _curl_http(
        port, "https://www.google.com/search?q=test&hl=en",
        (f"User-Agent: {ua}", "Accept-Language: en-US,en;q=0.9"), timeout=12)
    t_code, _, t_body, _ = _curl_http(
        port, "https://policies.google.com/terms?hl=en",
        (f"User-Agent: {ua}", "Accept-Language: en-US,en;q=0.9"), timeout=12)
    terms_name, terms_cc = ("", "")
    if t_code == 200:
        terms_name, terms_cc = extract_terms_country(t_body)

    s_low = (s_body[:16000] if s_body else "").lower()
    if (s_code in (429, 403)
            or (s_code in (301, 302, 303, 307, 308) and "/sorry" in s_redir.lower())
            or "unusual traffic" in s_low or "/sorry/index" in s_low or "g-recaptcha" in s_low):
        trust = {"status": "dirty", "code": s_code or 0,
                 "detail": f"Google Captcha/Block (HTTP {s_code})",
                 "terms_cc": terms_cc, "terms_name": terms_name}
    elif terms_cc in UNSUPPORTED_GOOGLE_CC:
        trust = {"status": "dirty", "code": s_code or t_code or 0,
                 "detail": f"Google Terms: {terms_name or terms_cc}",
                 "terms_cc": terms_cc, "terms_name": terms_name}
    elif s_code is None:
        trust = {"status": "down", "code": 0, "detail": s_err,
                 "terms_cc": terms_cc, "terms_name": terms_name}
    elif s_code >= 400:
        trust = {"status": "dirty", "code": s_code, "detail": f"Google Search HTTP {s_code}",
                 "terms_cc": terms_cc, "terms_name": terms_name}
    else:
        trust = {"status": "clean", "code": s_code,
                 "detail": f"Clean ({terms_name})" if terms_name else "Google Search OK",
                 "terms_cc": terms_cc, "terms_name": terms_name}

    ws, as_, ts = web["status"], api["status"], trust["status"]
    if ws == "ok" and as_ == "ok":
        overall = "partial" if ts == "dirty" else "ok"
    elif ws == "ok" or as_ == "ok":
        overall = "partial"
    elif ws == "down" and as_ == "down":
        overall = "down"
    else:
        overall = "blocked"
    return {"status": overall, "web": web, "api": api, "trust": trust}


# ----------------------------------------------------------------- the state
class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.health = {}        # cc -> dict
        self.gemini = {}        # cc -> dict (Gemini Web + API reachability)
        self.gen = {}           # cc -> generation counter to ignore stale checks
        self.pool = ThreadPoolExecutor(max_workers=6)
        self.wake = threading.Event()
        self.gem_wake = threading.Event()
        self.events = []        # activity feed shown in the panel
        self.job = None         # current/last multi-country check (progress bar)
        self.job_seq = 0

    def event(self, kind, cc=None, **data):
        with self.lock:
            self.events.insert(0, {"t": int(time.time()), "kind": kind, "cc": cc, **data})
            del self.events[MAX_EVENTS:]

    def h(self, cc):
        return self.health.setdefault(cc, {"fails": 0, "checking": False, "last_heal": 0})

    def g(self, cc):
        return self.gemini.setdefault(cc, {"checking": False})

    def check_gemini_many(self, ccs=None, source="manual"):
        """Queue Gemini Web + API checks; returns (job_id, number queued)."""
        disabled = read_disabled()
        targets = []
        now = int(time.time())
        with self.lock:
            for cc, port in read_countries():
                if cc in disabled or (ccs and cc not in ccs):
                    continue
                if source == "auto" and "rotate_from" in self.h(cc):
                    continue
                gg = self.g(cc)
                if gg.get("checking"):
                    continue
                gg["checking"] = True
                gg["checking_since"] = now
                targets.append((cc, port, self.gen.get(cc, 0)))
            if not targets:
                return None, 0
            self.job_seq += 1
            job_id = self.job_seq
            if source != "auto" and (len(targets) > 1 or not (self.job and self.job["running"])):
                self.job = {"id": job_id, "kind": "gemini", "total": len(targets), "done": 0,
                            "running": True, "source": source, "started": now,
                            "ccs": [c for c, _, _ in targets], "ok": 0, "partial": 0, "blocked": 0}
        if len(targets) > 1 and source != "auto":
            self.event("gemall_start", total=len(targets))
        for cc, port, gen in targets:
            self.pool.submit(self.check_gemini, cc, port, job_id, source, gen)
        return job_id, len(targets)

    def check_gemini(self, cc, port, job_id, source="manual", gen=0):
        try:
            r = probe_gemini(port, CONF.get("gemini_api_key", ""))
        except Exception as e:
            err = str(e)[:160]
            r = {"status": "down",
                 "web": {"status": "down", "code": 0, "detail": err},
                 "api": {"status": "down", "code": 0, "detail": err},
                 "trust": {"status": "down", "code": 0, "detail": err}}
        bucket = "ok" if r["status"] == "ok" else ("partial" if r["status"] == "partial" else "blocked")
        finished = None
        stale = False
        prev_st = None
        with self.lock:
            gg = self.g(cc)
            if self.gen.get(cc, 0) != gen:
                stale = True
                gg["checking"] = False
                gg.pop("checking_since", None)
            else:
                prev_st = gg.get("status")
                gg["checking"] = False
                gg.pop("checking_since", None)
                gg["checked_at"] = int(time.time())
                gg["status"] = r["status"]
                gg["web"] = r["web"]
                gg["api"] = r["api"]
                gg["trust"] = r["trust"]
                if r["status"] == "ok":
                    gg["auto_rotates"] = 0
                    gg.pop("rotate_cooldown_until", None)
            job = self.job
            if job and job["id"] == job_id:
                job["done"] += 1
                job[bucket] += 1
                if job["done"] >= job["total"]:
                    job["running"] = False
                    job["ended"] = int(time.time())
                    finished = dict(job)
        if stale:
            return
        if source != "auto" or prev_st != r["status"]:
            self.event("gemini", cc, status=r["status"], web=r["web"]["status"],
                       api=r["api"]["status"], trust=r["trust"]["status"],
                       auto=(source in ("auto", "auto_rotate")))
        if finished and finished["total"] > 1 and source != "auto":
            self.event("gemall_done", total=finished["total"], ok=finished["ok"],
                       partial=finished["partial"], blocked=finished["blocked"])
        if source in ("auto", "auto_rotate") and r["status"] in ("blocked", "partial"):
            if not (r["api"]["status"] == "badkey" and r["web"]["status"] == "ok" and r["trust"]["status"] != "dirty"):
                self.maybe_gemini_rotate(cc, r["status"])

    def maybe_gemini_rotate(self, cc, gem_status):
        if not CONF.get("auto_gemini_rotate") or cc in read_disabled():
            return
        info = systemd_info([cc]).get(cc, {})
        if info.get("active") != "active" or (info.get("uptime") or 0) < STARTUP_GRACE:
            return
        now = time.time()
        with self.lock:
            if "rotate_from" in self.h(cc):
                return
            gg = self.g(cc)
            if gg.get("rotate_cooldown_until", 0) > now:
                return
            tries = gg.get("auto_rotates", 0)
            if tries >= GEM_ROTATE_MAX:
                gg["rotate_cooldown_until"] = now + GEM_ROTATE_COOLDOWN
                gg["auto_rotates"] = 0
                giveup = True
            else:
                tries += 1
                gg["auto_rotates"] = tries
                giveup = False
                prev_hh = self.health.get(cc, {})
                old_ip = prev_hh.get("ip", "") if prev_hh.get("ok") else ""
                self.gen[cc] = self.gen.get(cc, 0) + 1
                gen = self.gen[cc]
        if giveup:
            self.event("gem_rotate_giveup", cc, tries=GEM_ROTATE_MAX)
            return
        code, _, _ = run([CLI, "rotate", cc], timeout=60)
        if code != 0:
            return
        with self.lock:
            if self.gen.get(cc, 0) != gen:
                return
            gg = self.g(cc)
            for k in ("checked_at", "status", "web", "api", "trust"):
                gg.pop(k, None)
            self.health[cc] = {"fails": 0, "checking": False, "last_heal": 0,
                               "rotate_from": old_ip, "rotate_tries": 0,
                               "recheck_gemini": True, "gem_auto_source": "auto_rotate"}
        self.event("gem_rotate", cc, attempt=tries, max=GEM_ROTATE_MAX, old_ip=old_ip, reason=gem_status)
        self.check_later(cc, 45, gen=gen, source="rotate")

    def check_many(self, ccs=None, source="manual"):
        """Queue checks; returns (job_id, number queued)."""
        disabled = read_disabled()
        targets = []
        now = int(time.time())
        with self.lock:
            for cc, port in read_countries():
                if cc in disabled or (ccs and cc not in ccs):
                    continue
                hh = self.h(cc)
                if hh["checking"]:
                    continue
                if source == "auto" and "rotate_from" in hh:
                    continue
                if source == "rotate" and "rotate_from" not in hh:
                    continue
                hh["checking"] = True
                hh["checking_since"] = now
                hh["source"] = source
                targets.append((cc, port, self.gen.get(cc, 0)))
            if not targets:
                return None, 0
            self.job_seq += 1
            job_id = self.job_seq
            # A single-country check never hides the progress of a running check-all.
            if len(targets) > 1 or not (self.job and self.job["running"]):
                self.job = {"id": job_id, "total": len(targets), "done": 0, "running": True,
                            "source": source, "started": now, "ccs": [c for c, _, _ in targets],
                            "ok": 0, "mismatch": 0, "down": 0}
        if len(targets) > 1 and source != "auto":
            self.event("checkall_start", total=len(targets))
        for cc, port, gen in targets:
            self.pool.submit(self.check, cc, port, job_id, source, gen)
        return job_id, len(targets)

    def check(self, cc, port, job_id, source, gen=0):
        try:
            r = probe(port)
        except Exception as e:  # never let a worker die
            r = {"ok": False, "error": str(e)[:200]}
        st = ("ok" if r.get("cc") == cc else "mismatch") if r["ok"] else "down"
        finished = None
        stale = False
        recheck_gen = None
        recheck_gemini = False
        gem_source = "manual"
        rotate_ev = None
        suppress_check_ev = False
        with self.lock:
            hh = self.h(cc)
            if self.gen.get(cc, 0) != gen:
                stale = True
            else:
                prev = hh.get("last_status")
                hh["checking"] = False
                hh.pop("checking_since", None)
                if r["ok"]:
                    rotate_from = hh.pop("rotate_from", None)
                    hh.pop("rotate_tries", None)
                    recheck_gemini = bool(hh.pop("recheck_gemini", False))
                    gem_source = hh.pop("gem_auto_source", "manual")
                    hh["checked_at"] = int(time.time())
                    hh["last_status"] = st
                    hh.update(ok=True, ip=r["ip"], exit_cc=r["cc"], latency=r["latency"], error="", fails=0)
                    if rotate_from is not None:
                        hh["rotate_prev"] = rotate_from
                        rotate_ev = {"status": st, "ip": r["ip"], "old_ip": rotate_from,
                                     "exit_cc": r["cc"], "latency": r["latency"]}
                    else:
                        hh.pop("rotate_prev", None)
                elif "rotate_from" in hh and hh.get("rotate_tries", 0) < 1:
                    hh["rotate_tries"] = hh.get("rotate_tries", 0) + 1
                    recheck_gen = gen
                    suppress_check_ev = True
                else:
                    hh.pop("rotate_from", None)
                    hh.pop("rotate_tries", None)
                    hh.pop("recheck_gemini", None)
                    hh.pop("gem_auto_source", None)
                    hh.pop("rotate_prev", None)
                    hh["checked_at"] = int(time.time())
                    hh["last_status"] = st
                    hh.update(ok=False, ip="", exit_cc="", latency=None, error=r["error"], fails=hh["fails"] + 1)
            job = self.job
            if job and job["id"] == job_id:
                job["done"] += 1
                job[st] += 1
                if job["done"] >= job["total"]:
                    job["running"] = False
                    job["ended"] = int(time.time())
                    finished = dict(job)
        if recheck_gen is not None:
            self.check_later(cc, 50, gen=recheck_gen, source="rotate")
        if stale:
            return
        if recheck_gemini:
            self.check_gemini_many({cc}, source=gem_source)
        if rotate_ev is not None:
            self.event("rotate_result", cc, **rotate_ev)
        # manual checks always show up in the activity feed, automatic ones only on change
        elif not suppress_check_ev and (source != "auto" or prev != st):
            self.event("check", cc, status=st, ip=r.get("ip", ""), exit_cc=r.get("cc", ""),
                       latency=r.get("latency"), error=r.get("error", ""), auto=source == "auto")
        if finished and finished["total"] > 1 and source != "auto":
            self.event("checkall_done", total=finished["total"], ok=finished["ok"],
                       mismatch=finished["mismatch"], down=finished["down"])
        if not r["ok"] and not suppress_check_ev:
            self.maybe_heal(cc)

    def maybe_heal(self, cc):
        if not CONF.get("autoheal") or cc in read_disabled():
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
        self.event("heal", cc, fails=HEAL_AFTER_FAILS)

    def check_later(self, cc, delay=60, gen=None, source="followup"):
        def fire():
            if gen is not None:
                with self.lock:
                    if self.gen.get(cc, 0) != gen:
                        return
            self.check_many({cc}, source=source)
        t = threading.Timer(delay, fire)
        t.daemon = True
        t.start()

    def loop(self):
        time.sleep(20)
        while True:
            self.check_many(source="auto")
            self.wake.wait(max(60, int(CONF.get("check_interval", 300))))
            self.wake.clear()

    def gemini_loop(self):
        time.sleep(35)
        last_run = 0.0
        while True:
            iv = max(300, int(CONF.get("gemini_interval", 1800)))
            if CONF.get("auto_gemini"):
                now = time.monotonic()
                if last_run == 0.0 or now - last_run >= iv:
                    last_run = now
                    self.check_gemini_many(source="auto")
                wait_for = max(5.0, iv - (time.monotonic() - last_run))
            else:
                last_run = 0.0
                wait_for = iv
            self.gem_wake.wait(wait_for)
            self.gem_wake.clear()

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
                    "checking_since": hh.get("checking_since"),
                    "rotating": "rotate_from" in hh,
                    "rotate_prev": hh.get("rotate_prev"),
                    "gemini": dict(self.gemini[cc]) if cc in self.gemini else None,
                })
            events = list(self.events)
            job = dict(self.job) if self.job else None
        return {
            "countries": rows,
            "psiphon_mem": total_mem,
            "system": meminfo(),
            "settings": {"check_interval": CONF["check_interval"], "autoheal": CONF["autoheal"],
                         "username": CONF["username"], "base_path": CONF["base_path"],
                         "has_gemini_key": bool(CONF.get("gemini_api_key")),
                         "auto_gemini": bool(CONF.get("auto_gemini")),
                         "gemini_interval": int(CONF.get("gemini_interval", 1800)),
                         "auto_gemini_rotate": bool(CONF.get("auto_gemini_rotate"))},
            "events": events,
            "job": job,
            "now": int(time.time()),
        }


STATE = State()
CONF = load_conf()
SESSIONS = {}                   # token -> expiry
LOGIN_FAILS = {}                # ip -> [count, locked_until]
SESS_LOCK = threading.Lock()


def outbounds(only_enabled, only_gemini=False):
    disabled = read_disabled()
    with STATE.lock:
        gem_ok = {cc for cc, g in STATE.gemini.items() if g.get("status") == "ok"}
    return [
        {"tag": f"psiphon-{cc}", "protocol": "socks",
         "settings": {"servers": [{"address": "127.0.0.1", "port": port}]}}
        for cc, port in read_countries()
        if not (only_enabled and cc in disabled) and not (only_gemini and cc not in gem_ok)
    ]


# ------------------------------------------------------------------- http
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "pob"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    # -- helpers
    def send(self, code, body, ctype="application/json; charset=utf-8", headers=(), cache=False):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=31536000, immutable" if cache else "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "font-src 'self'; connect-src 'self'; img-src data:; frame-ancestors 'none'; "
                         "base-uri 'none'; form-action 'none'")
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
            raise ValueError("کشور نامعتبر است")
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
        if sub.startswith("/static/"):
            name = sub[len("/static/"):]
            if name not in STATIC_FILES:
                return self.send(404, "not found", "text/plain")
            try:
                with open(os.path.join(STATIC_DIR, name), "rb") as f:
                    return self.send(200, f.read(), STATIC_FILES[name], cache=True)
            except OSError:
                return self.send(404, "not found", "text/plain")
        if not self.authed():
            return self.send(401, {"error": "auth"})
        q = parse_qs(u.query)
        if sub == "/api/state":
            return self.send(200, STATE.snapshot())
        if sub == "/api/outbounds":
            only = q.get("enabled", ["0"])[0] == "1"
            only_gem = q.get("gemini", ["0"])[0] == "1"
            return self.send(200, outbounds(only, only_gem))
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
                return self.send(429, {"error": f"به‌دلیل تلاش‌های ناموفق، {int(until - now)} ثانیه صبر کنید"})
        user = str(data.get("username", ""))
        pw = str(data.get("password", ""))
        ok = hmac.compare_digest(user, CONF["username"]) and check_pw(CONF, pw)
        with SESS_LOCK:
            if not ok:
                cnt += 1
                # 5 wrong tries -> this IP is locked out for 5 minutes
                LOGIN_FAILS[ip] = [0, now + 300] if cnt >= 5 else [cnt, 0]
                return self.send(403, {"error": "نام کاربری یا رمز اشتباه است"})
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
                STATE.gen[cc] = STATE.gen.get(cc, 0) + 1
                gen = STATE.gen[cc]
                STATE.health.pop(cc, None)
                STATE.gemini.pop(cc, None)
            STATE.event("toggle", cc, on=on)
            if on:
                STATE.check_later(cc, 45, gen=gen)
                STATE.check_later(cc, 120, gen=gen)
            return self.send(200, {"ok": True})

        if sub == "/api/bulk":
            act = data.get("action")
            if act not in ("enable", "disable"):
                raise ValueError("bad action")

            def job():
                run([CLI, act, "all"], timeout=600)
                with STATE.lock:
                    for c, _ in read_countries():
                        STATE.gen[c] = STATE.gen.get(c, 0) + 1
                    STATE.health.clear()
                    STATE.gemini.clear()
                if act == "enable":
                    threading.Timer(90, lambda: STATE.check_many(source="followup")).start()
            threading.Thread(target=job, daemon=True).start()
            STATE.event("bulk", action=act)
            return self.send(200, {"ok": True})

        if sub == "/api/check":
            ccs = {self.cc_arg(data)} if data.get("cc") else None
            job_id, n = STATE.check_many(ccs)
            return self.send(200, {"ok": True, "job": job_id, "queued": n})

        if sub == "/api/gemini":
            ccs = {self.cc_arg(data)} if data.get("cc") else None
            job_id, n = STATE.check_gemini_many(ccs)
            return self.send(200, {"ok": True, "job": job_id, "queued": n})

        if sub == "/api/restart":
            cc = self.cc_arg(data)
            if cc in read_disabled():
                raise ValueError("این کشور خاموش است")
            run(["systemctl", "restart", UNIT.format(cc)], timeout=60)
            with STATE.lock:
                STATE.gen[cc] = STATE.gen.get(cc, 0) + 1
                gen = STATE.gen[cc]
                STATE.health.pop(cc, None)
                STATE.gemini.pop(cc, None)
            STATE.event("restart", cc)
            STATE.check_later(cc, 45, gen=gen)
            return self.send(200, {"ok": True})

        if sub == "/api/rotate":
            cc = self.cc_arg(data)
            if cc in read_disabled():
                raise ValueError("این کشور خاموش است")
            with STATE.lock:
                prev_hh = STATE.health.get(cc, {})
                old_ip = prev_hh.get("ip", "") if prev_hh.get("ok") else ""
                had_gem = cc in STATE.gemini and "checked_at" in STATE.gemini[cc]
            code, out, err = run([CLI, "rotate", cc], timeout=60)
            if code != 0:
                return self.send(500, {"error": (err or out).strip()[-300:]})
            with STATE.lock:
                STATE.gen[cc] = STATE.gen.get(cc, 0) + 1
                gen = STATE.gen[cc]
                STATE.gemini.pop(cc, None)
                STATE.health[cc] = {"fails": 0, "checking": False, "last_heal": 0,
                                    "rotate_from": old_ip, "rotate_tries": 0,
                                    "recheck_gemini": had_gem}
            STATE.event("rotate", cc, old_ip=old_ip)
            STATE.check_later(cc, 45, gen=gen, source="rotate")
            return self.send(200, {"ok": True})

        if sub == "/api/settings":
            return self.settings(data)

        return self.send(404, {"error": "not found"})

    def settings(self, data):
        new_user = str(data.get("username", CONF["username"])).strip()
        new_path = str(data.get("base_path", CONF["base_path"])).strip().strip("/")
        new_pw = str(data.get("new_password") or "")
        user_changed = new_user != CONF["username"]
        path_changed = new_path != CONF["base_path"]

        # validate everything before changing anything
        if "check_interval" in data:
            iv = int(data["check_interval"])
            if not 60 <= iv <= 86400:
                raise ValueError("فاصله‌ی بررسی باید بین ۶۰ تا ۸۶۴۰۰ ثانیه باشد")
        if "gemini_interval" in data:
            giv = int(data["gemini_interval"])
            if not 300 <= giv <= 86400:
                raise ValueError("فاصله‌ی بررسی خودکار Gemini باید بین ۳۰۰ تا ۸۶۴۰۰ ثانیه باشد")
        if user_changed and not USER_RE.match(new_user):
            raise ValueError("نام کاربری: ۳ تا ۳۲ کاراکتر از حروف انگلیسی، عدد و _ . @ -")
        if path_changed and (not PATH_RE.match(new_path) or new_path.lower() in ("api", "static")):
            raise ValueError("مسیر: ۴ تا ۶۴ کاراکتر از حروف انگلیسی، عدد، _ و -")
        if new_pw and len(new_pw) < 8:
            raise ValueError("رمز جدید باید حداقل ۸ کاراکتر باشد")
        if (user_changed or path_changed or new_pw) and \
                not check_pw(CONF, str(data.get("current_password", ""))):
            raise ValueError("برای تغییر نام کاربری، رمز یا مسیر، رمز فعلی را درست وارد کنید")

        if "check_interval" in data:
            CONF["check_interval"] = int(data["check_interval"])
        if "autoheal" in data:
            CONF["autoheal"] = bool(data["autoheal"])
        if "auto_gemini" in data:
            CONF["auto_gemini"] = bool(data["auto_gemini"])
        if "gemini_interval" in data:
            CONF["gemini_interval"] = int(data["gemini_interval"])
        if "auto_gemini_rotate" in data:
            CONF["auto_gemini_rotate"] = bool(data["auto_gemini_rotate"])
        if "gemini_api_key" in data:
            gk = str(data["gemini_api_key"] or "").strip()
            CONF["gemini_api_key"] = "" if gk == "__CLEAR__" else gk
        if user_changed:
            CONF["username"] = new_user
        if new_pw:
            set_password(CONF, new_pw)
            with SESS_LOCK:  # log out every other session
                keep = self.token()
                for t in list(SESSIONS):
                    if t != keep:
                        SESSIONS.pop(t)
        headers = []
        if path_changed:
            CONF["base_path"] = new_path
            # same session, cookie re-issued for the new path
            headers.append(self.cookie(self.token(), SESSION_TTL))
        save_conf(CONF)
        STATE.wake.set()
        STATE.gem_wake.set()
        STATE.event("settings", user=user_changed, path=path_changed, pw=bool(new_pw))
        return self.send(200, {"ok": True, "base_path": CONF["base_path"]}, headers=headers)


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
    threading.Thread(target=STATE.gemini_loop, daemon=True).start()
    print(f"panel listening on {CONF['listen']}:{CONF['port']}/{CONF['base_path']}/", flush=True)
    httpd.serve_forever()


# ---------------------------------------------------------------------- page
PAGE = r"""<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Psiphon Outbound</title>
<style>
@font-face{font-family:"Vazirmatn";src:url("static/Vazirmatn.woff2") format("woff2");font-weight:100 900;font-display:swap}
@font-face{font-family:"Flags";src:url("static/TwemojiCountryFlags.woff2") format("woff2");
  unicode-range:U+1F1E6-1F1FF,U+1F3F4,U+E0062-E0063,U+E0065,U+E0067,U+E006C,U+E006E,U+E0073-E0074,U+E0077,U+E007F;font-display:swap}
:root{
  --bg:#f3f5fb;--bg2:#e9edf7;--card:#ffffff;--card2:#f7f8fc;--fg:#141a2b;--muted:#6a7389;--line:#e2e6f0;
  --acc:#5b5bf0;--acc2:#8b5cf6;--acc-soft:#ecebfe;
  --ok:#12a150;--ok-soft:#e3f6ec;--warn:#d97706;--warn-soft:#fdf1df;--bad:#e5484d;--bad-soft:#fde8e8;
  --info:#2f6fed;--info-soft:#e4edfd;--off:#9aa2b4;--off-soft:#eef0f5;
  --shadow:0 1px 2px rgba(20,26,43,.04),0 6px 20px rgba(20,26,43,.06);--r:16px;
}
:root[data-theme="dark"]{
  --bg:#0b0e17;--bg2:#121725;--card:#141a28;--card2:#192033;--fg:#e8ebf4;--muted:#8a93a9;--line:#232b3e;
  --acc:#7c7cff;--acc2:#a78bfa;--acc-soft:#22234a;
  --ok:#34d27b;--ok-soft:#10301f;--warn:#f5a524;--warn-soft:#33260f;--bad:#ff6369;--bad-soft:#3a1719;
  --info:#5b9dff;--info-soft:#14264a;--off:#6b7489;--off-soft:#1c2333;
  --shadow:0 1px 2px rgba(0,0,0,.3),0 8px 24px rgba(0,0,0,.25);
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--fg)}
body{font:14px/1.6 "Flags","Vazirmatn",Tahoma,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased;min-height:100vh;
  background:radial-gradient(1200px 500px at 85% -10%,var(--acc-soft),transparent 60%),var(--bg)}
button,input,select,textarea{font:inherit;color:inherit}
svg{width:18px;height:18px;flex:none;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.num{font-variant-numeric:tabular-nums}
bdi{unicode-bidi:isolate;direction:ltr}

.wrap{max-width:1280px;margin:0 auto;padding:20px 16px 40px}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:20px}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:44px;height:44px;border-radius:14px;display:grid;place-items:center;color:#fff;
  background:linear-gradient(135deg,var(--acc),var(--acc2));box-shadow:0 6px 18px color-mix(in srgb,var(--acc) 40%,transparent)}
.logo svg{width:24px;height:24px}
.brand h1{margin:0;font-size:18px;font-weight:800;letter-spacing:-.2px}
.brand p{margin:0;color:var(--muted);font-size:12.5px}
.actions{display:flex;gap:8px;flex-wrap:wrap}

.btn{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);background:var(--card);border-radius:11px;
  padding:8px 14px;cursor:pointer;font-weight:600;font-size:13px;transition:.15s;box-shadow:0 1px 1px rgba(0,0,0,.02)}
.btn:hover{border-color:color-mix(in srgb,var(--acc) 50%,var(--line));transform:translateY(-1px)}
.btn:active{transform:none}
.btn.pri{background:linear-gradient(135deg,var(--acc),var(--acc2));border-color:transparent;color:#fff}
.btn.ghost{background:transparent;box-shadow:none}
.btn.danger:hover{border-color:var(--bad);color:var(--bad)}
.btn.sm{padding:6px 10px;font-size:12.5px;border-radius:9px}
.btn.icon{padding:8px}
.btn:disabled{opacity:.55;cursor:default;transform:none}

.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:14px 16px;box-shadow:var(--shadow);
  display:flex;gap:12px;align-items:center}
.stat .ic{width:42px;height:42px;border-radius:12px;display:grid;place-items:center;flex:none}
.stat .ic svg{width:21px;height:21px}
.stat b{display:block;font-size:21px;font-weight:800;line-height:1.25;white-space:nowrap}
.stat span{color:var(--muted);font-size:12.5px}
.stat .meter{height:6px;background:var(--bg2);border-radius:4px;margin-top:6px;overflow:hidden;width:100%}
.stat .meter i{display:block;height:100%;border-radius:4px;background:linear-gradient(90deg,var(--acc),var(--acc2))}
.ic.c-acc{background:var(--acc-soft);color:var(--acc)}.ic.c-ok{background:var(--ok-soft);color:var(--ok)}
.ic.c-bad{background:var(--bad-soft);color:var(--bad)}.ic.c-info{background:var(--info-soft);color:var(--info)}
.ic.c-warn{background:var(--warn-soft);color:var(--warn)}

.job{display:none;background:var(--card);border:1px solid color-mix(in srgb,var(--acc) 35%,var(--line));border-radius:var(--r);
  padding:14px 16px;margin-bottom:16px;box-shadow:var(--shadow)}
.job.show{display:block}
.job .head{display:flex;align-items:center;gap:10px;justify-content:space-between;flex-wrap:wrap}
.job .title{display:flex;align-items:center;gap:10px;font-weight:700}
.job .bar{height:8px;background:var(--bg2);border-radius:6px;overflow:hidden;margin:10px 0 8px}
.job .bar i{display:block;height:100%;background:linear-gradient(90deg,var(--acc),var(--acc2));border-radius:6px;transition:width .4s}
.job.done .bar i{background:var(--ok)}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{display:inline-flex;align-items:center;gap:5px;font-size:12px;padding:3px 9px;border-radius:99px;background:var(--bg2);color:var(--muted)}
.chip.ok{background:var(--ok-soft);color:var(--ok)}.chip.bad{background:var(--bad-soft);color:var(--bad)}
.chip.warn{background:var(--warn-soft);color:var(--warn)}.chip.run{background:var(--info-soft);color:var(--info)}

.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:14px}
.search{display:flex;align-items:center;gap:8px;background:var(--card);border:1px solid var(--line);border-radius:11px;padding:0 12px;
  flex:1;min-width:200px;max-width:340px;color:var(--muted)}
.search input{border:0;background:transparent;outline:0;padding:9px 0;width:100%;color:var(--fg)}
.seg{display:flex;background:var(--card);border:1px solid var(--line);border-radius:11px;padding:3px;gap:2px}
.seg button{border:0;background:transparent;padding:6px 12px;border-radius:8px;cursor:pointer;font-weight:600;font-size:12.5px;color:var(--muted)}
.seg button.on{background:var(--acc-soft);color:var(--acc)}
.seg button small{opacity:.75;margin-inline-start:3px}
.spacer{flex:1}

.layout{display:grid;grid-template-columns:1fr 300px;gap:16px;align-items:start}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:14px;display:flex;flex-direction:column;gap:12px;
  box-shadow:var(--shadow);transition:box-shadow .3s,border-color .3s,opacity .2s;position:relative;overflow:hidden}
.card:before{content:"";position:absolute;inset-inline-start:0;top:0;bottom:0;width:4px;background:var(--st,var(--off))}
.card.off{opacity:.7}
.card.hl-ok{border-color:var(--ok);box-shadow:0 0 0 3px color-mix(in srgb,var(--ok) 25%,transparent),var(--shadow)}
.card.hl-bad{border-color:var(--bad);box-shadow:0 0 0 3px color-mix(in srgb,var(--bad) 25%,transparent),var(--shadow)}
.card.hl-warn{border-color:var(--warn);box-shadow:0 0 0 3px color-mix(in srgb,var(--warn) 25%,transparent),var(--shadow)}
.c-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.who{display:flex;align-items:center;gap:10px;min-width:0}
.flag{width:42px;height:42px;border-radius:12px;background:var(--card2);border:1px solid var(--line);display:grid;place-items:center;font-size:24px;flex:none}
.who b{display:block;font-size:15px;font-weight:700}
.who small{color:var(--muted);font-size:12px}
.pill{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:700;padding:4px 10px;border-radius:99px;width:max-content}
.pill .dot{width:7px;height:7px;border-radius:50%;background:currentColor}
.s-ok{--st:var(--ok)}.s-mismatch{--st:var(--warn)}.s-down,.s-failed{--st:var(--bad)}.s-starting,.s-checking{--st:var(--info)}.s-off,.s-unknown{--st:var(--off)}
.pill.s-ok{background:var(--ok-soft);color:var(--ok)}.pill.s-mismatch{background:var(--warn-soft);color:var(--warn)}
.pill.s-down,.pill.s-failed{background:var(--bad-soft);color:var(--bad)}.pill.s-starting,.pill.s-checking{background:var(--info-soft);color:var(--info)}
.pill.s-off,.pill.s-unknown{background:var(--off-soft);color:var(--off)}
.pill.s-ok .dot{box-shadow:0 0 0 3px color-mix(in srgb,var(--ok) 25%,transparent)}
.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}
.m{background:var(--card2);border:1px solid var(--line);border-radius:11px;padding:7px 9px;min-width:0}
.m span{display:block;color:var(--muted);font-size:11px}
.m b{display:block;font-size:13px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.m.wide{grid-column:span 3;display:flex;align-items:center;justify-content:space-between;gap:8px}
.m.wide b{font-size:13.5px}
.m.wide.gem{flex-wrap:wrap}
.m.wide.gem b{white-space:normal;font-size:12px;line-height:1.55}
.lat-g{color:var(--ok)}.lat-y{color:var(--warn)}.lat-r{color:var(--bad)}
.err{color:var(--bad);background:var(--bad-soft);border-radius:9px;padding:6px 9px;font-size:12px;direction:ltr;text-align:left;word-break:break-word}
.c-foot{display:flex;gap:6px;align-items:center;justify-content:space-between;flex-wrap:wrap}
.c-foot .meta{color:var(--muted);font-size:12px}
.c-foot .acts{display:flex;gap:6px}
.offnote{color:var(--muted);font-size:12.5px;background:var(--card2);border:1px dashed var(--line);border-radius:11px;padding:10px;text-align:center}

.sw{position:relative;width:46px;height:26px;flex:none}
.sw input{opacity:0;width:0;height:0;position:absolute}
.sw span{position:absolute;inset:0;background:var(--off-soft);border:1px solid var(--line);border-radius:99px;cursor:pointer;transition:.2s}
.sw span:before{content:"";position:absolute;width:20px;height:20px;top:2px;right:2px;background:#fff;border-radius:50%;transition:.2s;box-shadow:0 1px 3px rgba(0,0,0,.25)}
.sw input:checked+span{background:var(--ok);border-color:var(--ok)}
.sw input:checked+span:before{transform:translateX(-20px)}
.sw input:disabled+span{opacity:.6;cursor:wait}
.sw input:focus-visible+span{outline:2px solid var(--acc);outline-offset:2px}

.feed{background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);position:sticky;top:16px;
  max-height:calc(100vh - 32px);display:flex;flex-direction:column}
.feed h3{margin:0;padding:14px 16px;font-size:14px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:8px}
.feed .list{overflow:auto;padding:6px 8px 10px}
.ev{display:flex;gap:10px;padding:8px;border-radius:10px;align-items:flex-start}
.ev:hover{background:var(--card2)}
.ev .ic{width:30px;height:30px;border-radius:9px;display:grid;place-items:center;flex:none}
.ev .ic svg{width:15px;height:15px}
.ev .txt{font-size:12.5px;min-width:0}
.ev .txt div{word-break:break-word}
.ev .txt small{color:var(--muted);font-size:11.5px}
.empty{color:var(--muted);text-align:center;padding:24px 10px;font-size:13px}

.modal{position:fixed;inset:0;background:rgba(8,10,20,.55);backdrop-filter:blur(3px);display:none;align-items:center;justify-content:center;padding:16px;z-index:20}
.modal.open{display:flex}
.box{background:var(--card);border:1px solid var(--line);border-radius:18px;width:min(720px,100%);max-height:92vh;display:flex;flex-direction:column;
  box-shadow:0 30px 80px rgba(0,0,0,.35);animation:pop .18s ease-out}
@keyframes pop{from{transform:translateY(8px) scale(.98);opacity:0}}
.box .bh{display:flex;align-items:center;justify-content:space-between;padding:16px 18px;border-bottom:1px solid var(--line)}
.box .bh h3{margin:0;font-size:16px;display:flex;gap:8px;align-items:center}
.box .bb{padding:16px 18px;overflow:auto;display:flex;flex-direction:column;gap:14px}
.box .bf{padding:12px 18px;border-top:1px solid var(--line);display:flex;gap:8px;justify-content:flex-start}
.box pre,.box textarea{direction:ltr;text-align:left;background:var(--bg);border:1px solid var(--line);border-radius:12px;
  padding:12px;margin:0;overflow:auto;font:12px/1.5 ui-monospace,Consolas,monospace;min-height:260px;white-space:pre-wrap;word-break:break-all}
.box textarea{resize:vertical;width:100%}
.sec{border:1px solid var(--line);border-radius:14px;padding:14px;display:flex;flex-direction:column;gap:12px}
.sec h4{margin:0;font-size:13.5px;display:flex;align-items:center;gap:8px}
.field{display:flex;flex-direction:column;gap:5px}
.field label{font-size:12.5px;color:var(--muted);font-weight:600}
.field input{background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:9px 12px;outline:0;transition:.15s}
.field input:focus{border-color:var(--acc);box-shadow:0 0 0 3px var(--acc-soft)}
.field input.ltr{direction:ltr;text-align:left}
.field .hint{font-size:11.5px;color:var(--muted)}
.field .preview{direction:ltr;text-align:left;font-size:12px;color:var(--acc);background:var(--acc-soft);border-radius:8px;padding:5px 9px;word-break:break-all}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.inline{display:flex;align-items:center;justify-content:space-between;gap:12px}
.ferr{color:var(--bad);font-size:12.5px;min-height:1em}

#login{min-height:100vh;display:none;align-items:center;justify-content:center;padding:16px}
#login form{width:min(380px,100%);background:var(--card);border:1px solid var(--line);border-radius:20px;padding:28px;box-shadow:var(--shadow);
  display:flex;flex-direction:column;gap:14px}
#login .logo{margin:0 auto 4px;width:56px;height:56px;border-radius:18px}
#login h2{margin:0;text-align:center;font-size:18px}
#login p{margin:0;text-align:center;color:var(--muted);font-size:13px}
#app{display:none}

.toasts{position:fixed;bottom:16px;left:16px;display:flex;flex-direction:column;gap:8px;z-index:30;max-width:min(380px,calc(100vw - 32px))}
.toast{display:flex;gap:10px;align-items:flex-start;background:var(--card);border:1px solid var(--line);border-inline-start:4px solid var(--info);
  border-radius:12px;padding:10px 14px;box-shadow:0 12px 30px rgba(0,0,0,.18);font-size:13px;animation:tin .25s ease-out}
.toast.ok{border-inline-start-color:var(--ok)}.toast.bad{border-inline-start-color:var(--bad)}.toast.warn{border-inline-start-color:var(--warn)}
.toast.out{opacity:0;transform:translateY(6px);transition:.3s}
@keyframes tin{from{opacity:0;transform:translateY(10px)}}
.spin{animation:sp .9s linear infinite}@keyframes sp{to{transform:rotate(360deg)}}

@media (max-width:1000px){.layout{grid-template-columns:1fr}.feed{position:static;max-height:420px}}
@media (max-width:560px){.wrap{padding:14px 12px 30px}.grid{grid-template-columns:1fr}.row2{grid-template-columns:1fr}
  .actions .btn span.l{display:none}.search{max-width:none}.stat b{font-size:17px}
  .stats{grid-template-columns:1fr 1fr;gap:8px}.stat{padding:10px;gap:8px}.stat .ic{width:34px;height:34px}.stat:last-child{grid-column:span 2}}
</style>
</head>
<body>
<div id="login"><form onsubmit="doLogin(event)">
  <div class="logo" id="loginLogo"></div>
  <h2>پنل Psiphon Outbound</h2>
  <p>برای ادامه وارد شوید</p>
  <div class="field"><label>نام کاربری</label><input id="lu" class="ltr" autocomplete="username" required></div>
  <div class="field"><label>رمز عبور</label><input id="lp" class="ltr" type="password" autocomplete="current-password" required></div>
  <button class="btn pri" id="lbtn" style="justify-content:center;padding:11px">ورود</button>
  <div id="lerr" class="ferr"></div>
</form></div>

<div id="app" class="wrap">
  <div class="topbar">
    <div class="brand"><div class="logo" id="brandLogo"></div>
      <div><h1>Psiphon Outbound</h1><p id="sub">مدیریت خروجی‌های کشوری سایفون</p></div></div>
    <div class="actions">
      <button class="btn pri" id="btnCheckAll" onclick="checkAll()"></button>
      <button class="btn" id="btnGemAll" onclick="checkGeminiAll()"></button>
      <button class="btn" onclick="showOutbounds()" id="btnOut"></button>
      <button class="btn" onclick="openSettings()" id="btnSet"></button>
      <button class="btn icon" onclick="toggleTheme()" id="btnTheme" title="تم روشن/تیره"></button>
      <button class="btn icon danger" onclick="logout()" id="btnOutLog" title="خروج"></button>
    </div>
  </div>

  <div class="stats" id="stats"></div>
  <div class="job" id="job"></div>

  <div class="toolbar">
    <label class="search" id="searchBox"><input id="q" placeholder="جستجو: DE، آلمان، 40007" oninput="render()"></label>
    <div class="seg" id="seg"></div>
    <span class="spacer"></span>
    <button class="btn sm" onclick="bulk('enable')" id="btnAllOn"></button>
    <button class="btn sm" onclick="bulk('disable')" id="btnAllOff"></button>
  </div>

  <div class="layout">
    <div class="grid" id="grid"></div>
    <aside class="feed"><h3 id="feedTitle"></h3><div class="list" id="feed"></div></aside>
  </div>
</div>

<div class="modal" id="m-out"><div class="box">
  <div class="bh"><h3 id="outTitle"></h3><button class="btn icon ghost" onclick="closeM()" id="x1"></button></div>
  <div class="bb">
    <div class="inline" style="flex-wrap:wrap"><span style="color:var(--muted);font-size:13px">این JSON را در x-ui &larr; Xray Configs &larr; Outbounds پیست کنید.</span>
      <div class="inline" style="gap:14px">
        <label class="inline" style="gap:8px;font-size:13px">فقط کشورهای روشن<span class="sw"><input type="checkbox" id="onlyEn" onchange="showOutbounds()"><span></span></span></label>
        <label class="inline" style="gap:8px;font-size:13px">فقط Gemini باز<span class="sw"><input type="checkbox" id="onlyGem" onchange="showOutbounds()"><span></span></span></label>
      </div></div>
    <textarea id="outTxt" readonly></textarea>
  </div>
  <div class="bf"><button class="btn pri" onclick="copyOut()" id="btnCopy"></button><button class="btn" onclick="closeM()">بستن</button></div>
</div></div>

<div class="modal" id="m-log"><div class="box">
  <div class="bh"><h3 id="logTitle">لاگ</h3><button class="btn icon ghost" onclick="closeM()" id="x2"></button></div>
  <div class="bb"><pre id="logTxt"></pre></div>
  <div class="bf"><button class="btn" id="logRefresh"></button><button class="btn" onclick="closeM()">بستن</button></div>
</div></div>

<div class="modal" id="m-set"><div class="box">
  <div class="bh"><h3 id="setTitle"></h3><button class="btn icon ghost" onclick="closeM()" id="x3"></button></div>
  <div class="bb">
    <div class="sec"><h4 id="secHealth"></h4>
      <div class="row2">
        <div class="field"><label>فاصله‌ی بررسی خودکار (ثانیه)</label><input id="sInt" class="ltr num" type="number" min="60" max="86400"></div>
        <div class="field"><label>ری‌استارت خودکار کشورهای قطع</label>
          <div class="inline" style="height:40px"><span class="hint">بعد از ۳ خطای پشت‌سرهم</span><label class="sw"><input type="checkbox" id="sHeal"><span></span></label></div></div>
      </div>
    </div>
    <div class="sec"><h4 id="secGem"></h4>
      <div class="row2">
        <div class="field"><label>تست خودکار Gemini</label>
          <div class="inline" style="height:40px"><span class="hint">بررسی دوره‌ای همه‌ی کشورها</span><label class="sw"><input type="checkbox" id="sAutoGem"><span></span></label></div></div>
        <div class="field"><label>فاصله‌ی تست Gemini (ثانیه)</label><input id="sGemInt" class="ltr num" type="number" min="300" max="86400"></div>
      </div>
      <div class="field"><label>تغییر خودکار IP در صورت بلاک/کثیف بودن</label>
        <div class="inline"><span class="hint">در صورت مسدود بودن یا کپچا، حداکثر ۳ بار IP عوض می‌شود و در صورت ناموفق بودن ۱ ساعت استراحت می‌کند</span>
          <label class="sw"><input type="checkbox" id="sAutoGemRot"><span></span></label></div></div>
      <div class="field"><label>کلید Gemini API <span class="hint">(اختیاری — برای تست دقیق GeoIP روی API)</span></label>
        <div class="inline" style="gap:8px"><input id="sGemKey" class="ltr" type="password" style="flex:1" autocomplete="off" placeholder="AIza...">
          <button type="button" class="btn sm" id="btnClrGem" onclick="clearGemKey()" style="display:none">حذف کلید</button></div>
        <span class="hint" id="sGemHint">بدون کلید فقط خطای 403 لبه گوگل، کپچای سرچ و GeoIP وب‌اپ (vXmutd) بررسی می‌شود.</span></div>
    </div>
    <div class="sec"><h4 id="secAcc"></h4>
      <div class="row2">
        <div class="field"><label>نام کاربری</label><input id="sUser" class="ltr" autocomplete="off"></div>
        <div class="field"><label>رمز جدید (اختیاری)</label><input id="sPw" class="ltr" type="password" placeholder="حداقل ۸ کاراکتر" autocomplete="new-password"></div>
      </div>
      <div class="field"><label>مسیر پنل (path)</label><input id="sPath" class="ltr" oninput="pathPreview()" autocomplete="off">
        <div class="preview" id="pathPrev"></div>
        <span class="hint">بعد از تغییر، پنل فقط از آدرس جدید باز می‌شود و صفحه خودکار به آن منتقل می‌شود.</span></div>
      <div class="field"><label>رمز فعلی <span class="hint">(برای تغییر نام کاربری، رمز یا مسیر لازم است)</span></label>
        <input id="sCur" class="ltr" type="password" autocomplete="current-password"></div>
    </div>
    <div id="sErr" class="ferr"></div>
  </div>
  <div class="bf"><button class="btn pri" onclick="saveSettings()" id="btnSave">ذخیره</button><button class="btn" onclick="closeM()">انصراف</button></div>
</div></div>

<div class="toasts" id="toasts"></div>

<script>
/* ---------- icons ---------- */
const I={
 shield:'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
 globe:'<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15 15 0 0 1 0 20 15 15 0 0 1 0-20"/>',
 pulse:'<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
 check:'<path d="M20 6 9 17l-5-5"/>',
 x:'<path d="M18 6 6 18M6 6l12 12"/>',
 alert:'<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
 refresh:'<path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/>',
 loader:'<path d="M21 12a9 9 0 1 1-6.2-8.6"/>',
 power:'<path d="M18.4 6.6a9 9 0 1 1-12.8 0"/><path d="M12 2v10"/>',
 file:'<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/>',
 code:'<path d="m16 18 6-6-6-6M8 6l-6 6 6 6"/>',
 gear:'<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
 logout:'<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
 search:'<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
 chip:'<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/>',
 server:'<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><path d="M6 6h.01M6 18h.01"/>',
 moon:'<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
 sun:'<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
 copy:'<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
 list:'<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
 user:'<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
 wrench:'<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.8-3.8a6 6 0 0 1-7.9 7.9l-6.9 6.9a2.1 2.1 0 0 1-3-3l6.9-6.9a6 6 0 0 1 7.9-7.9z"/>',
 shuffle:'<path d="M16 3h5v5M4 20 21 3M21 16v5h-5M15 15l6 6M4 4l5 5"/>',
 spark:'<path d="M12 3l1.9 5.3L19 10l-5.1 1.7L12 17l-1.9-5.3L5 10l5.1-1.7z"/><path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8z"/>',
};
const ic=(n,c="")=>`<svg viewBox="0 0 24 24" class="${c}">${I[n]}</svg>`;

/* ---------- data ---------- */
const NAMES={AT:"اتریش",BE:"بلژیک",BG:"بلغارستان",CA:"کانادا",CH:"سوئیس",CZ:"چک",DE:"آلمان",DK:"دانمارک",
EE:"استونی",ES:"اسپانیا",FI:"فنلاند",FR:"فرانسه",GB:"انگلستان",HR:"کرواسی",HU:"مجارستان",IE:"ایرلند",IN:"هند",
IT:"ایتالیا",JP:"ژاپن",LV:"لتونی",NL:"هلند",NO:"نروژ",PL:"لهستان",PT:"پرتغال",RO:"رومانی",RS:"صربستان",
SE:"سوئد",SG:"سنگاپور",SK:"اسلواکی",US:"آمریکا",TR:"ترکیه",AE:"امارات",AU:"استرالیا",BR:"برزیل",KR:"کره جنوبی",
HK:"هنگ‌کنگ",MX:"مکزیک",ZA:"آفریقای جنوبی",LT:"لیتوانی",LU:"لوکزامبورگ",GR:"یونان",UA:"اوکراین",AR:"آرژانتین",CL:"شیلی"};
const ST={ok:"سالم",mismatch:"کشور متفاوت",down:"قطع",failed:"سرویس متوقف",starting:"در حال اتصال",off:"خاموش",unknown:"بررسی نشده",checking:"در حال بررسی"};
/* watch: countries whose next test result should pop a toast (cc -> give-up time) */
let S=null,filter="all",busy={},watch=new Map(),gemWatch=new Map(),prevChecked={},prevGemChecked={},prevJobRunning=null,hl={},pollTimer=null;

const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const flag=cc=>/^[A-Z]{2}$/.test(cc)?String.fromCodePoint(...[...cc].map(c=>127397+c.charCodeAt(0))):"🏳";
const nm=cc=>NAMES[cc]||cc;
const mb=b=>b==null?"-":(b/1048576).toFixed(0)+" MB";
const gb=b=>b==null?"-":(b/1073741824).toFixed(2)+" GB";
function dur(s){if(s==null)return"-";if(s<60)return s+"s";if(s<3600)return Math.floor(s/60)+"m";
 if(s<86400)return Math.floor(s/3600)+"h "+Math.floor(s%3600/60)+"m";return Math.floor(s/86400)+"d "+Math.floor(s%86400/3600)+"h";}
function ago(t){if(!t||!S)return"-";const d=S.now-t;return d<5?"همین الان":"<bdi>"+dur(d)+"</bdi> پیش";}
const latCls=l=>l==null?"":l<800?"lat-g":l<2000?"lat-y":"lat-r";

/* ---------- theme ---------- */
function getTheme(){try{return localStorage.getItem("pob-theme")}catch(e){return null}}
function applyTheme(t){
  if(!t)t=matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";
  document.documentElement.dataset.theme=t;
  $("btnTheme").innerHTML=ic(t=="dark"?"sun":"moon");
}
function toggleTheme(){const t=document.documentElement.dataset.theme=="dark"?"light":"dark";try{localStorage.setItem("pob-theme",t)}catch(e){}applyTheme(t);}

/* ---------- toasts ---------- */
function toast(msg,type="info",ms=3500){
  const t=document.createElement("div");t.className="toast "+type;
  const icn={ok:"check",bad:"x",warn:"alert",info:"pulse"}[type]||"pulse";
  t.innerHTML=ic(icn)+`<div>${msg}</div>`;
  $("toasts").prepend(t);
  setTimeout(()=>{t.classList.add("out");setTimeout(()=>t.remove(),300)},ms);
}

/* ---------- api ---------- */
async function api(path,body){
  const o=body===undefined?{}:{method:"POST",headers:{"Content-Type":"application/json","X-Requested-With":"pob"},body:JSON.stringify(body)};
  const r=await fetch("api/"+path,o);
  if(r.status==401){showLogin();throw new Error("auth");}
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(j.error||("HTTP "+r.status));
  return j;
}
function showLogin(){$("app").style.display="none";$("login").style.display="flex";S=null;}
async function doLogin(e){
  e.preventDefault();$("lerr").textContent="";$("lbtn").disabled=true;
  try{await api("login",{username:$("lu").value,password:$("lp").value});$("lp").value="";await load();}
  catch(x){$("lerr").textContent=x.message;}
  $("lbtn").disabled=false;
}
async function logout(){try{await api("logout",{})}catch(e){}showLogin();}

/* ---------- polling ---------- */
function anyActive(){const n=Date.now();for(const[k,v]of watch)if(v<n)watch.delete(k);for(const[k,v]of gemWatch)if(v<n)gemWatch.delete(k);return S&&(S.countries.some(c=>c.checking||c.rotating||(c.gemini&&c.gemini.checking))||(S.job&&S.job.running)||Object.keys(busy).length||watch.size||gemWatch.size);}
function schedule(){clearTimeout(pollTimer);pollTimer=setTimeout(load,anyActive()?1000:4000);}
async function load(){
  try{
    const prev=S;S=await api("state");
    $("login").style.display="none";$("app").style.display="block";
    detectResults(prev);render();
  }catch(e){if(e.message!="auth")console.error(e);}
  schedule();
}

function detectResults(prev){
  for(const c of S.countries){
    const before=prevChecked[c.cc];
    if(prev&&c.checked_at&&before!==undefined&&c.checked_at!==before){
      const unchanged=c.status=="ok"&&c.rotate_prev&&c.ip===c.rotate_prev;
      const kind=c.status=="ok"?(unchanged?"warn":"ok"):c.status=="mismatch"?"warn":"bad";
      hl[c.cc]={kind,until:Date.now()+2600};
      if(watch.has(c.cc)){
        watch.delete(c.cc);
        if(!(S.job&&S.job.running&&S.job.total>1))toast(resultText(c),kind,5500);
      }
    }
    prevChecked[c.cc]=c.checked_at||null;

    const g=c.gemini,gAt=g&&g.checked_at?g.checked_at:null,gBefore=prevGemChecked[c.cc];
    if(prev&&gAt&&gBefore!==undefined&&gAt!==gBefore){
      const gKind=g.status=="ok"?"ok":g.status=="partial"?"warn":"bad";
      if(gemWatch.has(c.cc)){
        gemWatch.delete(c.cc);
        if(!(S.job&&S.job.running&&S.job.total>1&&S.job.kind=="gemini"))toast(gemText(c),gKind,5500);
      }
    }
    prevGemChecked[c.cc]=gAt;
  }
  const j=S.job;
  if(j&&prevJobRunning&&prevJobRunning.id==j.id&&!j.running&&j.total>1&&j.source!="auto"){
    if(j.kind=="gemini"){
      const kind=j.blocked?"warn":"ok";
      toast(`تست Gemini تمام شد: <b>${j.ok}</b> باز${j.partial?`، <b>${j.partial}</b> نیمه‌باز`:""}${j.blocked?`، <b>${j.blocked}</b> مسدود`:""}`,kind,6000);
    }else{
      const bad=j.down,kind=bad?"warn":"ok";
      toast(`بررسی همه تمام شد: <b>${j.ok}</b> سالم${j.mismatch?`، <b>${j.mismatch}</b> کشور متفاوت`:""}${bad?`، <b>${bad}</b> قطع`:""}`,kind,6000);
    }
  }
  prevJobRunning=j&&j.running?j:null;
}
function gemSubLbl(s){return{ok:"باز",partial:"نیمه‌باز","403":"403",geo:"محدودیت منطقه",blocked:"مسدود",badkey:"کلید نامعتبر",down:"قطع",clean:"تمیز",dirty:"کثیف"}[s]||s||"-";}
function gemText(c){
  const g=c.gemini;if(!g)return "";
  const gcc=g.web?.google_cc?` (${g.web.google_cc})`:"";
  const w=gemSubLbl(g.web?.status)+gcc,a=gemSubLbl(g.api?.status),t=g.trust?gemSubLbl(g.trust.status):"";
  const tr=t?` · IP: ${t}`:"";
  if(g.status=="ok")return `Gemini روی <b>${nm(c.cc)}</b> باز و تمیز است (وب${gcc} و API)`;
  if(g.status=="partial")return `Gemini روی <b>${nm(c.cc)}</b> نیمه‌باز/مشکوک است (وب: ${w} · API: ${a}${tr})`;
  return `Gemini روی <b>${nm(c.cc)}</b> مسدود است (وب: ${w} · API: ${a}${tr})`;
}
function resultText(c){
  if(c.status=="ok"){
    if(c.rotate_prev){
      if(c.ip!==c.rotate_prev)return `IP <b>${nm(c.cc)}</b> تغییر کرد: <bdi>${esc(c.rotate_prev)}</bdi> &larr; <bdi>${esc(c.ip)}</bdi> · <bdi>${c.latency} ms</bdi>`;
      return `IP <b>${nm(c.cc)}</b> تغییر نکرد (همچنان <bdi>${esc(c.ip)}</bdi>) — احتمالاً سرور دیگری در دسترس نیست`;
    }
    return `<b>${nm(c.cc)}</b> سالم است — <bdi>${esc(c.ip)}</bdi> · <bdi>${c.latency} ms</bdi>`;
  }
  if(c.status=="mismatch")return `<b>${nm(c.cc)}</b> کار می‌کند ولی از ${flag(c.exit_cc)} ${nm(c.exit_cc)} خارج می‌شود`;
  return `<b>${nm(c.cc)}</b> قطع است${c.error?` — <bdi>${esc(c.error)}</bdi>`:""}`;
}

/* ---------- render ---------- */
function render(){
  if(!S)return;
  const C=S.countries,on=C.filter(c=>c.enabled),ok=C.filter(c=>c.status=="ok"),
        bad=C.filter(c=>["down","failed","mismatch"].includes(c.status));
  const sys=S.system,used=sys.total&&sys.available!=null?sys.total-sys.available:null;
  const pct=used&&sys.total?Math.round(used/sys.total*100):0;
  $("sub").innerHTML=`${on.length} کشور روشن · بررسی خودکار هر <bdi>${dur(S.settings.check_interval)}</bdi>${S.settings.auto_gemini?` · Gemini خودکار هر <bdi>${dur(S.settings.gemini_interval)}</bdi>`:""}`;
  $("stats").innerHTML=
   `<div class="stat"><div class="ic c-acc">${ic("globe")}</div><div><b class="num"><bdi>${on.length} / ${C.length}</bdi></b><span>کشور روشن</span></div></div>
    <div class="stat"><div class="ic c-ok">${ic("shield")}</div><div><b class="num">${ok.length}</b><span>سالم</span></div></div>
    <div class="stat"><div class="ic c-bad">${ic("alert")}</div><div><b class="num">${bad.length}</b><span>مشکل‌دار</span></div></div>
    <div class="stat"><div class="ic c-info">${ic("chip")}</div><div><b class="num"><bdi>${mb(S.psiphon_mem)}</bdi></b><span>رم مصرفی سایفون</span></div></div>
    <div class="stat"><div class="ic c-warn">${ic("server")}</div><div style="flex:1"><b class="num"><bdi>${used==null?"-":(used/1073741824).toFixed(2)} / ${gb(sys.total)}</bdi></b>
      <span>رم سرور · ${pct}%</span><div class="meter"><i style="width:${pct}%"></i></div></div></div>`;
  renderJob();
  const gemOk=C.filter(c=>c.enabled&&c.gemini&&c.gemini.status=="ok");
  const counts={all:C.length,on:on.length,off:C.length-on.length,bad:bad.length,gemini:gemOk.length};
  $("seg").innerHTML=[["all","همه"],["on","روشن"],["gemini","Gemini باز"],["off","خاموش"],["bad","مشکل‌دار"]].map(([k,l])=>
    `<button data-f="${k}" class="${filter==k?"on":""}">${l}<small class="num">${counts[k]}</small></button>`).join("");
  const q=$("q").value.trim().toLowerCase();
  const list=C.filter(c=>{
    if(filter=="on"&&!c.enabled)return false;
    if(filter=="off"&&c.enabled)return false;
    if(filter=="bad"&&!["down","failed","mismatch"].includes(c.status))return false;
    if(filter=="gemini"&&!(c.enabled&&c.gemini&&c.gemini.status=="ok"))return false;
    if(q&&!(c.cc.toLowerCase().includes(q)||nm(c.cc).includes(q)||String(c.port).includes(q)))return false;
    return true;});
  const now=Date.now();
  $("grid").innerHTML=list.map(c=>card(c,now)).join("")||`<div class="empty">موردی پیدا نشد</div>`;
  renderFeed();
}

function card(c,now){
  const b=busy[c.cc];
  const st=c.checking?"checking":c.status;
  const h=hl[c.cc]&&hl[c.cc].until>now?" hl-"+hl[c.cc].kind:"";
  let pill;
  if(b)pill=`<span class="pill s-checking">${ic("loader","spin")}${b}</span>`;
  else if(c.checking){const el=c.checking_since?Math.max(0,S.now-c.checking_since):0;
    pill=`<span class="pill s-checking">${ic("loader","spin")}در حال بررسی… <bdi class="num">${el}s</bdi></span>`;}
  else if(c.rotating&&c.status=="starting")pill=`<span class="pill s-starting">${ic("loader","spin")}در حال تغییر IP…</span>`;
  else pill=`<span class="pill s-${c.status}"><span class="dot"></span>${ST[c.status]||c.status}</span>`;
  const head=`<div class="c-top"><div class="who"><div class="flag">${flag(c.cc)}</div>
      <div><b>${esc(nm(c.cc))}</b><small><bdi>${esc(c.cc)} · 127.0.0.1:${c.port}</bdi></small></div></div>
      <label class="sw" title="${c.enabled?"خاموش کردن":"روشن کردن"}"><input type="checkbox" ${c.enabled?"checked":""} ${b?"disabled":""}
        onchange="toggle('${c.cc}',this.checked)"><span></span></label></div>`;
  if(!c.enabled)return `<div class="card off s-off${h}" id="card-${c.cc}">${head}${pill}
      <div class="offnote">خاموش است و رمی مصرف نمی‌کند · پورت <bdi class="num">${c.port}</bdi> رزرو می‌ماند</div></div>`;
  const exit=c.exit_cc?`<bdi>${flag(c.exit_cc)} ${esc(c.ip)}</bdi>`:"-";
  const g=c.gemini,gBusy=g&&g.checking;
  const gemPart=(lbl,obj)=>{const s=obj&&obj.status;
    const cls=(s=="ok"||s=="clean")?"lat-g":(s=="403"||s=="down"||s=="blocked"||s=="dirty"?"lat-r":"lat-y");
    const tag=(obj&&obj.google_cc)||(obj&&obj.terms_cc)||"";
    const gcc=tag?` <small>(${esc(tag)})</small>`:"";
    const ttl=obj&&obj.detail?` title="${esc(obj.detail)}"`:"";
    return `<span${ttl}>${lbl}: <span class="${cls}">${esc(gemSubLbl(s))}${gcc}</span></span>`;};
  const gemVal=gBusy?`<span style="color:var(--info)">در حال بررسی…</span>`
    :(g&&g.checked_at?`${gemPart("وب",g.web)} · ${gemPart("API",g.api)}${g.trust?` · ${gemPart("IP",g.trust)}`:""}`:`<span style="color:var(--muted)">بررسی‌نشده</span>`);
  return `<div class="card s-${st}${h}" id="card-${c.cc}">${head}${pill}
    <div class="metrics">
      <div class="m wide"><span>IP خروجی</span><b class="num">${exit}</b></div>
      <div class="m"><span>تأخیر</span><b class="num ${latCls(c.latency)}"><bdi>${c.latency!=null?c.latency+" ms":"-"}</bdi></b></div>
      <div class="m"><span>رم</span><b class="num"><bdi>${mb(c.mem)}</bdi></b></div>
      <div class="m"><span>آپتایم</span><b class="num"><bdi>${dur(c.uptime)}</bdi></b></div>
      <div class="m wide gem"><span>Gemini</span><b>${gemVal}</b></div>
    </div>
    ${c.error&&!c.checking&&c.status!="ok"&&c.status!="starting"?`<div class="err">${esc(c.error)}</div>`:""}
    <div class="c-foot"><span class="meta">بررسی: ${ago(c.checked_at)}${c.fails?` · <span style="color:var(--bad)">${c.fails} خطا</span>`:""} · ری‌استارت: <span class="num">${c.restarts}</span></span>
      <div class="acts">
        <button class="btn sm" onclick="check('${c.cc}')" ${c.checking||b?"disabled":""} title="تست سلامت">${ic(c.checking?"loader":"pulse",c.checking?"spin":"")}تست</button>
        <button class="btn sm" onclick="checkGemini('${c.cc}')" ${gBusy||b?"disabled":""} title="بررسی دسترسی وب و API جمینی">${ic(gBusy?"loader":"spark",gBusy?"spin":"")}Gemini</button>
        <button class="btn sm" onclick="rotateIP('${c.cc}')" ${c.checking||c.rotating||b?"disabled":""} title="پاک‌کردن کش سرور و اتصال مجدد برای گرفتن IP جدید">${ic(c.rotating?"loader":"shuffle",c.rotating?"spin":"")}تغییر IP</button>
        <button class="btn sm icon" onclick="restart('${c.cc}')" ${b?"disabled":""} title="ری‌استارت">${ic("refresh")}</button>
        <button class="btn sm icon" onclick="logs('${c.cc}')" title="لاگ">${ic("file")}</button>
      </div></div>
  </div>`;
}

function renderJob(){
  const j=S.job,el=$("job");
  const show=j&&j.total>1&&j.source!="auto"&&(j.running||(j.ended&&S.now-j.ended<8));
  if(!show){el.className="job";return;}
  const pct=Math.round(j.done/j.total*100);
  const by={};S.countries.forEach(c=>by[c.cc]=c);
  const isGem=j.kind=="gemini";
  const chips=j.ccs.map(cc=>{const c=by[cc]||{};let cls="run",icn=ic("loader","spin");
    if(isGem){
      const g=c.gemini;
      if(g&&!g.checking&&g.checked_at&&g.checked_at>=j.started){
        cls=g.status=="ok"?"ok":g.status=="partial"?"warn":"bad";icn=ic(cls=="ok"?"check":cls=="warn"?"alert":"x");}
    }else if(!c.checking&&c.checked_at&&c.checked_at>=j.started){
      cls=c.status=="ok"?"ok":c.status=="mismatch"?"warn":"bad";icn=ic(cls=="ok"?"check":cls=="warn"?"alert":"x");}
    return `<span class="chip ${cls}">${icn}${flag(cc)} ${esc(nm(cc))}</span>`;}).join("");
  el.className="job show"+(j.running?"":" done");
  const title=isGem?(j.running?"در حال بررسی دسترسی Gemini…":"تست Gemini تمام شد")
    :(j.running?"در حال بررسی سلامت کشورها…":"بررسی تمام شد");
  const summary=isGem
    ?`<bdi>${j.done} / ${j.total}</bdi> · ${j.ok} باز${j.partial?` · ${j.partial} نیمه‌باز`:""}${j.blocked?` · ${j.blocked} مسدود`:""}`
    :`<bdi>${j.done} / ${j.total}</bdi> · ${j.ok} سالم${j.mismatch?` · ${j.mismatch} متفاوت`:""}${j.down?` · ${j.down} قطع`:""}`;
  el.innerHTML=`<div class="head"><div class="title">${j.running?ic("loader","spin"):ic("check")}${title}</div>
      <span class="num" style="color:var(--muted)">${summary}</span></div>
    <div class="bar"><i style="width:${pct}%"></i></div><div class="chips">${chips}</div>`;
}

function evView(e){
  const n=e.cc?`<b>${flag(e.cc)} ${esc(nm(e.cc))}</b>`:"";
  switch(e.kind){
    case "check":{
      const tag=e.auto?` <small>(خودکار)</small>`:"";
      if(e.status=="ok")return["c-ok","check",`${n} سالم — <bdi>${esc(e.ip)} · ${e.latency} ms</bdi>${tag}`];
      if(e.status=="mismatch")return["c-warn","alert",`${n} از ${flag(e.exit_cc)} ${esc(nm(e.exit_cc))} خارج می‌شود${tag}`];
      return["c-bad","x",`${n} قطع است${tag}<br><small><bdi>${esc(e.error)}</bdi></small>`];}
    case "checkall_start":return["c-info","pulse",`بررسی سلامت <b>${e.total}</b> کشور شروع شد`];
    case "checkall_done":return[e.down?"c-warn":"c-ok","shield",`بررسی همه تمام شد: ${e.ok} سالم${e.mismatch?`، ${e.mismatch} متفاوت`:""}${e.down?`، ${e.down} قطع`:""}`];
    case "gemini":{
      const tag=e.auto?` <small>(خودکار)</small>`:"";
      const w=gemSubLbl(e.web),a=gemSubLbl(e.api),t=e.trust?` · IP: ${gemSubLbl(e.trust)}`:"";
      if(e.status=="ok")return["c-ok","spark",`Gemini روی ${n} باز و تمیز است (وب و API)${tag}`];
      if(e.status=="partial")return["c-warn","spark",`Gemini روی ${n} نیمه‌باز/مشکوک است (وب: ${w} · API: ${a}${t})${tag}`];
      return["c-bad","spark",`Gemini روی ${n} مسدود است (وب: ${w} · API: ${a}${t})${tag}`];}
    case "gem_rotate":return["c-info","shuffle",`تغییر خودکار IP ${n} برای رفع محدودیت Gemini <small>(تلاش <bdi>${e.attempt}/${e.max}</bdi>)</small>`];
    case "gem_rotate_giveup":return["c-bad","alert",`تغییر خودکار IP ${n} بعد از ${e.tries} بار تلاش ناموفق متوقف شد (۱ ساعت استراحت)`];
    case "gemall_start":return["c-info","spark",`بررسی دسترسی Gemini برای <b>${e.total}</b> کشور شروع شد`];
    case "gemall_done":return[e.blocked?"c-warn":"c-ok","spark",`تست Gemini تمام شد: ${e.ok} باز${e.partial?`، ${e.partial} نیمه‌باز`:""}${e.blocked?`، ${e.blocked} مسدود`:""}`];
    case "toggle":return[e.on?"c-ok":"c-acc","power",`${n} ${e.on?"روشن شد":"خاموش شد"}`];
    case "restart":return["c-info","refresh",`${n} ری‌استارت شد`];
    case "rotate":return["c-info","shuffle",`تلاش برای تغییر IP ${n}${e.old_ip?` <small>(از <bdi>${esc(e.old_ip)}</bdi>)</small>`:""}`];
    case "rotate_result":{
      if(e.status=="ok"&&e.old_ip){
        if(e.ip!=e.old_ip)return["c-ok","shuffle",`IP ${n} تغییر کرد: <bdi>${esc(e.old_ip)}</bdi> &larr; <bdi>${esc(e.ip)}</bdi>`];
        return["c-warn","shuffle",`IP ${n} تغییر نکرد (همچنان <bdi>${esc(e.ip)}</bdi>)`];
      }
      if(e.status=="mismatch")return["c-warn","alert",`${n} از ${flag(e.exit_cc)} ${esc(nm(e.exit_cc))} خارج می‌شود (<bdi>${esc(e.ip)}</bdi>)`];
      return["c-ok","shuffle",`${n} متصل شد — <bdi>${esc(e.ip)} · ${e.latency} ms</bdi>`];}
    case "heal":return["c-warn","wrench",`${n} بعد از ${e.fails} خطای پشت‌سرهم خودکار ری‌استارت شد`];
    case "bulk":return["c-acc","power",`همه‌ی کشورها ${e.action=="enable"?"روشن":"خاموش"} شدند`];
    case "settings":return["c-acc","gear",`تنظیمات ذخیره شد${e.user?" · نام کاربری":""}${e.pw?" · رمز":""}${e.path?" · مسیر":""}`];
  }
  return["c-acc","pulse",esc(e.kind)];
}
function renderFeed(){
  $("feed").innerHTML=S.events.length?S.events.map(e=>{const[cls,icn,html]=evView(e);
    return `<div class="ev"><div class="ic ${cls}">${ic(icn)}</div><div class="txt"><div>${html}</div><small>${ago(e.t)}</small></div></div>`;}).join("")
    :`<div class="empty">هنوز فعالیتی ثبت نشده.<br>روی «تست همه» بزنید.</div>`;
}

$("seg").onclick=e=>{const b=e.target.closest("button");if(!b)return;filter=b.dataset.f;render();};

/* ---------- actions ---------- */
async function toggle(cc,on){
  busy[cc]=on?"در حال روشن کردن…":"در حال خاموش کردن…";render();
  try{
    await api("toggle",{cc,enabled:on});
    toast(on?`<b>${nm(cc)}</b> روشن شد — اتصال ۳۰ تا ۹۰ ثانیه طول می‌کشد و بعد خودکار تست می‌شود`:`<b>${nm(cc)}</b> خاموش شد و رمش آزاد شد`,on?"ok":"info",on?6000:3500);
    if(on)watch.set(cc,Date.now()+180000);
  }catch(e){toast("خطا: "+esc(e.message),"bad");}
  delete busy[cc];load();
}
async function bulk(a){
  if(!confirm(a=="enable"?"همه‌ی کشورها روشن شوند؟":"همه‌ی کشورها خاموش شوند؟"))return;
  try{await api("bulk",{action:a});toast(a=="enable"?"در حال روشن کردن همه…":"در حال خاموش کردن همه…","info");}catch(e){toast("خطا: "+esc(e.message),"bad");}
  setTimeout(load,2500);
}
async function check(cc){
  try{const r=await api("check",{cc});
    if(r.queued){watch.set(cc,Date.now()+180000);toast(`تست <b>${nm(cc)}</b> شروع شد…`,"info",2500);}
    else toast(`<b>${nm(cc)}</b> در حال تست است`,"info");
    load();
  }catch(e){toast("خطا: "+esc(e.message),"bad");}
}
async function checkAll(){
  const b=$("btnCheckAll");b.disabled=true;
  try{const r=await api("check",{});
    if(r.queued){S&&S.countries.forEach(c=>c.enabled&&watch.set(c.cc,Date.now()+180000));toast(`تست <b>${r.queued}</b> کشور شروع شد…`,"info",2500);}
    else toast("کشور روشنی برای تست نیست یا همه در حال تست‌اند","warn");
    await load();
  }catch(e){toast("خطا: "+esc(e.message),"bad");}
  b.disabled=false;
}
async function checkGemini(cc){
  try{const r=await api("gemini",{cc});
    if(r.queued){gemWatch.set(cc,Date.now()+120000);toast(`بررسی Gemini برای <b>${nm(cc)}</b> شروع شد…`,"info",2500);}
    else toast(`تست Gemini برای <b>${nm(cc)}</b> در حال انجام است`,"info");
    load();
  }catch(e){toast("خطا: "+esc(e.message),"bad");}
}
async function checkGeminiAll(){
  const b=$("btnGemAll");b.disabled=true;
  try{const r=await api("gemini",{});
    if(r.queued){S&&S.countries.forEach(c=>c.enabled&&gemWatch.set(c.cc,Date.now()+120000));toast(`بررسی Gemini برای <b>${r.queued}</b> کشور شروع شد…`,"info",2500);}
    else toast("کشور روشنی برای تست نیست یا همه در حال بررسی‌اند","warn");
    await load();
  }catch(e){toast("خطا: "+esc(e.message),"bad");}
  b.disabled=false;
}
async function restart(cc){
  if(!confirm(`سرویس ${nm(cc)} ری‌استارت شود؟`))return;
  busy[cc]="در حال ری‌استارت…";render();
  try{await api("restart",{cc});toast(`<b>${nm(cc)}</b> ری‌استارت شد — حدود ۴۵ ثانیه بعد خودکار تست می‌شود`,"ok",5000);watch.set(cc,Date.now()+180000);}
  catch(e){toast("خطا: "+esc(e.message),"bad");}
  delete busy[cc];load();
}
async function rotateIP(cc){
  busy[cc]="در حال تغییر IP…";render();
  try{
    await api("rotate",{cc});
    watch.set(cc,Date.now()+180000);
    toast(`درخواست تغییر IP برای <b>${nm(cc)}</b> ارسال شد — حدود ۴۵ تا ۹۰ ثانیه بعد تست می‌شود`,"info",5500);
  }catch(e){toast("خطا: "+esc(e.message),"bad");}
  delete busy[cc];load();
}
let logCC=null;
async function logs(cc){
  logCC=cc||logCC;
  $("logTitle").innerHTML=ic("file")+" لاگ "+esc(nm(logCC));$("logTxt").textContent="در حال دریافت…";$("m-log").classList.add("open");
  try{const j=await api("logs?cc="+logCC);$("logTxt").textContent=j.log||"(خالی)";
    const p=$("logTxt");p.scrollTop=p.scrollHeight;}catch(e){$("logTxt").textContent=e.message;}
}
async function showOutbounds(){
  $("m-out").classList.add("open");
  try{const j=await api("outbounds?enabled="+($("onlyEn").checked?1:0)+"&gemini="+($("onlyGem").checked?1:0));$("outTxt").value=JSON.stringify(j,null,2);}
  catch(e){$("outTxt").value=e.message;}
}
async function copyOut(){
  const t=$("outTxt");
  try{await navigator.clipboard.writeText(t.value);}catch(e){t.select();document.execCommand("copy");}
  toast("JSON کپی شد","ok");
}
function pathPreview(){$("pathPrev").textContent=location.origin+"/"+$("sPath").value.trim().replace(/^\/+|\/+$/g,"")+"/";}
let clrGem=false;
function clearGemKey(){clrGem=true;$("sGemKey").value="";$("sGemKey").placeholder="کلید هنگام ذخیره حذف می‌شود";$("btnClrGem").style.display="none";}
function openSettings(){
  const s=S.settings;$("sInt").value=s.check_interval;$("sHeal").checked=s.autoheal;
  $("sAutoGem").checked=!!s.auto_gemini;$("sGemInt").value=s.gemini_interval||1800;$("sAutoGemRot").checked=!!s.auto_gemini_rotate;
  $("sUser").value=s.username;$("sPath").value=s.base_path;$("sPw").value="";$("sCur").value="";$("sErr").textContent="";
  clrGem=false;$("sGemKey").value="";
  $("sGemKey").placeholder=s.has_gemini_key?"کلید ذخیره شده است (برای تغییر وارد کنید)":"AIza...";
  $("btnClrGem").style.display=s.has_gemini_key?"inline-flex":"none";
  pathPreview();$("m-set").classList.add("open");
}
async function saveSettings(){
  const b={check_interval:+$("sInt").value,autoheal:$("sHeal").checked,
           auto_gemini:$("sAutoGem").checked,gemini_interval:+$("sGemInt").value,
           auto_gemini_rotate:$("sAutoGemRot").checked,
           username:$("sUser").value.trim(),
           base_path:$("sPath").value.trim().replace(/^\/+|\/+$/g,""),current_password:$("sCur").value};
  if($("sPw").value)b.new_password=$("sPw").value;
  const gk=$("sGemKey").value.trim();
  if(gk)b.gemini_api_key=gk;else if(clrGem)b.gemini_api_key="__CLEAR__";
  const btn=$("btnSave");btn.disabled=true;$("sErr").textContent="";
  try{
    const r=await api("settings",b);
    if(r.base_path!==S.settings.base_path){
      toast("مسیر پنل عوض شد، در حال انتقال به آدرس جدید…","ok");
      setTimeout(()=>location.href="/"+r.base_path+"/",1200);return;
    }
    toast("تنظیمات ذخیره شد","ok");closeM();load();
  }catch(e){$("sErr").textContent=e.message;}
  btn.disabled=false;
}
function closeM(){document.querySelectorAll(".modal.open").forEach(m=>m.classList.remove("open"));}
document.querySelectorAll(".modal").forEach(m=>m.addEventListener("mousedown",e=>{if(e.target==m)closeM();}));
document.addEventListener("keydown",e=>{if(e.key=="Escape")closeM();});
document.addEventListener("visibilitychange",()=>{if(!document.hidden&&S)load();});

/* ---------- static bits ---------- */
$("brandLogo").innerHTML=ic("globe");$("loginLogo").innerHTML=ic("globe");
$("btnCheckAll").innerHTML=ic("pulse")+'<span class="l">تست همه</span>';
$("btnGemAll").innerHTML=ic("spark")+'<span class="l">تست Gemini</span>';
$("btnOut").innerHTML=ic("code")+'<span class="l">Outbounds</span>';
$("btnSet").innerHTML=ic("gear")+'<span class="l">تنظیمات</span>';
$("btnOutLog").innerHTML=ic("logout");
$("btnAllOn").innerHTML=ic("power")+"روشن کردن همه";$("btnAllOff").innerHTML=ic("power")+"خاموش کردن همه";
$("searchBox").insertAdjacentHTML("afterbegin",ic("search"));
$("feedTitle").innerHTML=ic("list")+"فعالیت‌ها";
$("outTitle").innerHTML=ic("code")+"Outbounds برای x-ui / 3x-ui";
$("setTitle").innerHTML=ic("gear")+"تنظیمات";
$("secHealth").innerHTML=ic("pulse")+"بررسی سلامت";$("secGem").innerHTML=ic("spark")+"بررسی خودکار Gemini";$("secAcc").innerHTML=ic("user")+"حساب و آدرس پنل";
$("btnCopy").innerHTML=ic("copy")+"کپی";$("logRefresh").innerHTML=ic("refresh")+"تازه‌سازی";$("logRefresh").onclick=()=>logs();
["x1","x2","x3"].forEach(id=>$(id).innerHTML=ic("x"));
applyTheme(getTheme());
load();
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
