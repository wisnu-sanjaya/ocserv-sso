"""VPN Admin: GUI kecil untuk split tunnel, setelan ocserv, user (Keycloak) dan sesi VPN."""
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import shlex
import threading
import time
from functools import wraps

import requests
from kcsetup import user_body
import export as xport
from werkzeug.middleware.proxy_fix import ProxyFix
from flask.sessions import SecureCookieSessionInterface
from werkzeug.security import check_password_hash, generate_password_hash
from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template, request,
                   send_file, session, url_for)

DATA_DIR = os.environ.get("DATA_DIR", "/data")
CFG_DIR = os.environ.get("OCSERV_CONFIG_DIR", "/ocserv-config")
STATE_FILE = os.path.join(DATA_DIR, "state.json")
SETUP_FILE = os.path.join(DATA_DIR, "setup.json")
GUI_ENV = os.path.join(CFG_DIR, "gui.env")
OCSERV = os.environ.get("OCSERV_CONTAINER", "ocserv-saml")
SETUP_TOKEN = os.environ.get("SETUP_TOKEN", "")
KC_URL = os.environ.get("KC_INTERNAL_URL", "http://keycloak:8080").rstrip("/")
KC_REALM = os.environ.get("KC_REALM", "vpn")
KC_ADMIN_USER = os.environ.get("KC_ADMIN_USER", "admin")
KC_ADMIN_PASSWORD = os.environ.get("KC_ADMIN_PASSWORD", "")
HOST_DIR = os.environ.get("HOST_DIR", "").rstrip("/")
BUILD_DIR = os.environ.get("OCSERV_BUILD_DIR", "/ocserv-build")
IMAGE = "ocserv-saml:local"
APP_VERSION = "2.17.4"


def _read(path, default=""):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return default


APP_BUILD = _read(os.path.join(os.path.dirname(os.path.abspath(__file__)), "BUILD_TIME"), "tidak diketahui")
_OC = {"t": 0, "v": None}


def ocserv_info():
    """Waktu build image ocserv dan apakah container memakai image itu (di-cache 20 detik)."""
    if time.time() - _OC["t"] < 20:
        return _OC["v"]
    v = None
    try:
        cl = docker_client()
        img = cl.images.get(IMAGE)
        try:
            same = cl.containers.get(OCSERV).image.id == img.id
        except Exception:  # noqa: BLE001
            same = None
        v = {"built": str(img.attrs.get("Created", ""))[:16].replace("T", " ") + " UTC", "same": same}
    except Exception:  # noqa: BLE001
        v = None
    _OC.update(t=time.time(), v=v)
    return v
NPM_LE = os.environ.get("NPM_LE_DIR_IN", "/npm-letsencrypt")
NPM_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

app = Flask(__name__)
app.jinja_env.globals["nm"] = lambda e: load_names().get((e or "").lower(), "")
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)


class _Iface(SecureCookieSessionInterface):
    """Cookie 'Secure' hanya kalau diakses lewat HTTPS (NPM), supaya wizard juga jalan lewat http://IP:8444."""
    def get_cookie_secure(self, app):  # noqa: ARG002
        return request.is_secure


app.session_interface = _Iface()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  PERMANENT_SESSION_LIFETIME=8 * 3600)

DEFAULT_STATE = {
    "mode": "full", "routes": [], "dns": "1.1.1.1", "default_domain": "",
    "split_dns": "", "clientnet": "192.168.248.0", "clientnetmask": "255.255.255.0",
    "dirty": False, "applied": None, "cookie_timeout": 300, "no_routes": [],
}

# ---------- state ----------
def load_state():
    try:
        with open(STATE_FILE) as f:
            st = json.load(f)
    except (FileNotFoundError, ValueError):
        st = {}
    out = dict(DEFAULT_STATE)
    out.update({k: v for k, v in st.items() if k in DEFAULT_STATE})
    return out


def atomic_write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def save_state(st):
    atomic_write(STATE_FILE, json.dumps(st, indent=2))


def parse_route(cidr):
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    if net.version != 4:
        raise ValueError("Hanya IPv4")
    if net.prefixlen == 0:
        raise ValueError("0.0.0.0/0 itu Full Tunnel, pilih mode Full Tunnel")
    return {"cidr": str(net), "mask": f"{net.network_address}/{net.netmask}"}


def valid_dns(text):
    items = [x.strip() for x in text.split(",") if x.strip()]
    for x in items:
        ipaddress.ip_address(x)
    return ",".join(items)


DOMAIN_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def valid_domains(text):
    items = [x.strip() for x in text.split(",") if x.strip()]
    for x in items:
        if not DOMAIN_RE.match(x):
            raise ValueError(f"Domain tidak valid: {x}")
    return ",".join(items)


def render_env(st):
    routes = "default"
    if st["mode"] == "split" and st["routes"]:
        routes = ",".join(r["mask"] for r in st["routes"])
    items = {
        "TUNNEL_ROUTES": routes, "DNS_SERVERS": st["dns"], "CLIENTNET": st["clientnet"],
        "CLIENTNETMASK": st["clientnetmask"], "DEFAULT_DOMAIN": st["default_domain"],
        "SPLIT_DNS_DOMAINS": st["split_dns"], "COOKIE_TIMEOUT": 300 if st.get("cookie_timeout") is None else int(st["cookie_timeout"]),
        "NO_ROUTES": ",".join(r["mask"] for r in st.get("no_routes", [])),
    }
    return "# Dibuat otomatis oleh vpn-admin. Jangan edit manual.\n" + "".join(
        f"{k}={shlex.quote(str(v))}\n" for k, v in items.items() if str(v) != "")


# ---------- setup store ----------
def load_setup():
    try:
        with open(SETUP_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}


def save_setup(d):
    atomic_write(SETUP_FILE, json.dumps(d, indent=2))


# ---------- docker ----------
def docker_client():
    import docker
    return docker.from_env()


def ensure_sp_keys(host):
    """Kunci RSA khusus untuk SAML (lasso hanya mendukung RSA). Terpisah dari sertifikat TLS
    supaya sertifikat NPM/Let's Encrypt berkunci ECDSA tetap bisa dipakai."""
    cdir = os.path.join(CFG_DIR, "certs")
    c, k = os.path.join(cdir, "sp-cert.pem"), os.path.join(cdir, "sp-key.pem")
    if os.path.exists(c) and os.path.exists(k):
        return
    pc, pk = make_selfsigned(host)
    atomic_write(c, pc, 0o644)
    atomic_write(k, pk, 0o600)


def ensure_ocserv():
    """Buat ulang container ocserv dari setelan wizard (config tetap di folder ocserv-config)."""
    import docker
    su, st = load_setup(), load_state()
    ensure_sp_keys(su["vpn_host"])
    if not HOST_DIR:
        raise RuntimeError("HOST_DIR kosong (diisi install.sh di .env)")
    atomic_write(GUI_ENV, render_env(st), 0o644)
    try:
        sync_acl()
    except Exception as e:  # noqa: BLE001
        print("acl:", e, flush=True)
    port = int(su.get("vpn_port", 10433))
    cl = docker_client()
    try:
        old = cl.containers.get(OCSERV)
        old.remove(force=True)
    except docker.errors.NotFound:
        pass
    cl.containers.run(
        IMAGE, name=OCSERV, detach=True, restart_policy={"Name": "unless-stopped"},
        cap_add=["NET_ADMIN"], devices=["/dev/net/tun:/dev/net/tun:rwm"],
        environment={"HOSTNAME": su["vpn_host"], "LISTEN_PORT": str(port)},
        ports={f"{port}/tcp": port, f"{port}/udp": port},
        volumes={f"{HOST_DIR}/ocserv-config": {"bind": "/config", "mode": "rw"}})
    st["applied"] = {"mode": st["mode"], "routes": [r["cidr"] for r in st["routes"]]}   # yang kini berjalan di ocserv
    save_state(st)
    try:
        bl_apply()
    except Exception as e:  # noqa: BLE001
        print("blacklist:", e, flush=True)   # diterapkan ulang oleh _watch_loop


def apply_config():
    ensure_ocserv()
    st = load_state()
    st["dirty"] = False
    save_state(st)


def save_apply(st, what="Tersimpan"):
    """Simpan state lalu terapkan otomatis (ocserv dibuat ulang). Jika setup belum selesai, hanya simpan."""
    st["dirty"] = True
    save_state(st)
    if not load_setup().get("done"):
        flash(f"{what}. Akan diterapkan saat setup selesai.", "ok")
        return False
    try:
        apply_config()
        flash(f"{what} dan diterapkan: ocserv di-restart, user yang sedang konek terhubung ulang otomatis.", "ok")
        return True
    except Exception as e:  # noqa: BLE001
        flash(f"{what}, tetapi gagal menerapkan: {str(e)[:200]}. Coba tombol Terapkan.", "err")
        return False


def occtl(*args):
    res = docker_client().containers.get(OCSERV).exec_run(["occtl", *args])
    return res.exit_code, res.output.decode(errors="replace")


# ---------- keycloak admin api (service account) ----------
_tok = {"v": None, "exp": 0}


def kc_token():
    if _tok["v"] and time.time() < _tok["exp"] - 20:
        return _tok["v"]
    r = requests.post(f"{KC_URL}/realms/{KC_REALM}/protocol/openid-connect/token", timeout=10,
                      data={"grant_type": "client_credentials", "client_id": "vpn-admin-api",
                            "client_secret": load_setup().get("api_secret", "")})
    r.raise_for_status()
    j = r.json()
    _tok.update(v=j["access_token"], exp=time.time() + j.get("expires_in", 60))
    return _tok["v"]


def kc(method, path, **kw):
    r = requests.request(method, f"{KC_URL}/admin/realms/{KC_REALM}{path}", timeout=10,
                         headers={"Authorization": f"Bearer {kc_token()}"}, **kw)
    r.raise_for_status()
    return r


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# ---------- auth / csrf ----------
FAILS = {}


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if not session.get("admin"):
            return redirect(url_for("login"))
        return f(*a, **k)
    return w


ADMINS_FILE = os.path.join(DATA_DIR, "admins.json")
AUDIT_FILE = os.path.join(DATA_DIR, "audit.json")
USER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
VIEWER_OK = {"sessions", "logs", "logs_top", "logout", "healthz", "static", "login", "akun", "index", "favicon"}


def admin_only(f):
    @wraps(f)
    def w(*a, **k):
        if session.get("role") != "admin":
            abort(403, "Khusus admin")
        return f(*a, **k)
    return w


def load_admins():
    d = jload(ADMINS_FILE, {})
    return d if isinstance(d, dict) else {}


def check_login(username, password):
    """Kembalikan (nama, peran) bila cocok. Akun "admin" memakai password dari Setup."""
    username = (username or "").strip().lower()
    if not username:
        return None
    if username == "admin":
        h = load_setup().get("admin_hash")
        return ("admin", "admin") if h and check_password_hash(h, password) else None
    a = load_admins().get(username)
    if a and check_password_hash(a.get("hash", ""), password):
        return username, a.get("role", "viewer")
    return None


def audit(action, target=""):
    with DATA_LOCK:
        log = jload(AUDIT_FILE, [])
        if not isinstance(log, list):
            log = []
        log.append({"ts": int(time.time()), "user": session.get("admin", "?"), "act": action, "target": str(target)[:80]})
        jsave(AUDIT_FILE, log[-300:])


@app.before_request
def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not hmac.compare_digest(sent, session["csrf"]):
            abort(400, "CSRF token salah")


@app.context_processor
def inject():
    return {"csrf_token": session.get("csrf", ""), "prefs": load_prefs(),
            "role": session.get("role", "admin"), "me": session.get("admin", ""),
            "ver": {"app": APP_VERSION, "build": APP_BUILD.replace("T", " ").replace("Z", " UTC")[:23],
                    "oc": ocserv_info() if session.get("admin") else None}}


OPEN = {"setup", "login", "healthz", "static", "favicon"}


@app.before_request
def need_setup():
    if request.endpoint in OPEN or request.endpoint is None:
        return None
    if not load_setup().get("admin_hash"):
        return redirect(url_for("setup"))
    return None


@app.before_request
def role_gate():
    if session.get("admin") and session.get("role") == "viewer":
        ep = request.endpoint or ""
        if ep not in VIEWER_OK or (request.method == "POST" and ep not in ("logout", "akun", "login")):
            if request.method == "POST":
                abort(403, "Akun viewer hanya bisa melihat")
            return redirect(url_for("sessions"))
    return None


AUDIT_SKIP = {"login", "logout", "setup", "setup_start", "healthz", "static"}


@app.after_request
def audit_post(resp):
    try:
        if (request.method == "POST" and session.get("admin") and request.endpoint not in AUDIT_SKIP
                and resp.status_code in (200, 302)):
            f = request.form
            tgt = next((f.get(k) for k in ("email", "username", "name", "ip", "cidr", "port", "id") if f.get(k)), "")
            audit(f"{request.endpoint}:{f.get('action') or '-'}", tgt)
    except Exception as e:  # noqa: BLE001
        print("audit:", e, flush=True)
    return resp


@app.route("/setup", methods=["GET", "POST"])
def setup():
    su = load_setup()
    if su.get("admin_hash"):
        return redirect(url_for("login") if not session.get("admin") else url_for("index"))
    if request.method == "POST":
        pw = request.form.get("password", "")
        if not SETUP_TOKEN or not hmac.compare_digest(request.form.get("token", "").strip(), SETUP_TOKEN):
            flash("Token setup salah. Lihat output install.sh atau SETUP_TOKEN di .env.", "err")
        elif len(pw) < 8:
            flash("Password minimal 8 karakter.", "err")
        elif pw != request.form.get("password2", ""):
            flash("Konfirmasi password tidak sama.", "err")
        else:
            su["admin_hash"] = generate_password_hash(pw)
            save_setup(su)
            session.clear()
            session["admin"], session["role"] = "admin", "admin"
            session.permanent = True
            return redirect(url_for("setup_config"))
    return render_template("setup_token.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    h = load_setup().get("admin_hash")
    if not h:
        return redirect(url_for("setup"))
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()
    now = time.time()
    FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < 300]
    if request.method == "POST":
        if len(FAILS[ip]) >= 5:
            flash("Terlalu banyak percobaan, coba lagi 5 menit.", "err")
        elif not request.form.get("username", "").strip():
            flash("Username wajib diisi.", "err")
        else:
            who = check_login(request.form.get("username", ""), request.form.get("password", ""))
            if who:
                session.clear()
                session["admin"], session["role"] = who
                session.permanent = True
                audit("login")
                return redirect(url_for("index"))
            FAILS[ip].append(now)
            flash("Username atau password salah.", "err")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    if not load_setup().get("done"):
        return redirect(url_for("setup_config"))
    return redirect(url_for("sessions" if session.get("role") == "viewer" else "routes"))


# ---------- split tunnel & setelan ----------
@app.route("/routes", methods=["GET", "POST"])
@login_required
def routes():
    st = load_state()
    sync_after = False
    if request.method == "POST":
        act = request.form.get("action")
        try:
            if act == "add":
                r = parse_route(request.form.get("cidr", ""))
                r["note"] = request.form.get("note", "").strip()[:80]
                if any(x["cidr"] == r["cidr"] for x in st["routes"]):
                    raise ValueError("Route sudah ada")
                st["routes"].append(r)
                st["dirty"] = True
            elif act == "delete":
                st["routes"] = [x for x in st["routes"] if x["cidr"] != request.form.get("cidr")]
                st["dirty"] = True
                sync_after = True
            elif act in ("addex", "addexhost"):
                if act == "addexhost":
                    import socket
                    host = load_setup().get("vpn_host", "")
                    try:
                        cidr = socket.gethostbyname(host)
                    except OSError:
                        raise ValueError(f"Host VPN {host} tidak bisa di-resolve")
                else:
                    cidr = request.form.get("cidr", "")
                r = parse_route(cidr)
                r["note"] = request.form.get("note", "").strip()[:80] or ("IP publik server VPN" if act == "addexhost" else "")
                if any(x["cidr"] == r["cidr"] for x in st["no_routes"]):
                    raise ValueError("Sudah ada di daftar kecuali")
                st["no_routes"].append(r)
                st["dirty"] = True
            elif act == "delex":
                st["no_routes"] = [x for x in st["no_routes"] if x["cidr"] != request.form.get("cidr")]
                st["dirty"] = True
            elif act == "mode":
                m = request.form.get("mode")
                if m not in ("full", "split"):
                    raise ValueError("Mode tidak valid")
                st["mode"] = m
                st["dirty"] = True
            elif act == "apply":
                apply_config()
                flash("Diterapkan. ocserv di-restart, user yang aktif perlu konek ulang.", "ok")
                return redirect(url_for("routes"))
            save_state(st)
            if sync_after:
                sync_acl()
            save_apply(st, "Tersimpan")
        except Exception as e:  # noqa: BLE001
            flash(str(e), "err")
        return redirect(url_for("routes"))
    if st.get("applied") is None and not st["dirty"]:      # instalasi lama: anggap setelan sekarang sedang berjalan
        st["applied"] = {"mode": st["mode"], "routes": [r["cidr"] for r in st["routes"]]}
        save_state(st)
    ap = st.get("applied")
    active = None
    if ap:
        split = ap["mode"] == "split" and bool(ap["routes"])
        active = {"split": split, "routes": ap["routes"], "empty_split": ap["mode"] == "split" and not ap["routes"]}
    return render_template("routes.html", st=st, active=active)


@app.route("/prefs", methods=["POST"])
@login_required
def prefs():
    tz, df = request.form.get("tz"), request.form.get("datefmt")
    if tz not in TZONES or df not in DATEFMTS or request.form.get("h24") not in ("1", "0"):
        abort(400)
    with DATA_LOCK:
        jsave(PREFS_FILE, {"tz": tz, "datefmt": df, "h24": request.form.get("h24") == "1"})
    flash("Zona waktu dan format tanggal tersimpan.", "ok")
    return redirect(url_for("settings"))


def kc_admin():
    from kcsetup import KC
    k = KC(KC_URL, KC_ADMIN_USER, KC_ADMIN_PASSWORD, KC_REALM)
    k.login()
    return k


@app.route("/otp", methods=["POST"])
@login_required
def otp_toggle():
    on = request.form.get("otp") == "1"
    try:
        kc_admin().set_otp(on)
        flash("OTP Authenticator saat konek: " + ("aktif. User diminta kode OTP setiap login Google atau Microsoft; yang belum punya OTP diminta mendaftar dulu." if on else "mati."), "ok")
    except Exception as e:  # noqa: BLE001
        flash(f"Gagal mengubah OTP: {str(e)[:200]}", "err")
    return redirect(url_for("users"))


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    st = load_state()
    if request.method == "POST":
        try:
            st["dns"] = valid_dns(request.form.get("dns", ""))
            st["default_domain"] = valid_domains(request.form.get("default_domain", ""))
            st["split_dns"] = valid_domains(request.form.get("split_dns", ""))
            net = ipaddress.ip_network(
                f"{request.form.get('clientnet','').strip()}/{request.form.get('clientnetmask','').strip()}",
                strict=True)
            st["clientnet"], st["clientnetmask"] = str(net.network_address), str(net.netmask)
            ct = int(request.form.get("cookie_timeout", "300"))
            if ct != 0 and not 60 <= ct <= 86400:
                raise ValueError("Auto-login ulang: isi 0 (nonaktif) atau 60 sampai 86400 detik")
            st["cookie_timeout"] = ct
            save_apply(st, "Pengaturan tersimpan")
        except Exception as e:  # noqa: BLE001
            flash(str(e), "err")
        return redirect(url_for("settings"))
    return render_template("settings.html", st=st, tzones=TZONES, datefmts=DATEFMTS, su=load_setup(), ocs=ocserv_state())


# ---------- metode login (Google, Microsoft Entra ID, LDAP) ----------
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
LDAP_URL_RE = re.compile(r"^ldaps?://[A-Za-z0-9.\-]+(:\d{1,5})?$")


def ldap_build_filter(ctype, group, nested, extra):
    """Filter user LDAP dari DN group (memberOf) dan filter tambahan. Karakter khusus di DN di-escape (RFC 4515)."""
    parts = []
    if group:
        g = group.replace("\\", "\\5c").replace("(", "\\28").replace(")", "\\29").replace("*", "\\2a")
        parts.append(f"(memberOf:1.2.840.113556.1.4.1941:={g})" if ctype == "ad" and nested else f"(memberOf={g})")
    if extra:
        parts.append(extra)
    if not parts:
        return ""
    return parts[0] if len(parts) == 1 else "(&" + "".join(parts) + ")"


def _login_change(fn):
    """Jalankan perubahan di Keycloak lalu sesuaikan halaman login. Mengembalikan teks hasil."""
    if not load_setup().get("done"):
        raise ValueError("Selesaikan setup awal dulu.")
    k = kc_admin()
    msg = fn(k)
    return f"{msg}. Tampilan login: {k.sync_login_mode()}."


def _lm_back():
    return redirect(url_for("login_method", kind=(request.endpoint or "lm_google")[3:]))


@app.route("/setup/login/<kind>")
@login_required
def login_method(kind):
    if kind not in ("google", "azure", "ldap"):
        return redirect(url_for("login_method", kind="google"))
    su = load_setup()
    if not su.get("done"):
        return redirect(url_for("setup_config"))
    return render_template("login_method.html", su=su, kind=kind)


def _flash_login(fn):
    try:
        flash(_login_change(fn), "ok")
    except requests.HTTPError as e:
        flash(f"Keycloak menolak ({e.response.status_code}): {e.response.text[:150]}", "err")
    except Exception as e:  # noqa: BLE001
        flash(str(e)[:300], "err")
    return _lm_back()


@app.route("/login-methods/google", methods=["POST"])
@login_required
def lm_google():
    su = load_setup()
    if request.form.get("action") == "remove":
        def f(k):
            k.delete_idp("google")
            cur = load_setup()
            cur.pop("google_id", None)
            cur.pop("google_secret", None)
            save_setup(cur)
            return "Login Google dihapus"
        return _flash_login(f)
    gid = request.form.get("google_id", "").strip()
    gsec = request.form.get("google_secret", "").strip() or su.get("google_secret", "")
    if not gid or not gsec:
        flash("Google: Client ID dan Secret wajib diisi.", "err")
        return _lm_back()

    def f(k):
        m = k.ensure_google(gid, gsec)
        cur = load_setup()
        cur.update(google_id=gid, google_secret=gsec)
        save_setup(cur)
        return m
    return _flash_login(f)


@app.route("/login-methods/azure", methods=["POST"])
@login_required
def lm_azure():
    su = load_setup()
    if request.form.get("action") == "remove":
        def f(k):
            k.delete_idp("azure")
            cur = load_setup()
            for key in ("azure_tenant", "azure_id", "azure_secret", "azure_group"):
                cur.pop(key, None)
            save_setup(cur)
            return "Login Microsoft dihapus"
        return _flash_login(f)
    tenant = request.form.get("azure_tenant", "").strip()
    cid = request.form.get("azure_id", "").strip()
    sec = request.form.get("azure_secret", "").strip() or su.get("azure_secret", "")
    grp = request.form.get("azure_group", "").strip()
    if grp and not GUID_RE.match(grp):
        flash("Group Azure harus berupa Object ID (GUID) atau dikosongkan.", "err")
        return _lm_back()
    if not GUID_RE.match(tenant) or not GUID_RE.match(cid):
        flash("Microsoft: Tenant ID dan Client ID harus berupa GUID (contoh 11111111-2222-3333-4444-555555555555).", "err")
        return _lm_back()
    if not sec:
        flash("Microsoft: Client secret wajib diisi.", "err")
        return _lm_back()

    def f(k):
        m = k.ensure_azure(tenant, cid, sec)
        cur = load_setup()
        cur.update(azure_tenant=tenant, azure_id=cid, azure_secret=sec, azure_group=grp)
        save_setup(cur)
        _bg_sync_quiet()
        return m
    return _flash_login(f)


@app.route("/login-methods/ldap", methods=["POST"])
@login_required
def lm_ldap():
    su = load_setup()
    act = request.form.get("action", "save")
    if act == "remove":
        def f(k):
            k.delete_ldap()
            cur = load_setup()
            for key in ("ldap_type", "ldap_url", "ldap_bind_dn", "ldap_bind_pw", "ldap_users_dn", "ldap_filter", "ldap_group", "ldap_nested"):
                cur.pop(key, None)
            save_setup(cur)
            return "LDAP dihapus (user hasil impor tetap ada di daftar User)"
        return _flash_login(f)
    if act == "sync":
        try:
            if not su.get("ldap_url"):
                raise ValueError("Simpan pengaturan LDAP dulu.")
            flash("Sinkron LDAP: " + str(kc_admin().sync_ldap())[:200], "ok")
        except Exception as e:  # noqa: BLE001
            flash(str(e)[:300], "err")
        return _lm_back()
    c = {"type": "ad" if request.form.get("ldap_type") == "ad" else "openldap",
         "url": request.form.get("ldap_url", "").strip(),
         "bind_dn": request.form.get("ldap_bind_dn", "").strip(),
         "users_dn": request.form.get("ldap_users_dn", "").strip(),
         "filter": ""}
    extra = request.form.get("ldap_filter", "").strip()
    group = request.form.get("ldap_group", "").strip()
    nested = request.form.get("ldap_nested") == "1"
    pw = request.form.get("ldap_bind_pw", "") or su.get("ldap_bind_pw", "")
    try:
        if not LDAP_URL_RE.match(c["url"]):
            raise ValueError("Alamat LDAP harus berbentuk ldap://host:389 atau ldaps://host:636")
        if not c["bind_dn"] or not c["users_dn"] or not pw:
            raise ValueError("Bind DN, password, dan Users DN wajib diisi.")
        if max(len(c["bind_dn"]), len(c["users_dn"]), len(extra), len(group)) > 300:
            raise ValueError("Isian terlalu panjang.")
        if group and "=" not in group:
            raise ValueError("Group LDAP harus berupa DN, contoh CN=VPN-Users,OU=Groups,DC=corp,DC=local")
        if extra and not (extra.startswith("(") and extra.endswith(")") and extra.count("(") == extra.count(")")):
            raise ValueError("Filter tambahan harus diawali kurung, contoh (department=IT)")
        c["filter"] = ldap_build_filter(c["type"], group, nested, extra)
    except ValueError as e:
        flash(str(e), "err")
        return _lm_back()
    if act == "test":
        try:
            if not load_setup().get("done"):
                raise ValueError("Selesaikan setup awal dulu.")
            flash("LDAP: " + kc_admin().test_ldap(c["url"], c["bind_dn"], pw) + ".", "ok")
        except requests.HTTPError as e:
            flash(f"LDAP gagal ({e.response.status_code}): {e.response.text[:150]}", "err")
        except Exception as e:  # noqa: BLE001
            flash(str(e)[:300], "err")
        return _lm_back()

    def f(k):
        m = k.ensure_ldap(c, pw)
        cur = load_setup()
        cur.update(ldap_type=c["type"], ldap_url=c["url"], ldap_bind_dn=c["bind_dn"], ldap_bind_pw=pw,
                   ldap_users_dn=c["users_dn"], ldap_filter=extra, ldap_group=group, ldap_nested=nested)
        save_setup(cur)
        _bg_sync_quiet()
        return m
    return _flash_login(f)


# ---------- sinkron user dari Azure (Microsoft Graph) dan LDAP ----------
SRC_FILE = os.path.join(DATA_DIR, "sources.json")
DIR_FILE = os.path.join(DATA_DIR, "directory.json")
SYNC_LOCK = threading.Lock()
SYNC = {"running": False}
SYNC_CHOICES = (5, 10, 15, 30, 60)


def load_src():
    d = jload(SRC_FILE, {})
    return d if isinstance(d, dict) else {}


def _ldap_cfg(su):
    return {"type": su.get("ldap_type", "ad"), "url": su["ldap_url"], "bind_dn": su["ldap_bind_dn"],
            "users_dn": su["ldap_users_dn"]}


def reconcile(src, members, create):
    """Samakan user di Keycloak dengan daftar anggota sumber ('azure' atau 'ldap').
    Anggota baru dibuat (hanya azure; user LDAP diimpor Keycloak), yang keluar dinonaktifkan dan di-logout.
    Mengembalikan (statistik, set email yang perlu diputus sesinya)."""
    users = kc("GET", "/users", params={"max": 5000, "briefRepresentation": "false"}).json()
    kcu = {(u.get("email") or "").lower(): u for u in users if u.get("email")}
    srcmap = load_src()
    if src == "ldap":
        for email, u in kcu.items():
            if u.get("federationLink") and email not in srcmap:
                srcmap[email] = {"src": "ldap", "off": False}
    want = {m["email"]: m for m in members if m.get("enabled", True)}
    mine = [e for e, r in srcmap.items() if r.get("src") == src and not r.get("off")]
    if not want and mine:
        raise RuntimeError("Daftar anggota kosong padahal sebelumnya ada user. Sinkron dibatalkan supaya tidak "
                           "menonaktifkan semua user (cek permission, group, atau filter).")
    st = {"baru": 0, "aktif": 0, "nonaktif": 0}
    kicked = set()
    names = load_names()
    for email, m in want.items():
        u = kcu.get(email)
        rec = srcmap.get(email)
        if u is None:
            if not create:
                continue
            kc("POST", "/users", json=user_body(email, m["name"]))
            set_name(email, m["name"])
            srcmap[email] = {"src": src, "off": False}
            st["baru"] += 1
            continue
        if rec and rec.get("src") == src and rec.get("off"):
            kc("PUT", f"/users/{u['id']}", json={"enabled": True})
            rec["off"] = False
            st["aktif"] += 1
        if not names.get(email) and m.get("name"):
            set_name(email, m["name"])
    for email in mine:
        if email in want:
            continue
        u = kcu.get(email)
        if u:
            if u.get("enabled"):
                kc("PUT", f"/users/{u['id']}", json={"enabled": False})
            kc("POST", f"/users/{u['id']}/logout")
        srcmap[email]["off"] = True
        kicked.add(email)
        st["nonaktif"] += 1
    with DATA_LOCK:
        jsave(SRC_FILE, srcmap)
    return st, kicked


def sync_all():
    """Ambil daftar dari Azure dan LDAP, simpan untuk tabel Direktori, lalu samakan user VPN."""
    if not SYNC_LOCK.acquire(blocking=False):
        raise RuntimeError("Sinkron sedang berjalan")
    SYNC["running"] = True
    try:
        import directory
        su = load_setup()
        d = jload(DIR_FILE, {})
        d = d if isinstance(d, dict) else {}
        now = int(time.time())
        kicked = set()
        if su.get("done") and su.get("azure_id"):
            a = d.get("azure") or {}
            try:
                tok = directory.graph_token(su["azure_tenant"], su["azure_id"], su["azure_secret"])
                a["groups"] = directory.azure_groups(tok)
                if su.get("azure_group"):
                    members = directory.azure_members(tok, su["azure_group"])
                    st, kk = reconcile("azure", members, True)
                    a.update(members=members, stats=st)
                    kicked |= kk
                a.update(err="", ts=now)
            except Exception as e:  # noqa: BLE001
                a.update(err=str(e)[:300], ts=now)
            d["azure"] = a
        if su.get("done") and su.get("ldap_url"):
            lc = d.get("ldap") or {}
            try:
                cfg, pw = _ldap_cfg(su), su["ldap_bind_pw"]
                flt = ldap_build_filter(cfg["type"], su.get("ldap_group", ""), bool(su.get("ldap_nested")),
                                        su.get("ldap_filter", ""))
                members = directory.ldap_users(cfg, pw, flt)
                try:
                    lc["groups"] = directory.ldap_groups(cfg, pw)
                except Exception as e:  # noqa: BLE001
                    lc["groups_err"] = str(e)[:200]
                kc_admin().sync_ldap()
                st, kk = reconcile("ldap", members, False)
                lc.update(members=members, stats=st, err="", ts=now)
                kicked |= kk
            except Exception as e:  # noqa: BLE001
                lc.update(err=str(e)[:300], ts=now)
            d["ldap"] = lc
        d["ts"] = now
        with DATA_LOCK:
            jsave(DIR_FILE, d)
        if kicked:
            for s_ in active_sessions():
                if s_["user"].lower() in kicked:
                    disconnect_session(s_, "keluar dari group")
        return d
    finally:
        SYNC["running"] = False
        SYNC_LOCK.release()


def _bg_sync():
    """Jalankan sinkron di latar belakang (tidak menunggu)."""
    if SYNC_LOCK.locked():
        raise RuntimeError("Sinkron sedang berjalan")
    SYNC["running"] = True

    def run():
        try:
            sync_all()
        except Exception as e:  # noqa: BLE001
            print("sync:", e, flush=True)
        finally:
            SYNC["running"] = SYNC_LOCK.locked()
    threading.Thread(target=run, daemon=True).start()


def _bg_sync_quiet():
    try:
        _bg_sync()
    except Exception:  # noqa: BLE001
        pass


def _sync_loop():
    time.sleep(45)
    while True:
        try:
            su = load_setup()
            if su.get("done") and (su.get("azure_id") or su.get("ldap_url")):
                every = int(su.get("sync_min", 5)) * 60
                last = (jload(DIR_FILE, {}) or {}).get("ts", 0)
                if time.time() - last >= every:
                    sync_all()
        except Exception as e:  # noqa: BLE001
            print("sync-loop:", e, flush=True)
        time.sleep(30)


def ldap_apply(group, nested=None):
    """Pasang Group LDAP baru ke konfigurasi LDAP di Keycloak."""
    su = load_setup()
    if not su.get("ldap_url"):
        raise ValueError("Simpan pengaturan LDAP dulu.")
    nested = su.get("ldap_nested") if nested is None else nested
    c = {"type": su.get("ldap_type", "ad"), "url": su["ldap_url"], "bind_dn": su["ldap_bind_dn"],
         "users_dn": su["ldap_users_dn"],
         "filter": ldap_build_filter(su.get("ldap_type", "ad"), group, bool(nested), su.get("ldap_filter", ""))}
    kc_admin().ensure_ldap(c, su["ldap_bind_pw"])
    su["ldap_group"] = group
    save_setup(su)


@app.route("/directory", methods=["GET", "POST"])
@login_required
def directory_page():
    if request.method == "POST":
        act = request.form.get("action")
        val = request.form.get("value", "").strip()
        try:
            if act == "sync":
                _bg_sync()
                flash("Sinkron dijalankan. Muat ulang beberapa detik lagi.", "ok")
            elif act == "interval":
                n = int(request.form.get("sync_min", "5"))
                if n not in SYNC_CHOICES:
                    raise ValueError("Interval tidak valid")
                su = load_setup()
                su["sync_min"] = n
                save_setup(su)
                flash(f"Sinkron otomatis tiap {n} menit.", "ok")
            elif act == "azure_group":
                if not GUID_RE.match(val):
                    raise ValueError("ID group Azure tidak valid")
                su = load_setup()
                if not su.get("azure_id"):
                    raise ValueError("Atur login Microsoft dulu di Pengaturan.")
                su["azure_group"] = val
                save_setup(su)
                _bg_sync()
                flash("Group Azure dipakai. Sinkron dijalankan.", "ok")
            elif act == "ldap_group":
                if "=" not in val or len(val) > 300:
                    raise ValueError("DN group tidak valid")
                ldap_apply(val)
                _bg_sync()
                flash("Group LDAP dipakai. Sinkron dijalankan.", "ok")
            else:
                abort(400)
        except requests.HTTPError as e:
            flash(f"Keycloak menolak ({e.response.status_code}): {e.response.text[:150]}", "err")
        except Exception as e:  # noqa: BLE001
            flash(str(e)[:300], "err")
        return redirect(url_for("directory_page"))
    d = jload(DIR_FILE, {})
    d = d if isinstance(d, dict) else {}
    su = load_setup()
    kcmap = {}
    try:
        for u in kc("GET", "/users", params={"max": 5000}).json():
            kcmap[(u.get("email") or "").lower()] = u.get("enabled", True)
    except Exception:  # noqa: BLE001
        kcmap = None
    srcs = []
    for key, title, on, grp in (("azure", "Microsoft Entra ID (Azure)", bool(su.get("azure_id")), su.get("azure_group", "")),
                                ("ldap", "LDAP / Active Directory", bool(su.get("ldap_url")), su.get("ldap_group", ""))):
        sd = d.get(key) or {}
        members = sd.get("members") or []
        for m in members:
            if kcmap is None:
                m["vpn"] = "?"
            elif m["email"] not in kcmap:
                m["vpn"] = "belum"
            else:
                m["vpn"] = "aktif" if kcmap[m["email"]] else "nonaktif"
        arg = "ap" if key == "azure" else "lp"
        page, pg = paginate(members, request.args.get(arg))
        srcs.append({"key": key, "title": title, "on": on, "group": grp, "sd": sd, "rows": page, "pg": pg,
                     "arg": arg, "groups": sd.get("groups") or []})
    q = {"ap": request.args.get("ap", 1), "lp": request.args.get("lp", 1)}
    return render_template("directory.html", srcs=srcs, last=d.get("ts", 0), running=SYNC["running"],
                           every=int(su.get("sync_min", 5)), choices=SYNC_CHOICES, q=q)


# ---------- ubah port VPN ----------
PORT_LOCK = threading.Lock()
RESERVED_PORTS = {22, 80, 443, 8444, 18080}


def _wait_ocserv_running(timeout=15):
    cl = docker_client()
    end = time.time() + timeout
    while time.time() < end:
        c = cl.containers.get(OCSERV)
        c.reload()
        if c.status == "running":
            time.sleep(2)
            c.reload()
            if c.status == "running":
                return
        time.sleep(1)
    try:
        tail = cl.containers.get(OCSERV).logs(tail=8).decode(errors="replace")
    except Exception:  # noqa: BLE001
        tail = ""
    raise RuntimeError("container ocserv tidak berjalan di port baru. " + tail[-300:])


def change_vpn_port(new):
    """Ubah port VPN: klien SAML di Keycloak, port container, dan config ocserv (dibuat ulang
    otomatis oleh entrypoint dari template; image tidak perlu dibuild ulang)."""
    from kcsetup import KC
    if not PORT_LOCK.acquire(blocking=False):
        raise RuntimeError("Perubahan port sedang berjalan")
    try:
        if JOB.get("running"):
            raise RuntimeError("Setup sedang berjalan, tunggu selesai")
        su = load_setup()
        if not su.get("done"):
            raise RuntimeError("Selesaikan setup awal dulu")
        old = int(su.get("vpn_port", 10433))
        if new == old:
            raise ValueError("Port sama dengan yang sekarang")
        if not 1 <= new <= 65535:
            raise ValueError("Port harus 1-65535")
        if new in RESERVED_PORTS:
            raise ValueError(f"Port {new} dipakai layanan lain di server ini (22, 80, 443, 8444, 18080)")
        host = su["vpn_host"]
        k = KC(KC_URL, KC_ADMIN_USER, KC_ADMIN_PASSWORD, KC_REALM)
        k.login()
        k.ensure_saml_client(host, new)          # klien baru dibuat; yang lama tetap ada dulu
        su["vpn_port"] = new
        save_setup(su)
        try:
            ensure_ocserv()
            _wait_ocserv_running()
        except Exception as e:  # noqa: BLE001
            su["vpn_port"] = old
            save_setup(su)
            try:
                ensure_ocserv()
            except Exception:  # noqa: BLE001
                pass
            try:
                k.delete_saml_client(host, new)
            except Exception:  # noqa: BLE001
                pass
            raise RuntimeError(f"Gagal memakai port {new}, dikembalikan ke {old}: {e}") from e
        try:
            k.delete_saml_client(host, old)       # bersihkan klien SAML port lama
        except Exception as e:  # noqa: BLE001
            print("hapus klien lama:", e, flush=True)
        return old
    finally:
        PORT_LOCK.release()


@app.route("/port", methods=["GET", "POST"])
@login_required
def vpn_port():
    su = load_setup()  # GET dialihkan ke Setelan; formulir ada di sana
    if request.method == "POST":
        try:
            new = int(request.form.get("port", "").strip())
            old = change_vpn_port(new)
            flash(f"Port VPN diubah {old} ke {new}. Buka port {new} TCP+UDP di firewall/NAT, "
                  f"tutup port {old}, dan ubah alamat di klien VPN.", "ok")
        except ValueError as e:
            flash("Port tidak valid" if "invalid literal" in str(e) else str(e), "err")
        except Exception as e:  # noqa: BLE001
            flash(str(e)[:400], "err")
        return redirect(url_for("settings"))
    return redirect(url_for("settings"))


RESTART_LOCK = threading.Lock()


def ocserv_state():
    """Status container ocserv untuk kartu Restart di Pengaturan."""
    try:
        c = docker_client().containers.get(OCSERV)
        c.reload()
        up = c.status == "running"
        det = _uptime(c.attrs.get("State", {}).get("StartedAt", "")) if up else ""
        try:
            n = len(active_sessions()) if up else 0
        except Exception:  # noqa: BLE001
            n = None
        return {"up": up, "status": c.status, "uptime": det.strip(), "n": n}
    except Exception as e:  # noqa: BLE001
        return {"up": False, "status": "tidak ditemukan" if "NotFound" in type(e).__name__ else "tidak terbaca", "uptime": "", "n": None}


@app.route("/ocserv/restart", methods=["POST"])
@login_required
def ocserv_restart():
    if not RESTART_LOCK.acquire(blocking=False):
        flash("Restart sedang berjalan.", "errm")
        return redirect(url_for("settings"))
    try:
        docker_client().containers.get(OCSERV).restart(timeout=10)
        _wait_ocserv_running()
        _SVC["t"] = 0
        flash("Server VPN di-restart dan sudah berjalan. Klien yang terputus bisa Connect ulang setelah sekitar 30 detik "
              "(jika klien Cisco masih error, quit app client lalu buka lagi).", "okm")
    except Exception as e:  # noqa: BLE001
        flash(f"Restart gagal: {str(e)[:300]}", "errm")
    finally:
        RESTART_LOCK.release()
    return redirect(url_for("settings"))


# ---------- masa berlaku user + riwayat sesi ----------
EXP_FILE = os.path.join(DATA_DIR, "expiry.json")
HIST_FILE = os.path.join(DATA_DIR, "history.json")
DATA_LOCK = threading.RLock()
REASONS = {}          # kunci sesi -> alasan putus (admin / kedaluwarsa)
FIRST_SEEN = {}       # kunci sesi -> waktu pertama terlihat (jika occtl tidak memberi waktu konek)


def jload(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return default


def jsave(path, obj):
    atomic_write(path, json.dumps(obj, indent=1))


def load_exp():
    d = jload(EXP_FILE, {})
    return d if isinstance(d, dict) else {}


NAMES_FILE = os.path.join(DATA_DIR, "names.json")


def load_names():
    d = jload(NAMES_FILE, {})
    return d if isinstance(d, dict) else {}


def clean_name(s):
    return re.sub(r"[\x00-\x1f<>]", "", (s or "")).strip()[:60]


def set_name(email, name):
    name = clean_name(name)
    with DATA_LOCK:
        nm = load_names()
        if name:
            nm[email.lower()] = name
        else:
            nm.pop(email.lower(), None)
        jsave(NAMES_FILE, nm)
    return name


LIMITS_FILE = os.path.join(DATA_DIR, "limits.json")
DEFAULT_LIMIT, MAX_LIMIT = 1, 10


def load_limits():
    d = jload(LIMITS_FILE, {})
    return d if isinstance(d, dict) else {}


def get_limit(email, lim=None):
    lim = load_limits() if lim is None else lim
    try:
        n = int(lim.get((email or "").lower(), DEFAULT_LIMIT))
    except (TypeError, ValueError):
        n = DEFAULT_LIMIT
    return min(max(n, 1), MAX_LIMIT)


def set_limit(email, n):
    n = min(max(int(n), 1), MAX_LIMIT)
    with DATA_LOCK:
        lim = load_limits()
        if n == DEFAULT_LIMIT:
            lim.pop(email.lower(), None)
        else:
            lim[email.lower()] = n
        jsave(LIMITS_FILE, lim)
    return n


def enforce_limits(cur):
    """Batasi sesi bersamaan per user: yang lebih lama diputus, yang terbaru dipertahankan."""
    lim = load_limits()
    by = {}
    for s_ in cur:
        by.setdefault(s_["user"].strip().lower(), []).append(s_)
    n = 0
    for user, ss in by.items():
        mx = get_limit(user, lim)
        if len(ss) <= mx:
            continue
        ss.sort(key=lambda x: x["since"])
        for old in ss[:len(ss) - mx]:
            n += 1 if disconnect_session(old, "melebihi batas sesi")[0] else 0
    return n


def fmt_dur(sec):
    sec = max(0, int(sec))
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m, s_ = divmod(r, 60)
    if d:
        return f"{d} hr {h} j"
    if h:
        return f"{h} j {m} mnt"
    if m:
        return f"{m} mnt {s_} dtk"
    return f"{s_} dtk"


def _pick(row, *names):
    low = {str(k).strip().lower().replace(" ", "_").replace("-", "_"): v for k, v in row.items()}
    for n in names:
        if n in low and low[n] not in (None, ""):
            return low[n]
    return None


BL_FILE = os.path.join(DATA_DIR, "blacklist.json")
USAGE_FILE = os.path.join(DATA_DIR, "usage.json")
PREFS_FILE = os.path.join(DATA_DIR, "prefs.json")
TZONES = {"Asia/Jakarta": ("WIB (Jakarta, UTC+7)", 7), "Asia/Makassar": ("WITA (Makassar, UTC+8)", 8),
          "Asia/Jayapura": ("WIT (Jayapura, UTC+9)", 9), "Asia/Singapore": ("Singapura (UTC+8)", 8),
          "UTC": ("UTC", 0)}
DATEFMTS = {"dmy": "13/12/2026", "dmony": "13 Des 2026", "ymd": "2026-12-13"}
PREF_DEFAULT = {"tz": "Asia/Jakarta", "datefmt": "dmony", "h24": True}


def load_prefs():
    p = dict(PREF_DEFAULT)
    d = jload(PREFS_FILE, {})
    if isinstance(d, dict):
        if d.get("tz") in TZONES:
            p["tz"] = d["tz"]
        if d.get("datefmt") in DATEFMTS:
            p["datefmt"] = d["datefmt"]
        if isinstance(d.get("h24"), bool):
            p["h24"] = d["h24"]
    return p


def tz_off():
    return TZONES[load_prefs()["tz"]][1]


def fmt_when(ts):
    """Waktu lokal (zona waktu Pengaturan) untuk file export: 2026-12-14 09:39:43."""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(float(ts) + tz_off() * 3600)) if ts else ""
    except (TypeError, ValueError, OverflowError):
        return ""
NONE_USERS = {"", "(none)", "none"}
NONE_SEEN, PENDING = {}, []   # koneksi belum login
RATES = {}          # kunci sesi -> {"ts","rx","tx","rxr","txr"}; kecepatan dalam bit/s
LAST_TICK = {"t": None}


def parse_bytes(v):
    if v is None:
        return 0
    if isinstance(v, (int, float)):
        return int(v)
    m = re.fullmatch(r"([0-9]*\.?[0-9]+)\s*([A-Za-z]*)", str(v).strip().replace(",", "."))
    if not m:
        return 0
    mult = {"": 1, "B": 1, "K": 1024, "KB": 1024, "M": 1024 ** 2, "MB": 1024 ** 2,
            "G": 1024 ** 3, "GB": 1024 ** 3, "T": 1024 ** 4, "TB": 1024 ** 4}.get(m.group(2).upper(), 1)
    return int(float(m.group(1)) * mult)


def fmt_bytes(n):
    n, i, u = float(n), 0, ["B", "KB", "MB", "GB", "TB"]
    while n >= 1024 and i < len(u) - 1:
        n /= 1024
        i += 1
    return f"{n:.0f} {u[i]}" if i == 0 else f"{n:.1f} {u[i]}"


def fmt_rate(bps):
    if bps is None:
        return "-"
    bps = float(bps)
    if bps >= 1e9:
        return f"{bps / 1e9:.2f} Gbps"
    if bps >= 1e6:
        return f"{bps / 1e6:.2f} Mbps"
    return f"{bps / 1e3:.1f} kbps"


def day_key(ts):
    return int((ts + tz_off() * 3600) // 86400)


def active_sessions():
    """Daftar sesi aktif dari occtl, dinormalkan. Melempar error jika occtl gagal."""
    code, out = occtl("-j", "show", "users")
    if code != 0:
        raise RuntimeError(out[:200])
    rows = json.loads(out) if out.strip() else []
    now = time.time()
    res = []
    PENDING.clear()
    for r in rows:
        sid = str(_pick(r, "id") or "")
        user = str(_pick(r, "username", "user") or "")
        since = _pick(r, "raw_connected_at", "raw_connected_time")
        try:
            since = float(since) if since is not None else None
        except (TypeError, ValueError):
            since = None
        key = f"{sid}:{user}"
        if since is None:
            since = FIRST_SEEN.setdefault(key, now)
        rx, tx = _pick(r, "rx") or "", _pick(r, "tx") or ""
        if user.strip().lower() in NONE_USERS:      # koneksi belum login (username "(none)"): bukan sesi user
            NONE_SEEN.setdefault(sid, now)
            PENDING.append({"id": sid, "key": key, "user": user, "since": NONE_SEEN[sid]})
            continue
        res.append({"id": sid, "user": user, "key": key, "since": since,
                    "ip": _pick(r, "remote_ip", "ip") or "",
                    "vpn_ip": _pick(r, "ipv4", "remote_device_ip", "vpn_ip") or "",
                    "host": _pick(r, "hostname") or "",
                    "ua": _pick(r, "user_agent") or "",
                    "rx": rx, "tx": tx, "rxb": parse_bytes(rx), "txb": parse_bytes(tx),
                    "raw": r})
    for k in list(FIRST_SEEN):
        if k not in {x["key"] for x in res}:
            FIRST_SEEN.pop(k, None)
    for k in list(NONE_SEEN):
        if k not in {p["id"] for p in PENDING}:
            NONE_SEEN.pop(k, None)
    return res


def kill_pending(now=None, grace=120):
    """Putuskan koneksi tanpa user ("(none)") yang menggantung lebih dari grace detik.
    Jeda dipakai agar proses login SAML di browser yang sedang berjalan tidak ikut terputus."""
    now = now or time.time()
    n = 0
    for p in list(PENDING):
        if now - p["since"] >= grace and disconnect_session(p, "belum login (none)")[0]:
            n += 1
    return n


def update_rates(cur, now):
    """Kecepatan = selisih byte antar dua sampel. RX = dari klien (upload), TX = ke klien (download)."""
    keys = set()
    for s_ in cur:
        k = s_["key"]
        keys.add(k)
        p = RATES.get(k)
        if p is None:
            RATES[k] = {"ts": now, "rx": s_.get("rxb", 0), "tx": s_.get("txb", 0), "rxr": None, "txr": None}
        elif now - p["ts"] >= 5:
            dt = now - p["ts"]
            p.update(rxr=max(0, (s_.get("rxb", 0) - p["rx"]) * 8 / dt),
                     txr=max(0, (s_.get("txb", 0) - p["tx"]) * 8 / dt),
                     ts=now, rx=s_.get("rxb", 0), tx=s_.get("txb", 0))
        s_["rxr"], s_["txr"] = RATES[k]["rxr"], RATES[k]["txr"]
    for k in list(RATES):
        if k not in keys:
            RATES.pop(k)


def track_usage(cur, now):
    """Tambahkan durasi koneksi per user per hari (dasar Top 10)."""
    last, LAST_TICK["t"] = LAST_TICK["t"], now
    users = {s_["user"] for s_ in cur if s_["user"] and s_["user"] != "(none)"}
    if last is None or not users:
        return
    el = min(max(now - last, 0), 60)
    if el <= 0:
        return
    with DATA_LOCK:
        usage = jload(USAGE_FILE, {})
        today = day_key(now)
        for u in users:
            d = usage.setdefault(u, {})
            d[str(today)] = round(d.get(str(today), 0) + el, 1)
        for u in list(usage):
            usage[u] = {k: v for k, v in usage[u].items() if int(k) >= today - 400}
            if not usage[u]:
                usage.pop(u)
        jsave(USAGE_FILE, usage)


def preset_days(rng, today):
    """Kembalikan (hari_awal, hari_akhir) sebagai nomor hari lokal; None = tanpa batas."""
    return {"today": (today, today), "yday": (today - 1, today - 1), "7": (today - 6, today),
            "30": (today - 29, today), "365": (today - 364, today)}.get(rng, (None, None))


def parse_range(args, now=None):
    """Baca filter tanggal dari query. Mengembalikan dict: rng, lo, hi, frm, to, label."""
    now = now or time.time()
    today = day_key(now)
    rng = args.get("rng", "7")
    labels = {"today": "Hari ini", "yday": "Kemarin", "7": "7 hari terakhir", "30": "30 hari terakhir",
              "365": "1 tahun terakhir", "all": "Semua", "custom": "Custom"}
    if rng not in labels:
        rng = "7"
    frm, to = args.get("from", ""), args.get("to", "")
    lo, hi = preset_days(rng, today)
    if rng == "custom":
        import datetime as _dt
        try:
            d1 = _dt.date.fromisoformat(frm) if frm else None
            d2 = _dt.date.fromisoformat(to) if to else None
        except ValueError:
            d1 = d2 = None
            rng, lo, hi = "7", *preset_days("7", today)
        else:
            epoch = _dt.date(1970, 1, 1)
            lo = (d1 - epoch).days if d1 else None
            hi = (d2 - epoch).days if d2 else None
            if lo is not None and hi is not None and lo > hi:
                lo, hi = hi, lo
                frm, to = to, frm
    return {"rng": rng, "lo": lo, "hi": hi, "frm": frm, "to": to, "label": labels[rng]}


def top_users(rng, now=None, limit=10, lo=None, hi=None):
    now = now or time.time()
    if rng != "custom":
        lo, hi = preset_days(rng, day_key(now))
    out = []
    for u, days in jload(USAGE_FILE, {}).items():
        sel = {k: v for k, v in days.items() if (lo is None or int(k) >= lo) and (hi is None or int(k) <= hi)}
        if sel:
            out.append({"user": u, "secs": sum(sel.values()), "days": len(sel)})
    out.sort(key=lambda x: -x["secs"])
    for i, r in enumerate(out[:limit], 1):
        r["rank"], r["dur"] = i, fmt_dur(r["secs"])
    return out[:limit]


def disconnect_session(sess, why):
    REASONS[sess["key"]] = why
    code, out = occtl("disconnect", "id", sess["id"])
    return code == 0, out


def sample_history(cur, now=None):
    """Catat sesi baru dan tutup sesi yang sudah hilang. Dipanggil berkala oleh _watch_loop."""
    now = now or time.time()
    update_rates(cur, now)
    track_usage(cur, now)
    with DATA_LOCK:
        hist = jload(HIST_FILE, [])
        if not isinstance(hist, list):
            hist = []
        open_ = {h["k"]: h for h in hist if h.get("end") is None}
        changed = False
        keys = set()
        for s_ in cur:
            keys.add(s_["key"])
            if s_["key"] not in open_:
                hist.append({"k": s_["key"], "user": s_["user"], "ip": s_["ip"], "ua": s_["ua"],
                             "host": s_.get("host", ""), "vpn_ip": s_.get("vpn_ip", ""),
                             "start": s_["since"], "end": None, "rx": s_["rx"], "tx": s_["tx"], "why": ""})
                changed = True
            else:
                h = open_[s_["key"]]
                if h.get("rx") != s_["rx"] or h.get("tx") != s_["tx"]:
                    h["rx"], h["tx"] = s_["rx"], s_["tx"]
                    changed = True
        for k, h in open_.items():
            if k not in keys:
                h["end"] = now
                h["why"] = REASONS.pop(k, "putus sendiri")
                changed = True
        if len(hist) > 3000:
            hist = hist[-3000:]
            changed = True
        if changed:
            jsave(HIST_FILE, hist)
    return hist


def enforce_expiry(cur, now=None):
    """Nonaktifkan user yang sudah lewat masa berlakunya dan putuskan sesinya."""
    now = now or time.time()
    with DATA_LOCK:
        ex = load_exp()
        expired = {e for e, v in ex.items() if v.get("ts", 0) <= now}
        changed = False
        for email in expired:
            if ex[email].get("done"):
                continue
            try:
                for u in kc("GET", "/users", params={"email": email, "exact": "true"}).json():
                    if u.get("enabled"):
                        kc("PUT", f"/users/{u['id']}", json={"enabled": False})
                    kc("POST", f"/users/{u['id']}/logout")
                ex[email]["done"] = True
                changed = True
            except Exception as e:  # noqa: BLE001
                print("expiry:", email, e, flush=True)
        if changed:
            jsave(EXP_FILE, ex)
    n = 0
    for s_ in cur:
        if s_["user"].lower() in expired:
            ok, _ = disconnect_session(s_, "kedaluwarsa")
            n += 1 if ok else 0
    return n


# ---------- blacklist IP (iptables di dalam container ocserv) ----------
def bl_load():
    d = jload(BL_FILE, [])
    return d if isinstance(d, list) else []


def bl_norm(text):
    net = ipaddress.ip_network(text.strip(), strict=False)
    if net.version != 4:
        raise ValueError("Hanya IPv4")
    if net.prefixlen < 8:
        raise ValueError("Rentang terlalu luas (minimal /8)")
    return str(net)


def cexec(*args):
    res = docker_client().containers.get(OCSERV).exec_run(list(args))
    return res.exit_code, res.output.decode(errors="replace")


def bl_apply():
    """Sinkronkan aturan DROP di chain VPNBL dengan daftar blacklist."""
    cexec("iptables", "-N", "VPNBL")
    if cexec("iptables", "-C", "INPUT", "-j", "VPNBL")[0] != 0:
        cexec("iptables", "-I", "INPUT", "1", "-j", "VPNBL")
    cexec("iptables", "-F", "VPNBL")
    for b in bl_load():
        cexec("iptables", "-A", "VPNBL", "-s", b["ip"], "-j", "DROP")


def bl_in_sync():
    want = {b["ip"] for b in bl_load()}
    code, out = cexec("iptables", "-S", "VPNBL")
    if code != 0:
        return not want
    have = {l.split()[3] for l in out.splitlines() if l.startswith("-A VPNBL -s")}
    if have != want:
        return False
    return not want or cexec("iptables", "-C", "INPUT", "-j", "VPNBL")[0] == 0


def bl_match(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(b["ip"]) for b in bl_load())


def kick_blacklisted(cur):
    n = 0
    for s_ in cur:
        if bl_match(s_["ip"]):
            n += 1 if disconnect_session(s_, "diblokir (blacklist IP)")[0] else 0
    return n


def _watch_loop():
    time.sleep(20)
    while True:
        try:
            if load_setup().get("done"):
                cur = active_sessions()
                enforce_expiry(cur)
                enforce_limits(cur)
                if not bl_in_sync():
                    bl_apply()
                kick_blacklisted(cur)
                kill_pending()
                sync_acl()
                sample_history(cur)
        except Exception as e:  # noqa: BLE001
            print("watch:", e, flush=True)
        time.sleep(15)


# ---------- user (Keycloak) ----------
IDP_LABEL = {"google": "Gmail", "azure": "Entra ID"}


def _idp_links():
    """email -> alias IdP (google, azure) yang sudah ter-link di Keycloak (user pernah login lewat IdP itu)."""
    out = {}
    for alias in ("google", "azure"):
        if not load_setup().get(alias + "_id"):
            continue
        try:
            for u in kc("GET", "/users", params={"max": 1000, "idpAlias": alias}).json():
                e = (u.get("email") or u.get("username") or "").lower()
                if e and alias not in out.setdefault(e, []):
                    out[e].append(alias)
        except Exception as ex:  # noqa: BLE001
            print("idp-links:", alias, ex, flush=True)
    return out


def user_source(u, rec, linked, configured):
    """Sumber user sesuai metode login di Setup: Gmail, Entra ID, atau LDAP."""
    if u.get("federationLink") or rec.get("src") == "ldap":
        return "LDAP"
    names = [IDP_LABEL[a] for a in ("google", "azure") if a in linked]
    if rec.get("src") == "azure" and "Entra ID" not in names:
        names.append("Entra ID")
    if names:
        return ", ".join(names)
    if len(configured) == 1:   # belum pernah login, tapi hanya satu metode yang terpasang
        return IDP_LABEL[configured[0]]
    return "Belum login"


def _users_rows():
    rows, err = [], None
    try:
        rows = kc("GET", "/users", params={"max": 500}).json()
    except Exception as e:  # noqa: BLE001
        err = f"Tidak bisa membaca user dari Keycloak: {e}"
    ex = load_exp()
    now = time.time()
    names = load_names()
    lims = load_limits()
    srcmap = load_src()
    links = _idp_links() if rows else {}
    su_ = load_setup()
    configured = [a for a in ("google", "azure") if su_.get(a + "_id")]
    for u in rows:
        u["maxs"] = get_limit((u.get("email") or u.get("username") or ""), lims)
        u["nama"] = names.get((u.get("email") or u.get("username") or "").lower(), "")
        e = ex.get((u.get("email") or u.get("username") or "").lower())
        u["exp"] = int(e["ts"]) if e else 0
        u["expired"] = bool(e and e["ts"] <= now)
        u["group"] = load_groups()["members"].get((u.get("email") or u.get("username") or "").lower(), "")
        rec = srcmap.get((u.get("email") or u.get("username") or "").lower()) or {}
        u["src"] = user_source(u, rec, links.get((u.get("email") or u.get("username") or "").lower(), []), configured)
        u["off"] = bool(rec.get("off"))
    return rows, err


@app.route("/users", methods=["GET", "POST"])
@login_required
def users():
    if request.method == "POST":
        act, uid = request.form.get("action"), request.form.get("id", "")
        email = request.form.get("email", "").strip().lower()
        try:
            exp = int(request.form.get("exp") or 0)
        except ValueError:
            exp = 0
        try:
            if act == "add":
                if not EMAIL_RE.match(email):
                    raise ValueError("Email tidak valid")
                if exp and exp <= time.time():
                    raise ValueError("Masa berlaku harus di masa depan")
                nama = clean_name(request.form.get("nama", ""))
                if not nama:
                    raise ValueError("Nama wajib diisi")
                grp = request.form.get("group", "").strip()
                if grp and grp not in load_groups()["groups"]:
                    raise ValueError("Group tidak ditemukan")
                kc("POST", "/users", json=user_body(email, nama))
                set_name(email, nama)
                if grp:
                    with DATA_LOCK:
                        gd = load_groups()
                        gd["members"][email] = grp
                        jsave(GROUPS_FILE, gd)
                    sync_acl()
                if exp:
                    with DATA_LOCK:
                        ex = load_exp()
                        ex[email] = {"ts": exp, "done": False}
                        jsave(EXP_FILE, ex)
                flash(f"{email} ditambahkan.", "ok")
            elif act == "setname":
                if not EMAIL_RE.match(email):
                    raise ValueError("Email tidak valid")
                nama = set_name(email, request.form.get("nama", ""))
                if uid:
                    try:
                        kc("PUT", f"/users/{uid}", json={"firstName": nama or email.split("@")[0][:60]})
                    except Exception:  # noqa: BLE001
                        pass
                flash("Nama disimpan." if nama else "Nama dihapus.", "ok")
            elif act == "setlimit":
                if not EMAIL_RE.match(email):
                    raise ValueError("Email tidak valid")
                try:
                    n = int(request.form.get("maxs", ""))
                except ValueError:
                    raise ValueError("Jumlah sesi tidak valid")
                if not 1 <= n <= MAX_LIMIT:
                    raise ValueError(f"Jumlah sesi 1 sampai {MAX_LIMIT}")
                set_limit(email, n)
                flash(f"Batas sesi {email}: {n}.", "ok")
            elif act == "resetotp":
                n = kc_admin().reset_otp(uid)
                flash(f"OTP {email} direset. Login berikutnya diminta mendaftar ulang." if n else f"{email} belum punya OTP.", "ok")
            elif act in ("enable", "disable"):
                kc("PUT", f"/users/{uid}", json={"enabled": act == "enable"})
                if act == "disable":
                    kc("POST", f"/users/{uid}/logout")
                else:
                    with DATA_LOCK:
                        ex = load_exp()
                        if email in ex and ex[email].get("ts", 0) <= time.time():
                            ex.pop(email)
                            jsave(EXP_FILE, ex)
                            flash("Masa berlaku yang sudah lewat dihapus.", "ok")
                flash("Status user diubah.", "ok")
            elif act == "setexp":
                if not exp or exp <= time.time():
                    raise ValueError("Pilih tanggal dan jam di masa depan")
                with DATA_LOCK:
                    ex = load_exp()
                    was_done = ex.get(email, {}).get("done")
                    ex[email] = {"ts": exp, "done": False}
                    jsave(EXP_FILE, ex)
                if was_done:
                    kc("PUT", f"/users/{uid}", json={"enabled": True})
                flash("Masa berlaku disimpan." + (" User diaktifkan lagi." if was_done else ""), "ok")
            elif act == "clearexp":
                with DATA_LOCK:
                    ex = load_exp()
                    was_done = ex.pop(email, {}).get("done")
                    jsave(EXP_FILE, ex)
                if was_done:
                    kc("PUT", f"/users/{uid}", json={"enabled": True})
                flash("Masa berlaku dihapus (tanpa batas)." + (" User diaktifkan lagi." if was_done else ""), "ok")
            elif act == "delete":
                kc("DELETE", f"/users/{uid}")
                with DATA_LOCK:
                    ex = load_exp()
                    if ex.pop(email, None) is not None:
                        jsave(EXP_FILE, ex)
                    lim = load_limits()
                    if lim.pop(email, None) is not None:
                        jsave(LIMITS_FILE, lim)
                flash("User dihapus.", "ok")
        except requests.HTTPError as e:
            flash(f"Keycloak menolak ({e.response.status_code}): {e.response.text[:150]}", "err")
        except Exception as e:  # noqa: BLE001
            flash(str(e), "err")
        return redirect(url_for("users"))
    rows, err = _users_rows()
    try:
        otp_on = bool(kc_admin().otp_enabled())
    except Exception:  # noqa: BLE001
        otp_on = None
    return render_template("users.html", rows=rows, err=err, groups=sorted(load_groups()["groups"]), otp_on=otp_on)


# ---------- group user dan ACL ----------
GROUPS_FILE = os.path.join(DATA_DIR, "groups.json")
GROUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{1,39}$")
SAFE_USER = re.compile(r"^[A-Za-z0-9._@+-]+$")
DUMMY_ROUTE = "192.0.2.254/255.255.255.255"   # grup tanpa route: tidak ada akses


def load_groups():
    d = jload(GROUPS_FILE, {})
    if not isinstance(d, dict):
        d = {}
    d.setdefault("groups", {})
    d.setdefault("members", {})
    return d


MAX_DENY = 200


def norm_net(s):
    s = (s or "").strip()
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        raise ValueError("IP atau CIDR tidak valid (contoh 203.0.113.5 atau 203.0.113.0/24)")
    if net.version != 4:
        raise ValueError("Hanya IPv4")
    if net.prefixlen < 8:
        raise ValueError("Prefix terlalu lebar, minimal /8")
    return str(net)


def group_allowed(g, st):
    """Daftar (cidr, mask) route group: subnet terpilih dari Mode Tunnel (yang masih ada)."""
    known = {r["cidr"]: r["mask"] for r in st["routes"]}
    sel = g.get("routes", [])
    if not sel:  # tidak ada yang dipilih = semua subnet terdaftar
        return list(known.items())
    out = [(c, known[c]) for c in sel if c in known]
    return out


def _write_if_changed(path, text):
    try:
        with open(path) as f:
            if f.read() == text:
                return
    except FileNotFoundError:
        pass
    atomic_write(path, text, 0o644)


def sync_acl():
    """Buat file config-per-user (route) dan acl (firewall) untuk tiap anggota group; hapus yang usang."""
    st, gd = load_state(), load_groups()
    d1, d2 = os.path.join(CFG_DIR, "config-per-user"), os.path.join(CFG_DIR, "acl")
    os.makedirs(d1, exist_ok=True)
    os.makedirs(d2, exist_ok=True)
    dns = [x.strip() for x in str(st.get("dns", "")).split(",") if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", x.strip())]
    want = set()
    for email, gname in gd["members"].items():
        g = gd["groups"].get(gname)
        if not g or not SAFE_USER.match(email):
            continue
        allowed = group_allowed(g, st)
        want.add(email)
        _write_if_changed(os.path.join(d1, email), ("".join(f"route = {m}\n" for _, m in allowed) or f"route = {DUMMY_ROUTE}\n") + "".join(f"no-route = {r['mask']}\n" for r in st.get("no_routes", [])))
        _write_if_changed(os.path.join(d2, email), f"# group {gname}\n" + "".join(f"!{c}\n" for c in g.get("deny", []) if re.fullmatch(r"[0-9./]+", c)) + "".join(f"{c}\n" for c, _ in allowed) + "".join(f"{x}/32\n" for x in dns))
    for d in (d1, d2):
        for fn in os.listdir(d):
            p = os.path.join(d, fn)
            if fn not in want and os.path.isfile(p):
                os.remove(p)


def kick_users(emails, why):
    n = 0
    try:
        want = {e.lower() for e in emails}
        for s_ in active_sessions():
            if s_["user"].lower() in want and disconnect_session(s_, why)[0]:
                n += 1
    except Exception as e:  # noqa: BLE001
        print("kick:", e, flush=True)
    return n


@app.route("/groups", methods=["GET", "POST"])
@login_required
@admin_only
def groups():
    st = load_state()
    if request.method == "POST":
        act = request.form.get("action")
        name = request.form.get("name", "").strip()
        affected = set()
        try:
            with DATA_LOCK:
                gd = load_groups()
                if act == "create":
                    if not GROUP_RE.match(name) or name in gd["groups"]:
                        raise ValueError("Nama group tidak valid atau sudah ada (huruf, angka, spasi, _ . -)")
                    gd["groups"][name] = {"routes": []}
                elif act == "delete":
                    if name not in gd["groups"]:
                        raise ValueError("Group tidak ditemukan")
                    gd["groups"].pop(name)
                    affected = {e for e, g in gd["members"].items() if g == name}
                    gd["members"] = {e: g for e, g in gd["members"].items() if g != name}
                elif act == "setroutes":
                    if name not in gd["groups"]:
                        raise ValueError("Group tidak ditemukan")
                    known = {r["cidr"] for r in st["routes"]}
                    gd["groups"][name]["routes"] = [c for c in request.form.getlist("routes") if c in known]
                    affected = {e for e, g in gd["members"].items() if g == name}
                elif act in ("addroute", "delroute"):
                    if name not in gd["groups"]:
                        raise ValueError("Group tidak ditemukan")
                    cidr = request.form.get("cidr", "").strip()
                    cur = gd["groups"][name].setdefault("routes", [])
                    if act == "addroute":
                        if cidr not in {r["cidr"] for r in st["routes"]}:
                            raise ValueError("Subnet tidak ada di Subnet terdaftar (Mode Tunnel)")
                        if cidr not in cur:
                            cur.append(cidr)
                    else:
                        gd["groups"][name]["routes"] = [c for c in cur if c != cidr]
                    affected = {e for e, g in gd["members"].items() if g == name}
                elif act in ("adddeny", "deldeny"):
                    if name not in gd["groups"]:
                        raise ValueError("Group tidak ditemukan")
                    cur = gd["groups"][name].setdefault("deny", [])
                    if act == "adddeny":
                        net = norm_net(request.form.get("ip", ""))
                        if net in cur:
                            raise ValueError(f"{net} sudah ada di daftar Deny")
                        if len(cur) >= MAX_DENY:
                            raise ValueError(f"Maksimal {MAX_DENY} aturan Deny per group")
                        cur.append(net)
                    else:
                        gd["groups"][name]["deny"] = [c for c in cur if c != request.form.get("ip", "").strip()]
                    affected = {e for e, g in gd["members"].items() if g == name}
                elif act == "assign":
                    email = request.form.get("email", "").strip().lower()
                    if not EMAIL_RE.match(email) or not SAFE_USER.match(email):
                        raise ValueError("Email tidak valid")
                    if name and name not in gd["groups"]:
                        raise ValueError("Group tidak ditemukan")
                    if name:
                        gd["members"][email] = name
                    else:
                        gd["members"].pop(email, None)
                    affected = {email}
                else:
                    abort(400)
                jsave(GROUPS_FILE, gd)
            sync_acl()
            n = kick_users(affected, "group berubah") if affected else 0
            flash("Tersimpan." + (f" {n} sesi diputus agar aturan baru berlaku (user login ulang)." if n else ""), "ok")
        except ValueError as e:
            flash(str(e), "err")
        except OSError as e:
            flash(f"Gagal menulis config ACL: {e}", "err")
        return redirect(url_for("groups"))
    gd = load_groups()
    cnt = {}
    for g in gd["members"].values():
        cnt[g] = cnt.get(g, 0) + 1
    items = []
    for name, g in sorted(gd["groups"].items()):
        notes = {r["cidr"]: r.get("note", "") for r in st["routes"]}
        items.append({"name": name, "routes": g.get("routes", []), "deny": g.get("deny", []), "n": cnt.get(name, 0), "notes": notes,
                      "avail": [r["cidr"] for r in st["routes"] if r["cidr"] not in g.get("routes", [])],
                      "missing": [c for c in g.get("routes", []) if c not in {r["cidr"] for r in st["routes"]}]})
    users_, err = [], None
    try:
        users_ = sorted((u.get("email") or u.get("username") or "").lower() for u in kc("GET", "/users", params={"max": 500}).json())
    except Exception as e:  # noqa: BLE001
        err = f"Tidak bisa membaca user dari Keycloak: {e}"
    return render_template("groups.html", items=items, routes=st["routes"], users=users_, members=gd["members"],
                           groups=sorted(gd["groups"]), err=err)


@app.route("/users/export.<fmt>", endpoint="users_export")
@app.route("/groups/export.<fmt>", endpoint="groups_export")
@login_required
@admin_only
def export_all(fmt):
    """Satu file berisi tabel user (dengan group dan sumber) dan tabel group (anggota, ACL, Deny)."""
    if fmt not in ("csv", "pdf"):
        abort(404)
    rows, err = _users_rows()
    if err:
        flash(err, "err")
        return redirect(url_for("users"))
    st, gd, names = load_state(), load_groups(), load_names()
    urows = []
    for u in sorted(rows, key=lambda x: (x.get("email") or x.get("username") or "").lower()):
        em = u.get("email") or u.get("username") or ""
        s_ = "kedaluwarsa" if u.get("expired") else ("aktif" if u.get("enabled") else ("nonaktif (keluar group)" if u.get("off") else "nonaktif"))
        urows.append([u.get("nama", ""), em, u.get("src", ""), s_, u.get("group", "") or "-", u.get("maxs", ""),
                      fmt_when(u["exp"]) if u.get("exp") else "tanpa batas"])
    grows = []
    for name, g in sorted(gd["groups"].items()):
        mem = sorted(e for e, gn in gd["members"].items() if gn == name)
        acl = ", ".join(c for c, _ in group_allowed(g, st)) or "tidak ada akses"
        if not g.get("routes"):
            acl = "semua subnet terdaftar: " + acl
        grows.append([name, len(mem), acl, ", ".join(g.get("deny", [])) or "-",
                      "; ".join((f"{names[e]} ({e})" if names.get(e) else e) for e in mem) or "-"])
    now = time.time()
    sections = [
        {"title": f"Daftar user ({len(urows)})", "header": ["Nama", "Email", "Sumber", "Status", "Group", "Sesi maks", "Berlaku sampai"],
         "rows": urows, "weights": [2, 3.2, 1.2, 1.6, 1.3, 0.9, 1.8], "nowrap": [5, 6]},
        {"title": f"Daftar group ({len(grows)})", "header": ["Group", "Anggota", "ACL (route diizinkan)", "Deny", "Daftar anggota"],
         "rows": grows, "weights": [1.3, 0.8, 3, 2.2, 5]}]
    return xport.respond_multi(fmt, "user-group-vpn-" + time.strftime("%Y%m%d", time.gmtime(now + tz_off() * 3600)),
                               "Laporan user dan group VPN", f"{len(urows)} user, {len(grows)} group, dibuat {fmt_when(now)}", sections)


# ---------- admin GUI ----------
@app.route("/admins", methods=["GET", "POST"])
@login_required
@admin_only
def admins():
    if request.method == "POST":
        act = request.form.get("action")
        name = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        role = request.form.get("role", "viewer")
        try:
            with DATA_LOCK:
                ad = load_admins()
                if act == "add":
                    if not USER_RE.match(name) or name == "admin" or name in ad:
                        raise ValueError("Username tidak valid atau sudah dipakai (huruf kecil, angka, titik, minus; 3-32 karakter)")
                    if role not in ("admin", "viewer"):
                        raise ValueError("Peran tidak valid")
                    if len(pw) < 8:
                        raise ValueError("Password minimal 8 karakter")
                    ad[name] = {"hash": generate_password_hash(pw), "role": role, "ts": int(time.time())}
                elif act == "passwd":
                    if len(pw) < 8:
                        raise ValueError("Password minimal 8 karakter")
                    if name == "admin":
                        su = load_setup(); su["admin_hash"] = generate_password_hash(pw); save_setup(su)
                    elif name in ad:
                        ad[name]["hash"] = generate_password_hash(pw)
                    else:
                        raise ValueError("Admin tidak ditemukan")
                elif act == "role":
                    if name not in ad or role not in ("admin", "viewer"):
                        raise ValueError("Data tidak valid")
                    ad[name]["role"] = role
                elif act == "del":
                    if name == session.get("admin"):
                        raise ValueError("Tidak bisa menghapus akun yang sedang dipakai")
                    if ad.pop(name, None) is None:
                        raise ValueError("Admin tidak ditemukan")
                else:
                    abort(400)
                jsave(ADMINS_FILE, ad)
            flash("Tersimpan.", "ok")
        except ValueError as e:
            flash(str(e), "err")
        return redirect(url_for("admins"))
    ad = load_admins()
    rows = [{"username": "admin", "role": "admin", "ts": 0, "main": True}] + [
        {"username": k, "role": v.get("role", "viewer"), "ts": v.get("ts", 0), "main": False} for k, v in sorted(ad.items())]
    log = list(reversed(jload(AUDIT_FILE, [])))[:50]
    return render_template("admins.html", rows=rows, log=log)


@app.route("/akun", methods=["GET", "POST"])
@login_required
def akun():
    me = session.get("admin")
    if request.method == "POST":
        old, new = request.form.get("old", ""), request.form.get("new", "")
        ok = False
        if not check_login(me, old):
            msg = "Password lama salah."
        elif len(new) < 8:
            msg = "Password baru minimal 8 karakter."
        elif new != request.form.get("new2", ""):
            msg = "Konfirmasi password tidak sama."
        else:
            with DATA_LOCK:
                if me == "admin":
                    su = load_setup(); su["admin_hash"] = generate_password_hash(new); save_setup(su)
                else:
                    ad = load_admins(); ad[me]["hash"] = generate_password_hash(new); jsave(ADMINS_FILE, ad)
            ok, msg = True, "Password diganti."
        if request.headers.get("X-Fetch"):
            return jsonify(ok=ok, msg=msg)
        flash(msg, "ok" if ok else "err")
        return redirect(url_for("akun"))
    return render_template("akun.html")


def _uptime(started):
    try:
        t = time.mktime(time.strptime(started[:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
        return fmt_dur(max(0, time.time() - t))
    except Exception:  # noqa: BLE001
        return ""


def service_status():
    """Status layanan untuk Dashboard (di-cache 5 detik)."""
    if time.time() - _SVC["t"] < 5:
        return _SVC["v"]
    out = []
    try:
        c = docker_client().containers.get(OCSERV)
        c.reload()
        st = c.status
        up = st == "running"
        det = ("aktif " + _uptime(c.attrs.get("State", {}).get("StartedAt", ""))) if up else f"status: {st}"
        out.append({"name": "VPN", "up": up, "detail": det.strip()})
    except Exception as e:  # noqa: BLE001
        out.append({"name": "VPN", "up": False, "detail": "container tidak ditemukan" if "NotFound" in type(e).__name__ else "tidak terbaca"})
    try:
        r = requests.get(f"{KC_URL}/realms/{KC_REALM}/.well-known/openid-configuration", timeout=2)
        out.append({"name": "SSO", "up": r.status_code == 200, "detail": "login SSO siap" if r.status_code == 200 else f"HTTP {r.status_code}"})
    except Exception:  # noqa: BLE001
        out.append({"name": "SSO", "up": False, "detail": "tidak merespons"})
    _SVC.update(t=time.time(), v=out)
    return out


_SVC = {"t": 0, "v": []}


# ---------- sesi ----------
@app.route("/sessions", methods=["GET", "POST"])
@login_required
def sessions():
    if request.method == "POST":
        sid = request.form.get("id", "")
        if not re.fullmatch(r"\d{1,10}", sid):
            abort(400)
        try:
            target = next((x for x in active_sessions() if x["id"] == sid), {"id": sid, "key": f"{sid}:"})
            ok, out = disconnect_session(target, "diputus admin")
            flash("Sesi diputus." if ok else f"occtl: {out[:150]}", "ok" if ok else "err")
        except Exception as e:  # noqa: BLE001
            flash(str(e), "err")
        return redirect(url_for("sessions"))
    rows, err = [], None
    try:
        rows = active_sessions()
        sample_history(rows)
    except Exception as e:  # noqa: BLE001
        err = f"Tidak bisa membaca sesi: {e}"
    now = time.time()
    for r in rows:
        r["dur"] = fmt_dur(now - r["since"])
        r["rx_h"], r["tx_h"] = fmt_bytes(r.get("rxb", 0)), fmt_bytes(r.get("txb", 0))
        r["rxr_h"], r["txr_h"] = fmt_rate(r.get("rxr")), fmt_rate(r.get("txr"))
    rows, ap = paginate(rows, request.args.get("ap"))
    n_active = ap.get("total", len(rows))
    return render_template("sessions.html", rows=rows, err=err, ap=ap, q={"ap": ap["page"]}, svc=service_status(), n_active=n_active)


def _hist_filtered(fr, uq, now):
    return [h for h in reversed(jload(HIST_FILE, [])) if h.get("end") is not None
            and (fr["lo"] is None or day_key(h.get("start") or 0) >= fr["lo"])
            and (fr["hi"] is None or day_key(h.get("start") or 0) <= fr["hi"])
            and (not uq or (h.get("user") or "").lower() == uq)]


def donut_data(top):
    """Irisan donut dari top user: 8 user pertama berwarna (slot 1-8), sisanya digabung 'Lainnya' (abu-abu)."""
    import math
    tot = sum(t["secs"] for t in top)
    if not tot:
        return None
    items = [(t["user"], t["secs"], t["rank"] if t["rank"] <= 8 else 0) for t in top[:8]]
    rest = top[8:]
    if rest:
        items.append((f"Lainnya ({len(rest)} user)", sum(t["secs"] for t in rest), 0))
    cx = cy = 100.0
    R, r = 92.0, 58.0
    ang, segs = -math.pi / 2, []
    for label, secs, slot in items:
        frac = secs / tot
        if frac >= 0.9999:
            path = (f"M{cx + R} {cy}A{R} {R} 0 1 1 {cx - R} {cy}A{R} {R} 0 1 1 {cx + R} {cy}Z"
                    f"M{cx + r} {cy}A{r} {r} 0 1 0 {cx - r} {cy}A{r} {r} 0 1 0 {cx + r} {cy}Z")
        else:
            a2 = ang + frac * 2 * math.pi
            lg = 1 if frac > 0.5 else 0
            pts = [(cx + R * math.cos(ang), cy + R * math.sin(ang)), (cx + R * math.cos(a2), cy + R * math.sin(a2)),
                   (cx + r * math.cos(a2), cy + r * math.sin(a2)), (cx + r * math.cos(ang), cy + r * math.sin(ang))]
            path = (f"M{pts[0][0]:.2f} {pts[0][1]:.2f}A{R} {R} 0 {lg} 1 {pts[1][0]:.2f} {pts[1][1]:.2f}"
                    f"L{pts[2][0]:.2f} {pts[2][1]:.2f}A{r} {r} 0 {lg} 0 {pts[3][0]:.2f} {pts[3][1]:.2f}Z")
        ang += frac * 2 * math.pi
        segs.append({"label": label, "slot": slot, "pct": round(frac * 100, 1), "dur": fmt_dur(secs), "path": path})
    return {"segs": segs, "total": fmt_dur(tot)}


@app.route("/logs")
@login_required
def logs():
    now = time.time()
    fr = parse_range(request.args, now)
    uq = request.args.get("user", "").strip().lower()[:120]
    users_in = sorted({(h.get("user") or "").lower() for h in jload(HIST_FILE, []) if h.get("user")})
    hist = _hist_filtered(fr, uq, now)
    for h in hist:
        h["dur"] = fmt_dur((h["end"] or now) - (h["start"] or now))
        h["rx_h"], h["tx_h"] = fmt_bytes(parse_bytes(h.get("rx", 0))), fmt_bytes(parse_bytes(h.get("tx", 0)))
    hist, hp = paginate(hist, request.args.get("hp"))
    q = {"rng": fr["rng"]}
    if fr["rng"] == "custom":
        q.update({"from": fr["frm"], "to": fr["to"]})
    if uq:
        q["user"] = uq
    qx = dict(q)
    q["hp"] = hp["page"]
    return render_template("logs.html", hist=hist, hp=hp, fr=fr, q=q, qx=qx, uq=uq, users_in=users_in)


@app.route("/logs/top")
@login_required
def logs_top():
    now = time.time()
    fr = parse_range(request.args, now)
    top = top_users(fr["rng"], now, lo=fr["lo"], hi=fr["hi"])
    tot = sum(t["secs"] for t in top) or 1
    for t in top:
        t["pct"], t["slot"] = round(100 * t["secs"] / tot, 1), (t["rank"] if t["rank"] <= 8 else 0)
    return render_template("logs_top.html", fr=fr, uq="", top=top, donut=donut_data(top))


@app.route("/logs/export.<fmt>")
@login_required
@admin_only
def logs_export(fmt):
    if fmt not in ("csv", "pdf"):
        abort(404)
    now = time.time()
    fr = parse_range(request.args, now)
    uq = request.args.get("user", "").strip().lower()[:120]
    names = load_names()
    out = []
    for h in _hist_filtered(fr, uq, now):
        u = (h.get("user") or "")
        dev = " ".join(x for x in (h.get("host") or "", h.get("ua") or "") if x)
        out.append([names.get(u.lower(), ""), u, h.get("ip", ""), h.get("vpn_ip") or "-", dev or "-",
                    fmt_when(h.get("start")), fmt_when(h.get("end")), fmt_dur((h["end"] or now) - (h["start"] or now)),
                    fmt_bytes(parse_bytes(h.get("rx", 0))), fmt_bytes(parse_bytes(h.get("tx", 0)))])
    sub = f"Rentang: {fr['label']}" + (f" ({fr['frm'] or '...'} sampai {fr['to'] or 'sekarang'})" if fr["rng"] == "custom" else "")
    sub += (f", user: {uq}" if uq else ", semua user") + f", {len(out)} baris, dibuat {fmt_when(now)}"
    return xport.respond(fmt, "riwayat-login-" + time.strftime("%Y%m%d", time.gmtime(now + tz_off() * 3600)),
                         "Riwayat login VPN", sub,
                         ["Nama", "Email", "IP publik", "IP VPN", "Perangkat", "Mulai", "Selesai", "Durasi", "Trafik rx", "Trafik tx"], out,
                         [24, 40, 24, 27, 40, 28, 28, 24, 19, 19], nowrap=[2, 3, 5, 6, 7, 8, 9])


@app.route("/blacklist", methods=["GET", "POST"])
@login_required
def blacklist():
    if request.method == "POST":
        act = request.form.get("action")
        back = request.form.get("next")
        dest = url_for("sessions") if back == "sessions" else url_for("blacklist")
        try:
            with DATA_LOCK:
                lst = bl_load()
                if act == "add":
                    ip = bl_norm(request.form.get("ip", ""))
                    if ip in {b["ip"] for b in lst}:
                        raise ValueError("IP sudah ada di blacklist")
                    lst.append({"ip": ip, "note": request.form.get("note", "").strip()[:100], "ts": int(time.time())})
                    jsave(BL_FILE, lst)
                    msg = f"{ip} diblokir."
                elif act == "del":
                    ip = bl_norm(request.form.get("ip", ""))
                    jsave(BL_FILE, [b for b in lst if b["ip"] != ip])
                    msg = f"{ip} dihapus dari blacklist."
                else:
                    abort(400)
            try:
                bl_apply()
                if act == "add":
                    kick_blacklisted(active_sessions())
            except Exception as e:  # noqa: BLE001
                msg += f" (aturan akan diterapkan otomatis dalam 15 detik: {str(e)[:100]})"
            flash(msg, "ok")
        except ValueError as e:
            flash("IP tidak valid" if "does not appear" in str(e) else str(e), "err")
        return redirect(dest)
    return render_template("blacklist.html", rows=sorted(bl_load(), key=lambda b: -b.get("ts", 0)))


PER_PAGE = 15


def paginate(items, page_arg, per=PER_PAGE):
    total = len(items)
    pages = max(1, -(-total // per))
    try:
        page = min(max(int(page_arg or 1), 1), pages)
    except ValueError:
        page = 1
    start = (page - 1) * per
    return items[start:start + per], {"page": page, "pages": pages, "total": total,
                                      "from": start + 1 if total else 0, "to": min(start + per, total)}


# ---------- sertifikat dari NPM (Let's Encrypt) ----------
def list_npm_certs():
    base = os.path.join(NPM_LE, "live")
    out = []
    if not os.path.isdir(base):
        return out
    from cryptography import x509
    for n in sorted(os.listdir(base)):
        if not NPM_NAME_RE.match(n):
            continue
        try:
            with open(os.path.join(base, n, "fullchain.pem"), "rb") as f:
                crt = x509.load_pem_x509_certificate(f.read())
            san = crt.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            out.append({"name": n, "names": san.get_values_for_type(x509.DNSName),
                        "expires": crt.not_valid_after_utc.strftime("%Y-%m-%d")})
        except Exception:  # noqa: BLE001
            continue
    return out


def host_in_names(host, names):
    host = host.lower()
    for n in names:
        n = n.lower()
        if n == host or (n.startswith("*.") and host.split(".", 1)[-1] == n[2:] and "." in host):
            return True
    return False


def sync_npm_cert(name, force=False):
    """Salin fullchain+privkey dari NPM ke ocserv-config/certs. True jika isinya berubah/ditulis."""
    if not NPM_NAME_RE.match(name):
        raise ValueError("Nama sertifikat NPM tidak valid")
    d = os.path.join(NPM_LE, "live", name)
    with open(os.path.join(d, "fullchain.pem")) as f:
        crt = f.read()
    with open(os.path.join(d, "privkey.pem")) as f:
        key = f.read()
    cdir = os.path.join(CFG_DIR, "certs")
    cp, kp = os.path.join(cdir, "server-cert.pem"), os.path.join(cdir, "server-key.pem")
    try:
        same = open(cp).read() == crt and open(kp).read() == key
    except FileNotFoundError:
        same = False
    if same and not force:
        return False
    atomic_write(cp, crt, 0o644)
    atomic_write(kp, key, 0o600)
    return True


def _renew_loop():
    time.sleep(300)
    while True:
        try:
            su = load_setup()
            if su.get("done") and su.get("npm_cert") and sync_npm_cert(su["npm_cert"]):
                docker_client().containers.get(OCSERV).restart(timeout=10)
        except Exception as e:  # noqa: BLE001
            print("renew-cert:", e, flush=True)
        time.sleep(6 * 3600)


# ---------- wizard setup ----------
JOB = {"running": False, "steps": [], "ok": None, "log": ""}
JOB_LOCK = threading.Lock()


def _step(name, fn):
    row = {"name": name, "status": "jalan", "msg": ""}
    JOB["steps"].append(row)
    try:
        row["msg"] = str(fn() or "")
        row["status"] = "ok"
    except Exception as e:  # noqa: BLE001
        row["status"], row["msg"] = "gagal", str(e)[:400]
        raise


def make_selfsigned(host):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import datetime
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    try:
        san = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        san = x509.DNSName(host)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()).decode())


def run_setup(rebuild):
    from kcsetup import KC
    su = load_setup()
    try:
        k = KC(KC_URL, KC_ADMIN_USER, KC_ADMIN_PASSWORD, KC_REALM)

        def login_kc():
            last = None
            for _ in range(45):
                try:
                    k.login()
                    return "admin Keycloak terhubung"
                except Exception as e:  # noqa: BLE001
                    last = e
                    time.sleep(4)
            raise RuntimeError(f"Keycloak belum siap / login admin gagal: {last}")
        _step("Hubungkan ke Keycloak", login_kc)
        _step("Buat realm", k.ensure_realm)
        if su.get("google_id") and su.get("google_secret"):
            _step("Login Google", lambda: k.ensure_google(su["google_id"], su["google_secret"]))
        else:
            _step("Login Google", lambda: "dilewati (isi nanti di menu Setup)")
        _step("Tampilan halaman login", k.sync_login_mode)
        _step("Paksa login ulang", k.ensure_reauth)
        _step("Klien SAML untuk ocserv", lambda: k.ensure_saml_client(su["vpn_host"], su.get("vpn_port", 10433)))

        def api():
            _, sec = k.ensure_api_client()
            cur = load_setup()
            cur["api_secret"] = sec
            save_setup(cur)
            _tok["v"] = None
            return "akun API GUI siap"
        _step("Akun API untuk GUI ini", api)

        def users():
            n = sum(1 for e in su.get("emails", []) if k.ensure_user(e))
            return f"{n} user baru, total daftar awal {len(su.get('emails', []))}"
        _step("User awal", users)

        def idp():
            xml, pem = k.fetch_idp(su["sso_domain"])
            atomic_write(os.path.join(CFG_DIR, "idp-metadata.xml"), xml, 0o644)
            atomic_write(os.path.join(CFG_DIR, "idp-cert.pem"), pem, 0o644)
            return "idp-metadata.xml dan idp-cert.pem ditulis"
        _step("Metadata IdP untuk ocserv", idp)

        def cert():
            cdir = os.path.join(CFG_DIR, "certs")
            c, kf = os.path.join(cdir, "server-cert.pem"), os.path.join(cdir, "server-key.pem")
            if su.get("cert_pem") and su.get("key_pem"):
                atomic_write(c, su["cert_pem"].strip() + "\n", 0o644)
                atomic_write(kf, su["key_pem"].strip() + "\n", 0o600)
                return "sertifikat dari wizard dipakai"
            if su.get("npm_cert"):
                sync_npm_cert(su["npm_cert"], force=True)
                return f"sertifikat NPM {su['npm_cert']} dipakai (diperbarui otomatis)"
            if os.path.exists(c) and os.path.exists(kf):
                return "sertifikat lama dipertahankan"
            pc, pk = make_selfsigned(su["vpn_host"])
            atomic_write(c, pc, 0o644)
            atomic_write(kf, pk, 0o600)
            return "sertifikat self-signed dibuat (klien akan menampilkan peringatan)"
        _step("Sertifikat VPN", cert)

        def build():
            cl = docker_client()
            import docker
            try:
                cl.images.get(IMAGE)
                if not rebuild:
                    return "image sudah ada"
            except docker.errors.ImageNotFound:
                pass
            for chunk in cl.api.build(path=BUILD_DIR, tag=IMAGE, rm=True, decode=True):
                if "error" in chunk:
                    raise RuntimeError(chunk["error"][-300:])
                line = (chunk.get("stream") or "").strip()
                if line:
                    JOB["log"] = line[-160:]
            return "image dibuat"
        _step("Build image ocserv (beberapa menit)", build)
        _step("Jalankan ocserv", lambda: (ensure_ocserv(), "container berjalan")[1])
        cur = load_setup()
        cur["done"] = True
        save_setup(cur)
        JOB["ok"] = True
    except Exception:  # noqa: BLE001
        JOB["ok"] = False
    finally:
        JOB["running"] = False


@app.route("/setup/panduan-google")
@login_required
def panduan_google():
    return send_file(os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs", "panduan-google-cloud.pdf"),
                     mimetype="application/pdf", download_name="panduan-google-cloud.pdf")


def _pdf_panduan(fn):
    return send_file(os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs", fn),
                     mimetype="application/pdf", download_name=fn)


@app.route("/setup/panduan-entra")
@login_required
def panduan_entra():
    return _pdf_panduan("panduan-entra-id.pdf")


@app.route("/setup/panduan-ldap")
@login_required
def panduan_ldap():
    return _pdf_panduan("panduan-ldap.pdf")


@app.route("/setup/config", methods=["GET", "POST"])
@login_required
def setup_config():
    su = load_setup()
    if request.method == "POST":
        try:
            sso = request.form.get("sso_domain", "").strip().lower()
            vpn = request.form.get("vpn_host", "").strip().lower()
            for d in (sso, vpn):
                if not DOMAIN_RE.match(d):
                    raise ValueError(f"Domain/host tidak valid: {d or '(kosong)'}")
            if re.fullmatch(r"[\d.]+", sso):
                raise ValueError("Domain SSO harus nama domain, bukan IP (Google menolak IP).")
            port = int(request.form.get("vpn_port", "10433"))
            if not 1 <= port <= 65535:
                raise ValueError("Port tidak valid")
            gid = request.form.get("google_id", "").strip()
            gsec = request.form.get("google_secret", "").strip() or su.get("google_secret", "")
            if bool(gid) != bool(gsec):
                raise ValueError("Google: isi Client ID dan Secret keduanya, atau kosongkan keduanya (bisa diisi nanti di Pengaturan).")
            emails = list(dict.fromkeys(e.strip().lower() for e in re.split(r"[\s,;]+", request.form.get("emails", "")) if e.strip()))
            for e in emails:
                if not EMAIL_RE.match(e):
                    raise ValueError(f"Email tidak valid: {e}")
            if gid and not emails and not su.get("emails"):
                raise ValueError("Isi minimal satu email user.")
            cp, kp = request.form.get("cert_pem", "").strip(), request.form.get("key_pem", "").strip()
            if bool(cp) != bool(kp):
                raise ValueError("Sertifikat dan private key harus diisi keduanya (atau kosongkan keduanya).")
            if cp and "BEGIN CERTIFICATE" not in cp or kp and "PRIVATE KEY" not in kp:
                raise ValueError("Format PEM sertifikat/key tidak dikenali.")
            npm = request.form.get("npm_cert", "").strip()
            if npm:
                if cp:
                    raise ValueError("Pilih salah satu: sertifikat dari NPM atau tempel manual.")
                match = next((x for x in list_npm_certs() if x["name"] == npm), None)
                if not match:
                    raise ValueError("Sertifikat NPM tidak ditemukan / tidak terbaca.")
                if not host_in_names(vpn, match["names"]):
                    raise ValueError(f"Sertifikat NPM {npm} berlaku untuk {', '.join(match['names'])}, bukan {vpn}.")
            su.update(sso_domain=sso, vpn_host=vpn, vpn_port=port, google_id=gid, google_secret=gsec,
                      emails=emails or su.get("emails", []), cert_pem=cp, key_pem=kp, npm_cert=npm)
            save_setup(su)
            return redirect(url_for("setup_run"))
        except Exception as e:  # noqa: BLE001
            flash(str(e), "err")
        return redirect(url_for("setup_config"))
    return render_template("setup_config.html", su=su, npm_certs=list_npm_certs())


@app.route("/setup/run")
@login_required
def setup_run():
    su = load_setup()
    if not su.get("sso_domain"):
        return redirect(url_for("setup_config"))
    return render_template("setup_run.html", su=su, job=JOB)


@app.route("/setup/start", methods=["POST"])
@login_required
def setup_start():
    with JOB_LOCK:
        if JOB["running"]:
            flash("Setup masih berjalan.", "err")
            return redirect(url_for("setup_run"))
        JOB.update(running=True, steps=[], ok=None, log="")
    threading.Thread(target=run_setup, args=(request.form.get("rebuild") == "1",), daemon=True).start()
    return redirect(url_for("setup_run"))


@app.route("/setup/status")
@login_required
def setup_status():
    return jsonify(running=JOB["running"], ok=JOB["ok"], steps=JOB["steps"], log=JOB["log"])


# ---------- backup ----------
@app.route("/backup", methods=["GET", "POST"])
@login_required
def backup():
    if request.method == "POST":
        try:
            data = json.load(request.files["file"])
            new = dict(DEFAULT_STATE)
            new["mode"] = "split" if data.get("mode") == "split" else "full"
            new["routes"] = []
            new["no_routes"] = []
            for r in data.get("routes", []):
                p = parse_route(r["cidr"])
                p["note"] = str(r.get("note", ""))[:80]
                new["routes"].append(p)
            new["dns"] = valid_dns(data.get("dns", "1.1.1.1"))
            new["default_domain"] = valid_domains(data.get("default_domain", ""))
            new["split_dns"] = valid_domains(data.get("split_dns", ""))
            net = ipaddress.ip_network(f"{data.get('clientnet')}/{data.get('clientnetmask')}", strict=True)
            new["clientnet"], new["clientnetmask"] = str(net.network_address), str(net.netmask)
            try:
                ct = int(data.get("cookie_timeout", 300))
                new["cookie_timeout"] = ct if ct == 0 or 60 <= ct <= 86400 else 300
            except (TypeError, ValueError):
                pass
            for r in data.get("no_routes", []):
                p = parse_route(r["cidr"])
                p["note"] = str(r.get("note", ""))[:80]
                new["no_routes"].append(p)
            save_apply(new, "Restore berhasil")
        except Exception as e:  # noqa: BLE001
            flash(f"File tidak valid: {e}", "err")
        return redirect(url_for("settings"))
    return redirect(url_for("settings"))


@app.route("/backup/download")
@login_required
def backup_download():
    buf = io.BytesIO(json.dumps(load_state(), indent=2).encode())
    return send_file(buf, mimetype="application/json", as_attachment=True,
                     download_name=f"vpn-admin-{time.strftime('%F-%H%M%S')}.json")


FAVICON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#2563eb"/><path d="M16 26s8-3.6 8-9.5V9l-8-3-8 3v7.5C8 22.4 16 26 16 26z" fill="none" stroke="#fff" stroke-width="2.2" stroke-linejoin="round"/><path d="M12.5 16l2.6 2.6 4.6-5" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>'


@app.route("/favicon.ico")
@app.route("/favicon.svg")
def favicon():
    return Response(FAVICON, mimetype="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})


@app.route("/healthz")
def healthz():
    return "ok"


def _reauth_once():
    """Instalasi lama: terapkan pemaksaan login ulang ke Keycloak (idempoten, dicoba sampai berhasil)."""
    from kcsetup import KC
    for _ in range(30):
        time.sleep(20)
        try:
            if not load_setup().get("done"):
                continue
            if load_setup().get("reauth_v") == 2:
                return
            k = KC(KC_URL, KC_ADMIN_USER, KC_ADMIN_PASSWORD, KC_REALM)
            k.login()
            k.ensure_reauth()
            su = load_setup()
            su["reauth_v"] = 2
            save_setup(su)
            return
        except Exception as e:  # noqa: BLE001
            print("reauth:", e, flush=True)


threading.Thread(target=_reauth_once, daemon=True).start()
threading.Thread(target=_renew_loop, daemon=True).start()
threading.Thread(target=_watch_loop, daemon=True).start()
threading.Thread(target=_sync_loop, daemon=True).start()
