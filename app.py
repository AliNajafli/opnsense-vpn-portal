"""
Custom OPNsense OpenVPN user portal.

Users sign in with their OPNsense account and can:
  * download their own OpenVPN profile (.ovpn)
  * change their password
  * see their own live connection status

All firewall access happens server-side with one API key. The key never reaches the browser.
"""
import base64
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

import requests
from flask import (Flask, Response, abort, flash, jsonify, redirect,
                   render_template, request, session, url_for)

# --------------------------------------------------------------------------- config
def env(name, default=""):
    return os.environ.get(name, default).strip()

OPN_URL = env("OPN_URL").rstrip("/")
OPN_AUTH = (env("OPN_KEY"), env("OPN_SECRET"))
_verify = env("OPN_VERIFY", "true")
OPN_VERIFY = {"true": True, "false": False}.get(_verify.lower(), _verify)
VPNID = env("OPENVPN_VPNID")
TEMPLATE = env("EXPORT_TEMPLATE", "PlainOpenVPN")
VPN_HOSTNAME = env("VPN_HOSTNAME")
TITLE = env("PORTAL_TITLE", "VPN")
MIN_PW = int(env("MIN_PASSWORD_LENGTH", "12"))

if not (OPN_URL and OPN_AUTH[0] and OPN_AUTH[1]):
    raise SystemExit("OPN_URL, OPN_KEY and OPN_SECRET must be set (see .env.example)")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=env("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=env("COOKIE_SECURE", "true").lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=int(env("SESSION_MINUTES", "20"))),
)

# --------------------------------------------------------------------------- OPNsense helpers
def api(method, path, **kw):
    r = requests.request(method, OPN_URL + path, auth=OPN_AUTH,
                         verify=OPN_VERIFY, timeout=15, **kw)
    r.raise_for_status()
    return r.json()


def verify_credentials(username, password):
    """OPNsense has no 'check password' API, so we perform a normal GUI login
    against the firewall and look at the result. Nothing is stored."""
    s = requests.Session()
    s.verify = OPN_VERIFY
    try:
        page = s.get(OPN_URL + "/", timeout=15).text
        form = {"usernamefld": username, "passwordfld": password, "login": "1"}
        # OPNsense adds a random hidden CSRF field to the login form
        m = re.search(r'<input[^>]+type="hidden"[^>]+name="([^"]+)"[^>]+value="([^"]*)"', page)
        if m:
            form[m.group(1)] = m.group(2)
        r = s.post(OPN_URL + "/", data=form, allow_redirects=False, timeout=15)
        ok = r.status_code in (301, 302, 303) or (
            r.status_code == 200 and "passwordfld" not in r.text)
        return ok
    except requests.RequestException:
        return False


_user_base = None

def user_api():
    """Current releases expose users under /api/auth/user, older ones under /api/core/user."""
    global _user_base
    if _user_base:
        return _user_base
    for base in ("/api/auth/user", "/api/core/user"):
        r = requests.get(OPN_URL + base + "/search", auth=OPN_AUTH,
                         verify=OPN_VERIFY, timeout=15)
        if r.status_code != 404:
            r.raise_for_status()
            _user_base = base
            return base
    raise requests.RequestException("user API not found")


def find_user(username):
    rows = api("GET", user_api() + "/search",
               params={"searchPhrase": username}).get("rows", [])
    for row in rows:
        if row.get("name") == username:
            return row
    return None


def is_disabled(row):
    return str(row.get("disabled", "0")) in ("1", "true", "True")


def pick_vpnid():
    if VPNID:
        return VPNID
    providers = api("GET", "/api/openvpn/export/providers")
    return next(iter(providers), None)


def find_cert_ref(vpnid, username):
    data = api("GET", f"/api/openvpn/export/accounts/{vpnid}")
    for ref, entry in data.items():
        if ref and isinstance(entry, dict) and username in (entry.get("users") or []):
            return ref
    return None


def user_sessions(username):
    rows = api("GET", "/api/openvpn/service/search_sessions").get("rows", [])
    mine = []
    for r in rows:
        if username in (r.get("common_name"), r.get("username")):
            mine.append({
                "address": r.get("real_address", ""),
                "virtual": r.get("virtual_address", ""),
                "since": r.get("connected_since", ""),
                "rx": human_bytes(r.get("bytes_received")),
                "tx": human_bytes(r.get("bytes_sent")),
            })
    return mine


def human_bytes(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "–"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"

# --------------------------------------------------------------------------- security helpers
_attempts = {}  # ip -> [timestamps]; fine for one worker, use Redis for more

def throttled(key, limit=5, window=300):
    now = time.time()
    hits = [t for t in _attempts.get(key, []) if now - t < window]
    _attempts[key] = hits
    return len(hits) >= limit

def record_failure(key):
    _attempts.setdefault(key, []).append(time.time())

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]

app.jinja_env.globals.update(csrf_token=csrf_token, title=TITLE)

@app.before_request
def csrf_protect():
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "x")):
            abort(400)

@app.after_request
def headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
    return resp

def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "user" not in session:
            return redirect(url_for("login"))
        session.permanent = True
        return f(*a, **kw)
    return wrapper

# --------------------------------------------------------------------------- routes
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0].strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if throttled(ip):
            flash("Too many attempts. Wait five minutes and try again.", "error")
            return render_template("login.html"), 429
        user = None
        try:
            user = find_user(username) if username else None
            ok = bool(user) and not is_disabled(user) and verify_credentials(username, password)
        except requests.RequestException as exc:
            app.logger.error("OPNsense API error during login: %s", exc)
            flash("The firewall can't be reached right now. Try again shortly.", "error")
            return render_template("login.html"), 502
        if not ok:
            record_failure(ip)
            flash("Username or password is incorrect.", "error")
            return render_template("login.html"), 401
        session.clear()
        session["user"] = username
        session["uuid"] = user["uuid"]
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    try:
        sessions = user_sessions(session["user"])
        error = None
    except requests.RequestException:
        sessions, error = [], "Connection status is unavailable right now."
    return render_template("dashboard.html", user=session["user"],
                           sessions=sessions, error=error, min_pw=MIN_PW)


@app.route("/api/status")
@login_required
def status():
    try:
        return jsonify(sessions=user_sessions(session["user"]))
    except requests.RequestException:
        return jsonify(error=True), 502


@app.route("/download", methods=["POST"])
@login_required
def download():
    user = session["user"]
    try:
        vpnid = pick_vpnid()
        ref = find_cert_ref(vpnid, user) if vpnid else None
        if not ref:
            flash("No VPN certificate is set up for your account yet. Ask your administrator.", "error")
            return redirect(url_for("dashboard"))
        payload = {"openvpn_export": {"template": TEMPLATE}}
        if VPN_HOSTNAME:
            payload["openvpn_export"]["hostname"] = VPN_HOSTNAME
        data = api("POST", f"/api/openvpn/export/download/{vpnid}/{ref}", json=payload)
        content = base64.b64decode(data["content"])
        filename = data.get("filename") or f"{user}.ovpn"
        mime = data.get("content_type") or "application/x-openvpn-profile"
    except (requests.RequestException, KeyError, ValueError) as exc:
        app.logger.error("Profile export failed for %s: %s", user, exc)
        flash("Couldn't build your VPN profile. Try again, or contact your administrator.", "error")
        return redirect(url_for("dashboard"))
    return Response(content, mimetype=mime,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.route("/password", methods=["POST"])
@login_required
def password():
    user = session["user"]
    current = request.form.get("current", "")
    new = request.form.get("new", "")
    confirm = request.form.get("confirm", "")
    if new != confirm:
        flash("The new passwords don't match.", "error")
    elif len(new) < MIN_PW:
        flash(f"Use at least {MIN_PW} characters for the new password.", "error")
    elif new == current:
        flash("Choose a password you haven't used before.", "error")
    elif not verify_credentials(user, current):
        flash("Your current password is incorrect.", "error")
    else:
        try:
            res = api("POST", f"{user_api()}/set/{session['uuid']}",
                      json={"user": {"password": new}})
            if res.get("result") == "saved":
                flash("Password changed. Use it the next time you connect.", "ok")
            else:
                flash("The firewall rejected the new password: "
                      + "; ".join(str(v) for v in res.get("validations", {}).values()), "error")
        except requests.RequestException:
            flash("Couldn't change the password right now. Try again shortly.", "error")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080, debug=False)
