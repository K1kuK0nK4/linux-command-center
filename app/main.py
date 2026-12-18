"""Linux Command Center: web application (FastAPI)."""
import asyncio
import csv
from contextlib import asynccontextmanager
import io
import json
import os
import posixpath
import re
import secrets
import shutil
import sqlite3
import tempfile
import time
from datetime import datetime
from urllib.parse import quote, urlencode, urlparse
from zoneinfo import ZoneInfo

import asyncssh
from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import (FileResponse, JSONResponse, PlainTextResponse,
                               RedirectResponse, Response, StreamingResponse)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.background import BackgroundTask

from . import (backup, charts, collector, cve, db, eol, files, i18n, jobs, kev, report, safety, ssh, syslog, terminal,
               transfer, versions, watch)
from .vault import derive as derive_key
from .vault import vault

APP_DIR = os.path.dirname(os.path.abspath(__file__))
SESSION_COOKIE = "invvm_session"
SESSION_IDLE = 2 * 3600

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=os.path.join(APP_DIR, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(APP_DIR, "templates"))
sessions = {}


# ---------- template utilities ----------

def _parse_ts(ts):
    try:
        return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=db.TZ)
    except (TypeError, ValueError):
        return None


def days_since(ts):
    d = _parse_ts(ts)
    return None if d is None else (datetime.now(db.TZ) - d).days


def ago(ts):
    d = _parse_ts(ts)
    if d is None:
        return "never"
    secs = int((datetime.now(db.TZ) - d).total_seconds())
    if secs < 60:
        return "just now"
    if secs < 3600:
        return f"{secs // 60} min ago"
    if secs < 86400:
        return f"{secs // 3600} h ago"
    return f"{secs // 86400} days ago"


def uptime(s):
    if s is None:
        return "—"
    d, h = s // 86400, (s % 86400) // 3600
    return f"{d} d {h} h" if d else f"{h} h {(s % 3600) // 60} min"


templates.env.filters["ago"] = ago
from markupsafe import Markup, escape  # noqa: E402  (filter for key:value tags)
templates.env.filters["days_since"] = days_since
templates.env.filters["uptime"] = uptime


def fingerprint(host_key):
    try:
        return asyncssh.import_public_key(host_key).get_fingerprint("sha256")
    except Exception:
        return ""


templates.env.filters["fingerprint"] = fingerprint

# Human-readable names of the audit actions (the database stores the code)
AUDIT_ACTIONS = {
    "setup": "Master password created", "login": "Login", "login_fallido": "Failed login",
    "bloqueo": "Application locked", "aviso_legal_aceptado": "Disclaimer accepted",
    "verificacion_ok": "Master password confirmed", "verificacion_fallida": "Failed confirmation",
    "clave_reforzada": "Master password strengthened", "password_maestra": "Master password changed",
    "vm_creada": "Server created", "vm_editada": "Server edited", "vm_eliminada": "Server deleted",
    "importacion": "Server import", "exportacion": "Server export",
    "escaneo": "Scan", "escaneo_automatico": "Automatic scan",
    "contenedores_sudo": "Containers read with sudo",
    "hostkey_nueva": "SSH fingerprint saved", "hostkey_known_hosts": "SSH fingerprint from known_hosts",
    "hostkey_aceptada": "SSH fingerprint accepted", "hostkey_rechazada": "SSH fingerprint rejected",
    "hostkey_reset": "SSH fingerprint reset", "huellas_config": "SSH fingerprint settings",
    "terminal_abierta": "Terminal opened", "terminal_cerrada": "Terminal closed",
    "terminal_peligroso_confirmado": "Dangerous command confirmed (terminal)",
    "cve_consulta": "CVE lookup",
    "cve_seguimiento": "Followed CVE",
    "software_ignorado": "Unmanaged software reviewed",
    "informe": "Organization report",
    "comando_masivo": "Remote execution", "comando_peligroso_confirmado": "Dangerous command confirmed",
    "ejecucion_cancelada": "Run cancelled", "ficheros_root": "Files as root",
    "comando_guardado": "Command saved", "comando_eliminado": "Command deleted",
    "fichero_descargado": "File downloaded", "fichero_subido": "File uploaded",
    "carpeta_creada": "Folder created", "fichero_borrado": "File deleted",
    "credencial_creada": "Credential created", "credencial_editada": "Credential edited",
    "credencial_eliminada": "Credential deleted", "credencial_revelada": "Password shown",
    "catalogo_renombrado": "Organization/environment renamed", "catalogo_eliminado": "Organization/environment deleted",
    "auditoria_verificada": "Audit log verified", "auditoria_exportada": "Audit log downloaded",
    "syslog_configurado": "Syslog forwarding configured", "sondas": "Version detection changed",
    "modo_seguro": "Safe mode", "ajustes": "Settings changed", "copia_seguridad": "Exact copy downloaded",
    "exportacion_completa": "Full export", "importacion_completa": "Full import",
    "restauracion": "Copy restored", "limpieza_historial": "History cleanup",
}
templates.env.filters["action_label"] = lambda code: AUDIT_ACTIONS.get(code, code)
templates.env.globals["APP_NAME"] = "Linux Command Center"
# Author credit shown in the menu, the login page and the legal notice
templates.env.globals["AUTHOR_NAME"] = "@fmunozcano"
templates.env.globals["AUTHOR_URL"] = "https://www.linkedin.com/in/fmunozcano/"
templates.env.globals["_"] = i18n._
templates.env.globals["get_lang"] = i18n.get_lang
templates.env.globals["js_i18n_src"] = i18n.js_src   # URL of the cached dictionary for the browser
# Number of applications installed outside the packages, shown on the "Unmanaged software" tab
templates.env.globals["unmanaged_apps"] = lambda: len({unmanaged_app(r["path"]) for r in db.q("SELECT DISTINCT path FROM unmanaged")}
                                                       - ignored_apps()) if vault.initialized else 0
# Number of followed CVEs, shown next to its menu entry (a single cheap count)
templates.env.globals["watch_count"] = lambda: db.q1("SELECT COUNT(*) n FROM cve_watch")["n"] if vault.initialized else 0
templates.env.globals["auth_need"] = lambda vm: ssh.needs(vm)
# Number of actively exploited vulnerabilities (KEV) affecting the inventory, next to its tab
templates.env.globals["kev_count"] = lambda: db.q1("SELECT COUNT(DISTINCT cve) n FROM kev_hits")["n"] if vault.initialized else 0
# Changing this number forces users to accept the legal notice again
DISCLAIMER_VERSION = "1"

# Audit entries are signed with a key that is only available while the app is unlocked
db.audit_key_fn = vault.audit_key

# ---------- appearance preferences ----------
ACCENTS = {"blue": "#3b7be8", "green": "#16a34a", "purple": "#8b5cf6", "orange": "#ea7317",
           "teal": "#0d9488", "red": "#dc2626", "pink": "#db2777"}
DATE_FORMATS = {"iso": "2026-10-30 13:45", "eu": "30/10/2026 13:45", "eu_corto": "30/10/26 13:45",
                "us": "10/30/2026 1:45 PM"}
TIMEZONES = ["Europe/Madrid", "Atlantic/Canary", "Europe/Lisbon", "Europe/London", "UTC", "America/Mexico_City",
             "America/Bogota", "America/Lima", "America/Santiago", "America/Buenos_Aires", "America/New_York"]
VM_COLUMNS = {"client": "Organization", "os": "OS", "kernel": "Kernel", "pkgs": "Packages", "pending": "Pending",
              "last_update": "Last update", "last_check": "Last scan", "status": "Status",
              "environment": "Environment", "hostname": "Hostname", "arch": "Architecture", "uptime": "Uptime",
              "reboot": "Reboot required", "credential": "Credential", "containers": "Containers"}
DEFAULT_VM_COLUMNS = ["client", "os", "kernel", "pkgs", "containers", "pending", "last_update", "last_check", "status"]
PREF_DEFAULTS = {"theme": "auto", "accent": "blue", "density": "normal", "date_format": "iso",
                 "timezone": os.environ.get("TZ", "Europe/Madrid")}


def prefs():
    p = {k: db.get_setting(f"pref_{k}", d) for k, d in PREF_DEFAULTS.items()}
    p["accent_hex"] = ACCENTS.get(p["accent"], ACCENTS["blue"])
    try:
        cols = [c for c in json.loads(db.get_setting("pref_vm_columns", "null") or "null") or [] if c in VM_COLUMNS]
    except ValueError:
        cols = []
    p["vm_columns"] = cols or DEFAULT_VM_COLUMNS
    return p


def apply_timezone():
    try:
        db.TZ = ZoneInfo(prefs()["timezone"])
    except Exception:
        pass


templates.env.globals["prefs"] = prefs
# Options for the multi-select dropdowns (_multi.html)
templates.env.globals["zip_pairs"] = lambda values: [(v, v) for v in values]
templates.env.globals["tag_options"] = lambda tags: [(str(t["id"]), f"{t['name']} ({t['vm_count']})") for t in tags]
templates.env.globals["VM_COLUMNS"] = VM_COLUMNS
templates.env.globals["os_eol"] = eol.os_status   # OS end-of-life status of a server


def detected(col, containers=False):
    """Family or distribution values present in the inventory (and in containers, if requested)."""
    sql = f"SELECT {col} FROM vms WHERE COALESCE({col},'')<>''"
    if containers:
        sql += f" UNION SELECT {col} FROM containers WHERE COALESCE({col},'')<>''"
    return sorted({r[0] for r in db.q(sql)}, key=str.lower)


templates.env.globals["family_options"] = lambda containers=False: [
    (f, charts.FAMILY.get(f, f)) for f in detected("os_family", containers)] + [(charts.NONE_VALUE, "(no data)")]
templates.env.globals["distro_options"] = lambda containers=False: [
    (d, d) for d in detected("os_name", containers)] + [(charts.NONE_VALUE, "(no data)")]

NONE_VALUE = charts.NONE_VALUE
TAG_COLORS = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"]


def all_tags():
    return db.q("""SELECT t.*, (SELECT COUNT(*) FROM vm_tags WHERE tag_id=t.id) vm_count
                   FROM tags t ORDER BY name COLLATE NOCASE""")


def tags_by_vm():
    out = {}
    for r in db.q("SELECT vt.vm_id, t.id, t.name, t.color FROM vm_tags vt JOIN tags t ON t.id=vt.tag_id "
                  "ORDER BY t.name COLLATE NOCASE"):
        out.setdefault(r["vm_id"], []).append(r)
    return out


def normalize_tag(name):
    """Simple tag ("Critical") or key:value ("Vendor:Acme"); extra spaces are stripped."""
    name = name.strip()
    if ":" in name:
        key, value = name.split(":", 1)
        name = f"{key.strip()}:{value.strip()}" if key.strip() and value.strip() else name.strip(": ")
    return name[:60]


def tag_html(name):
    """Renders "Vendor:Acme" as a dimmed key + value (always escaped)."""
    if ":" in (name or ""):
        key, value = name.split(":", 1)
        return Markup(f'<span class="tk">{escape(key)}</span>{escape(value)}')
    return escape(name)


templates.env.filters["tag_html"] = tag_html


def get_or_create_tag(name):
    name = normalize_tag(name)
    row = db.q1("SELECT id FROM tags WHERE name=?", (name,))
    if row:
        return row["id"]
    n = db.q1("SELECT COUNT(*) n FROM tags")["n"]
    return db.ex("INSERT INTO tags(name, color) VALUES(?,?)", (name, TAG_COLORS[n % len(TAG_COLORS)]))


def set_vm_tags(vm_id, tag_ids, new_names=""):
    ids = {int(t) for t in tag_ids if str(t).isdigit()}
    ids |= {get_or_create_tag(n) for n in new_names.split(",") if n.strip()}
    auto = eol.auto_tag_ids()   # the EOL tags are managed automatically: editing a server keeps them as they are
    ids -= auto
    with db.tx() as c:
        c.execute(f"DELETE FROM vm_tags WHERE vm_id=? AND tag_id NOT IN ({','.join('?' * len(auto)) or '-1'})",
                  (vm_id, *auto))
        c.executemany("INSERT OR IGNORE INTO vm_tags(vm_id, tag_id) VALUES(?,?)", [(vm_id, t) for t in ids])


def render(request, name, **ctx):
    return templates.TemplateResponse(request, name, ctx)


def redirect(url):
    return RedirectResponse(url, status_code=303)


# Flash messages after a redirect: the URL only carries a code and its data (?msg=saved), never the text,
# so the URL does not depend on the language and invented text cannot be shown by putting it in the link.
FLASH = {
    "saved": "Settings saved",
    "hostkeys_accepted": "{n} fingerprints accepted",
    "known_hosts_saved": "Saved. {n} servers took their fingerprint from known_hosts.",
    "online_updated": "End-of-life data updated ({n} products)",
    "probe_deleted":"Detection deleted",
    "master_changed": "Master password changed",
    "renamed": "'{a}' renamed to '{b}' in {n} servers",
    "deleted_client": "'{a}' deleted; {n} servers are left without an organization",
    "deleted_environment": "'{a}' deleted; {n} servers are left without an environment",
}


def flash(path, code, anchor="", **data):
    return redirect(f"{path}?{urlencode({'msg': code, **data})}{anchor}")


def flash_text(request):
    template = FLASH.get(request.query_params.get("msg", ""))
    if not template:
        return None
    return template.format_map({k: request.query_params.get(k, "") for k in ("a", "b", "n")})


def csv_response(filename, header, rows):
    buf = io.StringIO()
    buf.write("﻿")
    w = csv.writer(buf, delimiter=";")
    w.writerow(header)
    w.writerows([[transfer.safe_cell(v) for v in row] for row in rows])
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


# ---------- session and security ----------

# Requests the page makes on its own every few seconds: they do not count as user activity
PASSIVE_PATHS = ("/api/activity", "/api/charts", "/api/scan/status", "/api/jobs/")
last_activity = time.time()


def valid_session(request_or_ws, touch=True):
    global last_activity
    token = request_or_ws.cookies.get(SESSION_COOKIE)
    exp = sessions.get(token)
    if not token or not exp or exp < time.time() or not vault.unlocked:
        sessions.pop(token, None)
        return False
    if touch:
        sessions[token] = time.time() + SESSION_IDLE
        last_activity = time.time()
    return True


def lock_all(reason):
    global stepup_until
    stepup_until = 0.0
    sessions.clear()
    vault.lock()
    ssh.session_auth.clear()
    # Open terminals are closed too: a locked app must not leave a usable shell behind
    for t in list(terminal.ACTIVE.values()):
        try:
            t["conn"].close()
        except Exception:
            pass
    terminal.ACTIVE.clear()
    db.audit("bloqueo", reason)


def busy():
    """Work is in progress that needs the key: the app is not locked automatically."""
    return bool(collector.running or terminal.ACTIVE or db.q1("SELECT 1 FROM jobs WHERE finished_at IS NULL"))


def same_origin(headers):
    origin = headers.get("origin")
    if not origin:
        return True
    return urlparse(origin).netloc == headers.get("host")


PUBLIC = ("/login", "/setup", "/static/", "/lang", "/favicon.ico")
LANG_COOKIE = "lcc_lang"


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    lang = request.cookies.get(LANG_COOKIE)
    i18n.current.set(lang if lang in i18n.LANGS else "en")
    if request.method not in ("GET", "HEAD") and not same_origin(request.headers):
        return PlainTextResponse("Origen no permitido", status_code=403)
    if not path.startswith(PUBLIC):
        if not vault.initialized:
            return redirect("/setup")
        passive = request.method == "GET" and path.startswith(PASSIVE_PATHS)
        if not valid_session(request, touch=not passive):
            if path.startswith("/api/"):
                return JSONResponse({"error": "session expired"}, status_code=401)
            return redirect("/login")
        if (db.get_setting("disclaimer_version") != DISCLAIMER_VERSION
                and not path.startswith(("/disclaimer", "/logout", "/api/"))):
            return redirect("/disclaimer")
    response = await call_next(request)
    date_fmt = db.get_setting("pref_date_format", "iso") if vault.initialized else "iso"
    # Always: Spanish translates the interface; English translates data saved in Spanish by older versions
    if response.headers.get("content-type", "").startswith("text/html"):
        body = b"".join([chunk async for chunk in response.body_iterator])
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        response = Response(i18n.translate_html(body.decode("utf-8"), date_fmt), status_code=response.status_code,
                            headers=headers, media_type="text/html")
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    # Nothing is cached (pages hold inventory data), except the public translation dictionary and the icon
    if not ((path.startswith("/lang/") and path.endswith(".js")) or path == "/favicon.ico"):
        response.headers["Cache-Control"] = "no-store"
    # CSP: even if a script got in (e.g. through malicious data from a server), it could not send anything out
    # or load external resources. The pages use inline scripts, which is why 'unsafe-inline' is allowed.
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'")
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), usb=()"
    return response


def new_session(response):
    token = secrets.token_urlsafe(32)
    sessions[token] = time.time() + SESSION_IDLE
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict")
    return response


@app.get("/favicon.ico")
async def favicon():
    """Browsers ask for /favicon.ico by themselves: the same icon as the pages (SVG)."""
    return FileResponse(os.path.join(APP_DIR, "static", "favicon.svg"), media_type="image/svg+xml",
                        headers={"Cache-Control": "public, max-age=86400"})


@app.get("/lang/{lang}.js")
async def lang_js(lang: str):
    """Translation dictionary for the browser; the ?v= version changes with the texts, so it can be cached."""
    if lang not in i18n.LANGS:
        return Response(status_code=404)
    return Response(i18n.js_source(lang), media_type="text/javascript; charset=utf-8",
                    headers={"Cache-Control": "public, max-age=31536000, immutable"})


@app.post("/lang")
async def set_lang(request: Request):
    form = await request.form()
    lang = form.get("lang") if form.get("lang") in i18n.LANGS else "en"
    nxt = form.get("next", "/")
    resp = redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")
    resp.set_cookie(LANG_COOKIE, lang, max_age=10 * 365 * 86400, samesite="strict")
    return resp


@app.get("/disclaimer")
async def disclaimer(request: Request):
    accepted = db.get_setting("disclaimer_accepted_at") if db.get_setting("disclaimer_version") == DISCLAIMER_VERSION else None
    return render(request, "disclaimer.html", accepted=accepted)


@app.post("/disclaimer")
async def disclaimer_accept(request: Request):
    form = await request.form()
    if form.get("accept"):
        db.set_setting("disclaimer_version", DISCLAIMER_VERSION)
        db.set_setting("disclaimer_accepted_at", db.now())
        db.audit("aviso_legal_aceptado", f"version {DISCLAIMER_VERSION}")
        return redirect("/")
    return redirect("/disclaimer")


@app.get("/setup")
async def setup_form(request: Request):
    if vault.initialized:
        return redirect("/login")
    return render(request, "setup.html")


@app.post("/setup")
async def setup(request: Request):
    if vault.initialized:
        return redirect("/login")
    form = await request.form()
    pw, pw2 = form.get("password", ""), form.get("password2", "")
    if len(pw) < 10:
        return render(request, "setup.html", error="The password must be at least 10 characters long.")
    if pw != pw2:
        return render(request, "setup.html", error="The passwords do not match.")
    salt = os.urandom(16)
    vault.setup_with_key(await asyncio.to_thread(derive_key, pw, salt), salt)
    db.audit("setup", "Master password created")
    return new_session(redirect("/"))


async def check_master(password):
    """Checks the master password (the slow computation runs in a separate thread)."""
    key = await asyncio.to_thread(vault.derive_for, password or "")
    return vault.unlock_with_key(key)


# Second verification: sensitive actions ask for the master password (valid for 5 minutes)
STEPUP_SECONDS = 300
stepup_until = 0.0


def stepup_valid():
    return time.time() < stepup_until


async def stepup(password, what):
    global stepup_until
    if not await check_master(password):
        db.audit("verificacion_fallida", what)
        await asyncio.sleep(1)
        return False
    stepup_until = time.time() + STEPUP_SECONDS
    db.audit("verificacion_ok", what)
    return True


async def upgrade_kdf(password):
    """If the key was created with old parameters, it is derived again with the current ones."""
    if vault.needs_upgrade():
        salt = os.urandom(16)
        vault.rekey(await asyncio.to_thread(derive_key, password, salt), salt)
        db.audit("clave_reforzada", "Master password upgraded to scrypt N=2^17")


@app.get("/login")
async def login_form(request: Request):
    if not vault.initialized:
        return redirect("/setup")
    return render(request, "login.html")


@app.post("/login")
async def login(request: Request):
    form = await request.form()
    if not await check_master(form.get("password", "")):
        db.audit("login_fallido", request.client.host if request.client else "")
        await asyncio.sleep(1.5)
        return render(request, "login.html", error="Wrong password.")
    db.audit("login", "")
    await upgrade_kdf(form.get("password", ""))
    # End-of-life data: refreshed in the background at login if it is older than the configured hours
    if online_due(online_min_hours() * 3600):
        task = asyncio.create_task(_refresh_in_background())
        _background.add(task)
        task.add_done_callback(_background.discard)
    return new_session(redirect("/"))


@app.post("/logout")
async def logout(request: Request):
    lock_all("Application locked manually")
    resp = redirect("/login")
    resp.delete_cookie(SESSION_COOKIE)
    return resp


# ---------- dashboard ----------

@app.get("/")
async def dashboard(request: Request):
    total = db.q1("SELECT COUNT(*) n FROM vms")["n"]
    stats = db.q1("""SELECT
        SUM(last_scan_status='ok') ok, SUM(last_scan_status='error') err, SUM(last_ok_at IS NULL) never,
        SUM(reboot_required=1) reboot, SUM(pending_security>0) sec,
        SUM(last_pkg_update IS NOT NULL AND last_pkg_update < datetime(lnow(),'-30 days')) stale_upd,
        SUM(last_ok_at IS NULL OR last_ok_at < datetime(lnow(),'-7 days')) stale_scan
        FROM vms""")
    clients = db.q("""SELECT COALESCE(client,'') c, COUNT(*) n, SUM(last_scan_status='error') err, MAX(last_ok_at) last_ok
                      FROM vms GROUP BY 1 ORDER BY n DESC""")
    errors = db.q("SELECT id, name, host, last_scan_error, last_scan_at FROM vms WHERE last_scan_status='error' "
                  "ORDER BY name")   # all of them: the dashboard panel paginates
    stale = db.q("SELECT id, name, client, last_pkg_update FROM vms WHERE last_pkg_update IS NOT NULL "
                 "ORDER BY last_pkg_update LIMIT 10")
    seed_charts()
    os_states = [eol.os_status(v)["state"] for v in db.q("SELECT os_id, os_name, os_version FROM vms WHERE os_name IS NOT NULL")]
    return render(request, "dashboard.html", total=total, stats=stats, clients=clients, errors=errors, stale=stale,
                  eol_count=os_states.count("eol"), eol_soon=os_states.count("soon"),
                  dimensions=charts.DIMENSIONS, kinds=charts.KINDS, tags=all_tags(),
                  all_clients=distinct("client"), envs=distinct("environment"),
                  widgets=dashboard_widgets(), widget_names=WIDGETS, ranking_size=charts.RANKING_SIZE,
                  watched=watch.overview(), event_labels=watch.EVENT_LABELS, layout=dashboard_layout(),
                  kev_items=kev.exposure(), kev_exposed=kev.exposed_servers(), kev_st=kev.status(), kev_tag_id=kev_tag_id())


def dashboard_layout():
    """Saved order of the dashboard cards, charts and panels together: ["c:12", "w:errors", ...]."""
    try:
        order = json.loads(db.get_setting("dashboard_layout", "null") or "null")
    except ValueError:
        order = None
    return [k for k in order if isinstance(k, str)] if isinstance(order, list) else []


@app.post("/api/dashboard/layout")
async def dashboard_layout_save(request: Request):
    order = (await request.json()).get("order")
    if not isinstance(order, list):
        return JSONResponse({"error": "Invalid order"}, status_code=400)
    valid = [k for k in dict.fromkeys(order) if isinstance(k, str)
             and (re.fullmatch(r"c:\d+", k) or (k.startswith("w:") and k[2:] in WIDGETS))]
    db.set_setting("dashboard_layout", json.dumps(valid[:200]))
    return {"ok": True}


# Fixed dashboard blocks (below the charts): they can be removed, moved and added back
WIDGETS = {"clients": "By organization", "stale": "Longest without updates", "errors": "Errors in the last scan",
           "watch": "Followed CVEs", "kev": "Exploited vulnerabilities (KEV)"}


def dashboard_widgets():
    try:
        order = json.loads(db.get_setting("dashboard_widgets", "null") or "null")
    except ValueError:
        order = None
    if not isinstance(order, list):
        return list(WIDGETS)
    # Saved order first; every panel is always shown (any missing one goes at the end)
    order = [k for k in dict.fromkeys(order) if k in WIDGETS]
    return order + [k for k in WIDGETS if k not in order]


@app.post("/api/dashboard/widgets")
async def dashboard_widgets_save(request: Request):
    order = (await request.json()).get("order")
    if not isinstance(order, list):
        return JSONResponse({"error": "Invalid order"}, status_code=400)
    db.set_setting("dashboard_widgets", json.dumps([k for k in dict.fromkeys(order) if k in WIDGETS]))
    return {"ok": True}


# ---------- servers ----------

MULTI_FILTERS = ("client", "environment", "tag", "os_family", "os_name", "os", "upd_age", "sec", "eol",
                 "status", "containers", "support", "origin", "state")

# Chart buckets (clicking a bar opens the inventory filtered by that bucket)
_DAYS = "(julianday(lnow()) - julianday(vms.last_pkg_update))"
UPD_AGE = {"7": f"{_DAYS} < 7", "30": f"{_DAYS} >= 7 AND {_DAYS} < 30", "90": f"{_DAYS} >= 30 AND {_DAYS} < 90",
           "365": f"{_DAYS} >= 90 AND {_DAYS} < 365", "old": f"{_DAYS} >= 365",
           "unknown": "vms.last_ok_at IS NOT NULL AND vms.last_pkg_update IS NULL"}
SEC = {"0": "vms.pending_security = 0", "1-5": "vms.pending_security BETWEEN 1 AND 5",
       "6-20": "vms.pending_security BETWEEN 6 AND 20", "20+": "vms.pending_security > 20",
       "unknown": "vms.last_ok_at IS NOT NULL AND vms.pending_security IS NULL"}


def query_dict(request):
    """URL parameters; client, environment, tag, family and distribution can be repeated (multi-select)."""
    p = dict(request.query_params)
    for key in MULTI_FILTERS:
        p[key] = [v for v in request.query_params.getlist(key) if v]
    return p


def as_list(value):
    if not value:
        return []
    return [v for v in value if v] if isinstance(value, (list, tuple)) else [value]


def in_clause(column, values):
    return f"{column} IN ({','.join('?' * len(values))})"


def multi_where(params, where, args, prefix, columns=None):
    """Conditions for client / environment / tag / family / distribution (one or several values;
    "__none__" = no value). columns allows changing the column of a field (e.g. the container's one)."""
    for field in ("client", "environment", "os_family", "os_name", "os"):
        vals = as_list(params.get(field))
        if vals:
            # "os" = distribution + version, as shown in the operating systems chart
            default = (f"TRIM(COALESCE({prefix}.os_name,'') || ' ' || COALESCE({prefix}.os_version,''))"
                       if field == "os" else f"{prefix}.{field}")
            column = (columns or {}).get(field, default)
            where.append(in_clause(f"COALESCE({column},'')", vals))
            args += ["" if v == NONE_VALUE else v for v in vals]
    tags = sorted({int(t) for t in as_list(params.get("tag")) if str(t).isdigit()})
    if tags:   # several tags: the server must have all of them
        where.append(f"{prefix}.id IN (SELECT vm_id FROM vm_tags WHERE {in_clause('tag_id', tags)} "
                     f"GROUP BY vm_id HAVING COUNT(DISTINCT tag_id)=?)")
        args += [*tags, len(tags)]


def vm_filters(params):
    where, args = [], []
    if params.get("q"):
        where.append("(vms.name LIKE ? OR vms.host LIKE ? OR vms.hostname LIKE ? OR vms.os_name LIKE ? OR "
                     "vms.kernel LIKE ? OR vms.id IN "
                     "(SELECT vm_id FROM vm_tags JOIN tags ON tags.id=tag_id WHERE tags.name LIKE ?))")
        args += [f"%{params['q']}%"] * 6
    multi_where(params, where, args, "vms")
    # Exact filters; "__none__" means "no value"
    for field in ("os_version", "kernel"):
        if params.get(field):
            where.append(f"COALESCE(vms.{field},'')=?")
            args.append("" if params[field] == NONE_VALUE else params[field])
    # "never" = never scanned successfully (not attempted yet, or every attempt failed, e.g. wrong credentials)
    status_sql = {"ok": "vms.last_scan_status='ok'", "error": "vms.last_scan_status='error'",
                  "never": "vms.last_ok_at IS NULL"}
    conds = [status_sql[s] for s in as_list(params.get("status")) if s in status_sql]
    if conds:
        where.append("(" + " OR ".join(conds) + ")")
    for key, ranges in (("upd_age", UPD_AGE), ("sec", SEC)):
        conds = [ranges[v] for v in as_list(params.get(key)) if v in ranges]
        if conds:
            where.append("(" + " OR ".join(f"({c})" for c in conds) + ")")
    if params.get("never_ok"):
        where.append("vms.last_ok_at IS NULL")
    if params.get("stale_scan"):   # no successful scan in the last 7 days (same rule as the dashboard tile)
        where.append("(vms.last_ok_at IS NULL OR vms.last_ok_at < datetime(lnow(),'-7 days'))")
    if params.get("reboot") == "no":
        where.append("vms.reboot_required=0 AND vms.last_ok_at IS NOT NULL")
    elif params.get("reboot"):
        where.append("vms.reboot_required=1")
    containers = set(as_list(params.get("containers")))   # both ticked = no filter
    if containers == {"yes"}:
        where.append("vms.container_count IS NOT NULL")
    elif containers == {"no"}:
        where.append("vms.container_count IS NULL")
    return ("WHERE " + " AND ".join(where)) if where else "", args


CATALOG_KINDS = {"client": "Organizations", "environment": "Environments"}


def distinct(col):
    values = {r[0] for r in db.q(f"SELECT DISTINCT {col} FROM vms WHERE {col} IS NOT NULL AND {col}<>''")}
    if col in CATALOG_KINDS:
        values |= {r["name"] for r in db.q("SELECT name FROM catalog WHERE kind=?", (col,))}
    return sorted(values, key=str.lower)


def ensure_catalog(kind, name):
    if name:
        db.ex("INSERT OR IGNORE INTO catalog(kind, name) VALUES(?,?)", (kind, name))


@app.get("/vms")
async def vm_list(request: Request):
    p = query_dict(request)
    where, args = vm_filters(p)
    vms = db.q(f"SELECT vms.*, credentials.name cred_name FROM vms LEFT JOIN credentials ON credentials.id=credential_id "
               f"{where} ORDER BY client, name", args)
    if p.get("eol"):    # OS support status (computed from the downloaded end-of-life data)
        wanted = set(as_list(p["eol"]))
        vms = [v for v in vms if eol.os_status(v)["state"] in wanted]
    return render(request, "vms.html", vms=vms, p=p, clients=distinct("client"), envs=distinct("environment"),
                  running=collector.running, tags=all_tags(), vm_tags=tags_by_vm(),
                  pending_hostkeys=db.q1("SELECT COUNT(*) n FROM vms WHERE pending_host_key IS NOT NULL")["n"])


@app.post("/api/vms/tags")
async def api_vm_tags(request: Request):
    body = await request.json()
    ids = [int(i) for i in body.get("ids", [])]
    if not ids or not (body.get("tag_id") or body.get("name", "").strip()):
        return JSONResponse({"error": "Select servers and a tag"}, status_code=400)
    if body.get("tag_id"):
        tag_id = int(body["tag_id"])
    elif body.get("action") == "remove":   # removing a tag that does not exist must not create it
        row = db.q1("SELECT id FROM tags WHERE name=?", (body["name"].strip(),))
        if not row:
            return {"ok": True}
        tag_id = row["id"]
    else:
        tag_id = get_or_create_tag(body["name"])
    with db.tx() as c:
        if body.get("action") == "remove":
            c.executemany("DELETE FROM vm_tags WHERE vm_id=? AND tag_id=?", [(i, tag_id) for i in ids])
        else:
            c.executemany("INSERT OR IGNORE INTO vm_tags(vm_id, tag_id) VALUES(?,?)", [(i, tag_id) for i in ids])
    db.bump()
    return {"ok": True}


@app.get("/vms/export.csv")
async def vm_export(request: Request):
    where, args = vm_filters(query_dict(request))
    rows = db.q(f"SELECT * FROM vms {where} ORDER BY client, name", args)
    tmap = tags_by_vm()
    return csv_response("inventory_report.csv",
                        ["Name", "Host", "Port", "Organization", "Environment", "Tags", "Hostname", "OS", "Version",
                         "Kernel", "Architecture", "Packages", "Containers", "Pending updates", "Security updates",
                         "Reinicio requerido",
                         "Last package update", "Last successful scan", "Last scan status", "Error"],
                        [(r["name"], r["host"], r["port"], r["client"], r["environment"],
                          ", ".join(t["name"] for t in tmap.get(r["id"], [])), r["hostname"],
                          r["os_name"], r["os_version"], r["kernel"], r["arch"], r["pkg_count"],
                          "no Docker/Podman" if r["container_count"] is None else r["container_count"],
                          r["pending_updates"],
                          r["pending_security"], "yes" if r["reboot_required"] else "no", r["last_pkg_update"],
                          r["last_ok_at"], r["last_scan_status"], r["last_scan_error"]) for r in rows])


def vm_form_values(form):
    try:
        port = int(form.get("port") or 22)
    except ValueError:
        port = 22
    def pick(field):
        # Dropdown with a "+ Create new…" option that shows a text field
        value = form.get(field, "").strip()
        if value == "__new__":
            value = form.get(f"{field}_new", "").strip()[:60]
        ensure_catalog(field, value)
        return value

    return {
        "name": form.get("name", "").strip(),
        "host": form.get("host", "").strip(),
        "port": port,
        "client": pick("client"),
        "environment": pick("environment"),
        "notes": form.get("notes", "").strip(),
    }


def shared_creds():
    return db.q("SELECT id, name, username FROM credentials WHERE owner_vm_id IS NULL ORDER BY name")


def set_own_credential(vm_id, username, password, sudo_password, forget_password=False):
    """Creates or updates the server's own credential.

    Empty passwords = keep the saved ones (or, if there are none, ask for them when connecting).
    forget_password deletes the saved passwords so they are always asked for when connecting.
    """
    own = db.q1("SELECT id FROM credentials WHERE owner_vm_id=?", (vm_id,))
    fields = {"username": username}
    for col, val in (("password_enc", password), ("sudo_password_enc", sudo_password)):
        if forget_password:
            fields[col] = None
        elif val or not own:
            fields[col] = vault.encrypt(val)
    if own:
        cred_id = own["id"]
        db.ex(f"UPDATE credentials SET {', '.join(f'{k}=?' for k in fields)} WHERE id=?", (*fields.values(), cred_id))
    else:
        cred_id = db.ex(f"INSERT INTO credentials(name, owner_vm_id, created_at, {', '.join(fields)}) "
                        f"VALUES(?,?,?,{','.join('?' * len(fields))})",
                        (f"__vm{vm_id}", vm_id, db.now(), *fields.values()))
    db.ex("UPDATE vms SET credential_id=? WHERE id=?", (cred_id, vm_id))


def save_vm_credential(vm_id, form):
    mode = form.get("cred_mode")
    if mode == "own":
        username = form.get("own_username", "").strip()
        if username:
            set_own_credential(vm_id, username, form.get("own_password", ""), form.get("own_sudo_password", ""),
                               forget_password=bool(form.get("own_forget_password")))
            return
        mode = "ask"  # without a user there is nothing to save: everything is asked when connecting
    if mode == "ask":
        db.ex("UPDATE vms SET credential_id=NULL WHERE id=?", (vm_id,))
        db.ex("DELETE FROM credentials WHERE owner_vm_id=?", (vm_id,))
        ssh.session_auth.pop(vm_id, None)
        return
    cred = form.get("credential_id", "")
    db.ex("UPDATE vms SET credential_id=? WHERE id=?", (int(cred) if cred.isdigit() else None, vm_id))
    db.ex("DELETE FROM credentials WHERE owner_vm_id=?", (vm_id,))


def save_jump(vm_id, form):
    """Jump host: another inventory server the connection goes through. Loops are prevented."""
    value = form.get("jump_vm_id", "")
    jump_id = int(value) if value.isdigit() else None
    seen = {vm_id}
    current = jump_id
    while current:
        if current in seen:
            jump_id = None
            break
        seen.add(current)
        row = db.q1("SELECT jump_vm_id FROM vms WHERE id=?", (current,))
        current = row["jump_vm_id"] if row else None
    db.ex("UPDATE vms SET jump_vm_id=? WHERE id=?", (jump_id, vm_id))


def vm_form(request, vm, error=None, draft=None):
    own = db.q1("SELECT username, password_enc, sudo_password_enc FROM credentials WHERE owner_vm_id=?",
                (vm["id"],)) if vm else None
    jumps = db.q("SELECT id, name, host, client FROM vms WHERE id<>? ORDER BY client, name", (vm["id"] if vm else 0,))
    return render(request, "vm_form.html", vm=vm, own=own, creds=shared_creds(), clients=distinct("client"), jumps=jumps,
                  envs=distinct("environment"), tags=all_tags(), error=error, draft=draft,
                  vm_tag_ids={t["id"] for t in tags_by_vm().get(vm["id"], [])} if vm else set())


def find_duplicate(client, host, port, exclude_id=None):
    """Same IP/hostname and port within the same client (different clients are allowed)."""
    return db.q1("SELECT id, name FROM vms WHERE COALESCE(client,'')=? AND host=? COLLATE NOCASE AND port=? "
                 "AND id<>?", (client or "", host, port, exclude_id or 0))


def duplicate_message(dup, v):
    return (f"The server “{dup['name']}” already exists with {v['host']}:{v['port']} in organization "
            f"“{v['client'] or '(no organization)'}”. Check the IP or the organization.")


@app.get("/vms/new")
async def vm_new(request: Request):
    return vm_form(request, None)


@app.post("/vms/new")
async def vm_create(request: Request):
    form = await request.form()
    v = vm_form_values(form)
    if not v["name"] or not v["host"]:
        return redirect("/vms/new")
    dup = find_duplicate(v["client"], v["host"], v["port"])
    if dup:
        return vm_form(request, None, error=duplicate_message(dup, v), draft=v)
    vm_id = db.ex("INSERT INTO vms(name, host, port, client, environment, notes, created_at) VALUES(?,?,?,?,?,?,?)",
                  (*v.values(), db.now()))
    save_vm_credential(vm_id, form)
    save_jump(vm_id, form)
    set_vm_tags(vm_id, form.getlist("tag_ids"), form.get("new_tags", ""))
    db.bump()
    db.audit("vm_creada", f"{v['name']} ({v['host']})")
    return redirect(f"/vms/{vm_id}")


def transfer_page(request, **ctx):
    return render(request, "import.html", creds=shared_creds(), columns=transfer.COLUMNS, clients=distinct("client"),
                  tags=all_tags(), total=db.q1("SELECT COUNT(*) n FROM vms")["n"], **ctx)


def file_response(content, filename, media_type):
    return Response(content, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


@app.get("/vms/import")
async def vm_import_form(request: Request):
    return transfer_page(request)


@app.get("/vms/import/template.{fmt}")
async def vm_import_template(fmt: str):
    rows = [{"nombre": "web01-pro", "host": "10.0.0.10", "puerto": "22", "cliente": "ClienteA", "entorno": "PRO",
             "etiquetas": "web, dmz", "usuario": "analista", "password": "CambiaEsto123"},
            {"nombre": "db01-pro", "host": "10.0.0.11", "cliente": "ClienteA", "entorno": "PRO", "etiquetas": "bbdd",
             "credential": "clienteA-analista", "notas": "Uses the shared credential"}]
    if fmt == "csv":
        return file_response(transfer.write_csv(rows), "servers_template.csv", "text/csv; charset=utf-8")
    return file_response(transfer.write_xlsx(rows, False), "servers_template.xlsx", XLSX)


def import_rows(rows, update):
    creds = {r["name"].lower(): r["id"] for r in shared_creds()}
    # A server is "the same" if client + host + port match (different clients may reuse a private IP)
    existing = {((r["client"] or "").lower(), r["host"].lower(), r["port"]): r["id"]
                for r in db.q("SELECT id, client, host, port FROM vms")}
    tmap = tags_by_vm()
    added = updated = skipped = 0
    errors = []
    for n, row in rows:
        host = row.get("host", "")
        if not host:
            errors.append(f"Row {n}: missing host (IP), skipped")
            continue
        port_txt = row.get("puerto", "") or "22"
        if not port_txt.isdigit() or not 0 < int(port_txt) < 65536:
            errors.append(f"Row {n}: invalid port '{port_txt}', skipped")
            continue
        port = int(port_txt)
        key = (row.get("cliente", "").lower(), host.lower(), port)
        vm_id = existing.get(key)
        if vm_id and not update:
            skipped += 1
            continue
        fields = {col: row[key] for key, col in (("nombre", "name"), ("cliente", "client"), ("entorno", "environment"),
                                                  ("notas", "notes")) if row.get(key)}
        ensure_catalog("client", fields.get("client"))
        ensure_catalog("environment", fields.get("environment"))
        if vm_id:
            if fields:
                db.ex(f"UPDATE vms SET {', '.join(f'{k}=?' for k in fields)} WHERE id=?", (*fields.values(), vm_id))
            updated += 1
        else:
            fields.setdefault("name", host)
            fields.update(host=host, port=port, created_at=db.now())
            vm_id = db.ex(f"INSERT INTO vms({', '.join(fields)}) VALUES({', '.join('?' * len(fields))})",
                          tuple(fields.values()))
            existing[key] = vm_id
            added += 1

        cred_name = row.get("credential", "")
        if cred_name and cred_name.lower() in creds:
            db.ex("UPDATE vms SET credential_id=? WHERE id=?", (creds[cred_name.lower()], vm_id))
            db.ex("DELETE FROM credentials WHERE owner_vm_id=?", (vm_id,))
        elif row.get("usuario"):
            set_own_credential(vm_id, row["usuario"], row.get("password", ""), row.get("sudo_password", ""))
        elif cred_name:
            errors.append(f"Row {n}: credential '{cred_name}' does not exist; the server's credential was not changed")

        if row.get("etiquetas"):
            set_vm_tags(vm_id, [t["id"] for t in tmap.get(vm_id, [])], row["etiquetas"])
    db.bump()
    return {"added": added, "updated": updated, "skipped": skipped, "errors": errors}


@app.post("/vms/import")
async def vm_import(request: Request):
    form = await request.form()
    upload = form.get("file")
    name = getattr(upload, "filename", "") or ""
    if not name.lower().endswith((".xlsx", ".xlsm", ".csv", ".txt")):
        return transfer_page(request, error="Upload an Excel (.xlsx) or CSV file.")
    try:
        rows = transfer.read_rows(name, await upload.read())
    except Exception as e:
        return transfer_page(request, error=f"Could not read the file: {e}")
    result = import_rows(rows, form.get("mode") == "update")
    db.audit("importacion", f"{name}: {result['added']} added, {result['updated']} updated, "
                            f"{result['skipped']} already existed")
    return transfer_page(request, result=result)


@app.post("/vms/export")
async def vm_export_full(request: Request):
    form = await request.form()
    with_pw = bool(form.get("with_passwords"))
    if with_pw and not await check_master(form.get("master_password", "")):
        return transfer_page(request, error="Wrong master password: nothing was exported.")
    where, args = vm_filters({k: form.get(k, "") for k in ("client", "tag")})
    tmap = tags_by_vm()
    rows = []
    for v in db.q(f"""SELECT vms.*, c.name cred_name, c.username cred_user, c.owner_vm_id cred_own,
                      c.password_enc, c.sudo_password_enc FROM vms LEFT JOIN credentials c ON c.id=vms.credential_id
                      {where} ORDER BY vms.client, vms.name""", args):
        r = {"nombre": v["name"], "host": v["host"], "puerto": v["port"], "cliente": v["client"] or "",
             "entorno": v["environment"] or "", "notas": v["notes"] or "", "usuario": v["cred_user"] or "",
             "etiquetas": ", ".join(t["name"] for t in tmap.get(v["id"], [])),
             "credential": v["cred_name"] if v["cred_name"] and not v["cred_own"] else ""}
        if with_pw:
            r["password"] = vault.decrypt(v["password_enc"]) or ""
            r["sudo_password"] = vault.decrypt(v["sudo_password_enc"]) or ""
        rows.append(r)
    db.audit("exportacion", f"{len(rows)} servers{' WITH PASSWORDS' if with_pw else ''}")
    stamp = f"{datetime.now(db.TZ):%Y%m%d_%H%M}"
    if form.get("format") == "csv":
        return file_response(transfer.write_csv(rows), f"servers_{stamp}.csv", "text/csv; charset=utf-8")
    return file_response(transfer.write_xlsx(rows, with_pw), f"servers_{stamp}.xlsx", XLSX)


@app.get("/vms/{vm_id}")
async def vm_detail(request: Request, vm_id: int):
    vm = db.q1("SELECT vms.*, credentials.name cred_name, credentials.username cred_user, credentials.owner_vm_id "
               "cred_own FROM vms LEFT JOIN credentials ON credentials.id=credential_id WHERE vms.id=?", (vm_id,))
    if not vm:
        return redirect("/vms")
    jump = db.q1("SELECT id, name, host FROM vms WHERE id=?", (vm["jump_vm_id"],)) if vm["jump_vm_id"] else None
    um = unmanaged_rows(vm_id)
    return render(request, "vm_detail.html", vm=vm, vm_tags=tags_by_vm().get(vm_id, []), jump=jump,
                  unmanaged=[u for u in um if not u["ignored"]],
                  unmanaged_ignored=sum(1 for u in um if u["ignored"]),
                  changes_total=db.q1("SELECT COUNT(*) n FROM package_changes WHERE vm_id=?", (vm_id,))["n"],
                  kev_items=kev.exposure(vm_id=vm_id), state_labels=cve.STATE_LABELS,
                  eol_os=eol.os_status(vm), eol_apps=eol.app_status(vm_id, vm["os_id"]), eol_ready=eol.last_update() is not None,
                  packages=db.q("SELECT * FROM packages WHERE vm_id=? ORDER BY container IS NOT NULL, container, name",
                                (vm_id,)),
                  containers=db.q("SELECT * FROM containers WHERE vm_id=? ORDER BY state<>'running', name", (vm_id,)),
                  ports=db.q("SELECT * FROM ports WHERE vm_id=? ORDER BY port", (vm_id,)),
                  services=db.q("SELECT name FROM services WHERE vm_id=? ORDER BY name", (vm_id,)),
                  changes=db.q("SELECT pc.*, sh.finished_at FROM package_changes pc JOIN scan_history sh "
                               "ON sh.id=pc.scan_id WHERE pc.vm_id=? ORDER BY sh.id DESC, pc.name LIMIT 2000", (vm_id,)),
                  history=db.q("SELECT * FROM scan_history WHERE vm_id=? ORDER BY id DESC LIMIT 300", (vm_id,)),
                  running=collector.running)


@app.get("/vms/{vm_id}/edit")
async def vm_edit_form(request: Request, vm_id: int):
    vm = db.q1("SELECT * FROM vms WHERE id=?", (vm_id,))
    if not vm:
        return redirect("/vms")
    return vm_form(request, vm)


@app.post("/vms/{vm_id}/edit")
async def vm_edit(request: Request, vm_id: int):
    form = await request.form()
    v = vm_form_values(form)
    if not v["name"] or not v["host"]:
        return vm_form(request, db.q1("SELECT * FROM vms WHERE id=?", (vm_id,)), error="Name and IP/hostname are required",
                       draft=v)
    dup = find_duplicate(v["client"], v["host"], v["port"], vm_id)
    if dup:
        return vm_form(request, db.q1("SELECT * FROM vms WHERE id=?", (vm_id,)), error=duplicate_message(dup, v),
                       draft=v)
    old = db.q1("SELECT host, port, jump_vm_id FROM vms WHERE id=?", (vm_id,))
    db.ex("UPDATE vms SET name=?, host=?, port=?, client=?, environment=?, notes=? WHERE id=?", (*v.values(), vm_id))
    save_vm_credential(vm_id, form)
    save_jump(vm_id, form)
    set_vm_tags(vm_id, form.getlist("tag_ids"), form.get("new_tags", ""))
    if old and (old["host"], old["port"]) != (v["host"], v["port"]):
        db.ex("UPDATE vms SET host_key=NULL, pending_host_key=NULL WHERE id=?", (vm_id,))
    db.bump()
    db.audit("vm_editada", v["name"])
    return redirect(f"/vms/{vm_id}")


@app.post("/vms/{vm_id}/delete")
async def vm_delete(request: Request, vm_id: int):
    vm = db.q1("SELECT name FROM vms WHERE id=?", (vm_id,))
    db.ex("DELETE FROM vms WHERE id=?", (vm_id,))
    db.ex("DELETE FROM credentials WHERE owner_vm_id=?", (vm_id,))
    db.ex("UPDATE vms SET jump_vm_id=NULL WHERE jump_vm_id=?", (vm_id,))  # servers that used it as a jump host
    db.bump()
    db.audit("vm_eliminada", vm["name"] if vm else str(vm_id))
    return redirect("/vms")


def accept_hostkeys(ids):
    accepted = 0
    for vm in db.q(f"SELECT id, name, host, pending_host_key FROM vms WHERE id IN ({','.join('?' * len(ids))}) "
                   "AND pending_host_key IS NOT NULL", ids) if ids else []:
        db.ex("UPDATE vms SET host_key=pending_host_key, pending_host_key=NULL WHERE id=?", (vm["id"],))
        db.audit("hostkey_aceptada", f"{vm['name']} ({vm['host']}) {fingerprint(vm['pending_host_key'])}")
        accepted += 1
    db.bump()
    return accepted


@app.post("/vms/{vm_id}/accept-hostkey")
async def vm_accept_hostkey(vm_id: int):
    accept_hostkeys([vm_id])
    return redirect(f"/vms/{vm_id}")


@app.post("/vms/{vm_id}/reject-hostkey")
async def vm_reject_hostkey(vm_id: int):
    vm = db.q1("SELECT name, host FROM vms WHERE id=?", (vm_id,))
    db.ex("UPDATE vms SET pending_host_key=NULL WHERE id=?", (vm_id,))
    db.audit("hostkey_rechazada", f"{vm['name']} ({vm['host']})" if vm else str(vm_id))
    return redirect(f"/vms/{vm_id}")


@app.get("/hostkeys")
async def hostkeys_page(request: Request):
    pending = db.q("SELECT id, name, host, port, client, pending_host_key FROM vms WHERE pending_host_key IS NOT NULL "
                   "ORDER BY client, name")
    return render(request, "hostkeys.html", pending=pending, msg=flash_text(request))


@app.post("/hostkeys/accept")
async def hostkeys_accept(request: Request):
    form = await request.form()
    n = accept_hostkeys([int(i) for i in form.getlist("ids") if i.isdigit()])
    return flash("/hostkeys", "hostkeys_accepted", n=n)


@app.post("/settings/hostkeys")
async def settings_hostkeys(request: Request):
    form = await request.form()
    if form.get("hostkey_policy") in ("confirm", "auto"):
        db.set_setting("hostkey_policy", form["hostkey_policy"])
    upload = form.get("known_hosts_file")
    text = form.get("known_hosts", "")
    if upload is not None and getattr(upload, "filename", ""):
        text = (await upload.read()).decode("utf-8", "replace")
    if text.strip() or form.get("clear_known_hosts"):
        if text.strip():
            try:
                asyncssh.import_known_hosts(text)
            except Exception as e:
                return settings_view(request, error=f"Invalid known_hosts: {e}")
        db.set_setting("known_hosts", text if not form.get("clear_known_hosts") else "")
    # Servers with a pending fingerprint that are in known_hosts are resolved right away
    resolved = 0
    for vm in db.q("SELECT id, name, host, port FROM vms WHERE host_key IS NULL"):
        key = ssh.known_hosts_key(vm["host"], vm["port"] or 22)
        if key:
            db.ex("UPDATE vms SET host_key=?, pending_host_key=NULL WHERE id=?", (key, vm["id"]))
            resolved += 1
    db.audit("huellas_config", f"policy {db.get_setting('hostkey_policy', 'confirm')}, {resolved} servers resolved via known_hosts")
    return flash("/settings", "known_hosts_saved", "#hostkeys", n=resolved)


@app.post("/vms/{vm_id}/reset-hostkey")
async def vm_reset_hostkey(request: Request, vm_id: int):
    vm = db.q1("SELECT name FROM vms WHERE id=?", (vm_id,))
    db.ex("UPDATE vms SET host_key=NULL WHERE id=?", (vm_id,))
    db.audit("hostkey_reset", vm["name"] if vm else str(vm_id))
    return redirect(f"/vms/{vm_id}")


@app.get("/vms/{vm_id}/terminal")
async def vm_terminal(request: Request, vm_id: int):
    vm = db.q1("SELECT * FROM vms WHERE id=?", (vm_id,))
    if not vm:
        return redirect("/vms")
    become = request.query_params.get("become", "")
    return render(request, "terminal.html", vm=vm, become=become, need=ssh.needs(vm),
                  vm_tags=tags_by_vm().get(vm_id, []),
                  stepup=not stepup_valid(), safe=safety.enabled(), safe_rules=safety.js_rules())


@app.websocket("/ws/terminal/{vm_id}")
async def ws_terminal(ws: WebSocket, vm_id: int):
    if not same_origin(ws.headers) or not valid_session(ws):
        await ws.close(code=4401)
        return
    await ws.accept()
    lang = ws.cookies.get(LANG_COOKIE)
    i18n.current.set(lang if lang in i18n.LANGS else "en")
    become = ws.query_params.get("become") or None
    first = None
    if not stepup_valid():
        # Every terminal asks for the master password: the first message must include it
        try:
            first = json.loads(await asyncio.wait_for(ws.receive_text(), 300))
        except Exception:
            await ws.close()
            return
        if "master_password" not in first:
            # The page was opened while the 5-minute confirmation was valid and it expired before connecting:
            # not a wrong password, the page has to ask for it
            await ws.send_bytes(("\r\n\x1b[33m" + i18n._("The master password confirmation expired: reload the page to enter it.")
                                 + "\x1b[0m\r\n").encode())
            await ws.close()
            return
        if not await stepup(first.get("master_password", ""), f"terminal sudo su - {become}" if become else "terminal"):
            await ws.send_bytes(("\r\n\x1b[31m" + i18n._("Wrong master password") + "\x1b[0m\r\n").encode())
            await ws.close()
            return
    await terminal.session(ws, vm_id, become, first)


# ---------- file panel (SFTP over the terminal connection) ----------

def files_error(e):
    return JSONResponse({"error": str(e)}, status_code=400)


def files_root(sid):
    """The file panel works as root when its terminal is a "sudo su -" (root) one."""
    return terminal.ACTIVE.get(sid, {}).get("become") == "root"


def files_tag(s, root):
    return f"{s['vm_name']}" + (" (root)" if root else "")


@app.get("/api/files/{sid}/list")
async def files_list(request: Request, sid: str, path: str = ""):
    root = files_root(sid)   # the root terminal already required the master password
    try:
        result = await files.listdir(sid, path, root)
    except files.FilesError as e:
        return files_error(e)
    if root and not path:
        db.audit("ficheros_root", f"{result['vm']}: file panel as root")
    return result


@app.get("/api/files/{sid}/download")
async def files_download(request: Request, sid: str, path: str):
    root = files_root(sid)
    try:
        s, f = await files.open_for_download(sid, path, root)
    except files.FilesError as e:
        return files_error(e)
    db.audit("fichero_descargado", f"{files_tag(s, root)}: {path}")
    name = posixpath.basename(path) or "fichero"
    return StreamingResponse(files.iter_file(f), media_type="application/octet-stream",
                             headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}"})


@app.post("/api/files/{sid}/upload")
async def files_upload(request: Request, sid: str):
    if not stepup_valid():
        return {"stepup": True}
    root = files_root(sid)
    form = await request.form()
    overwrite = bool(form.get("overwrite"))
    if overwrite and safety.enabled():
        return files_error("Safe mode: overwriting files is not allowed")
    done = []
    try:
        for up in form.getlist("files"):
            s, dest = await files.upload(sid, form.get("path", "."), up.filename, up, overwrite, root)
            db.audit("fichero_subido", f"{files_tag(s, root)}: {dest}")
            done.append(dest)
    except files.FilesError as e:
        return JSONResponse({"error": str(e), "done": done}, status_code=400)
    return {"done": done}


@app.post("/api/files/{sid}/mkdir")
async def files_mkdir(request: Request, sid: str):
    if not stepup_valid():
        return {"stepup": True}
    root = files_root(sid)
    path = (await request.json()).get("path", "")
    try:
        s = await files.mkdir(sid, path, root)
    except files.FilesError as e:
        return files_error(e)
    db.audit("carpeta_creada", f"{files_tag(s, root)}: {path}")
    return {"ok": True}


@app.post("/api/files/{sid}/delete")
async def files_delete(request: Request, sid: str):
    if safety.enabled():
        return files_error("Safe mode: deleting files is not allowed (disable it in Settings if you need to)")
    if not stepup_valid():
        return {"stepup": True}
    root = files_root(sid)
    path = (await request.json()).get("path", "")
    try:
        s = await files.delete(sid, path, root)
    except files.FilesError as e:
        return files_error(e)
    db.audit("fichero_borrado", f"{files_tag(s, root)}: {path}")
    return {"ok": True}


# ---------- scans ----------

def runtime_auth(ids, body):
    """Checks which servers have no saved user or password.

    If something is missing and the browser has not sent it yet, returns (None, list of servers to ask for).
    If it has been sent ("auth"), returns ({vm_id: typed credentials}, None). What was typed
    is only kept in memory if "remember" is checked.
    """
    missing = []
    for vm in db.q(f"SELECT * FROM vms WHERE id IN ({','.join('?' * len(ids))})", ids) if ids else []:
        need = ssh.needs(vm)
        if need:
            missing.append({"id": vm["id"], "name": vm["name"], "host": vm["host"], "missing": need})
    if not missing:
        return {}, None
    auth = body.get("auth")
    if not auth:
        return None, missing
    typed = {k: (auth.get(k) or "") for k in ("username", "password", "sudo_password")}
    if auth.get("remember"):
        for m in missing:
            ssh.remember(m["id"], typed)
    return {m["id"]: typed for m in missing}, None


@app.post("/api/scan")
async def api_scan(request: Request):
    body = await request.json()
    if body.get("all"):
        ids = [r["id"] for r in db.q("SELECT id FROM vms")]
    elif "client" in body:
        # One or several clients ("" or "__none__" = no client)
        clients = body["client"] if isinstance(body["client"], list) else [body["client"]]
        clients = ["" if c == NONE_VALUE else c for c in clients]
        ids = [r["id"] for r in db.q(f"SELECT id FROM vms WHERE {in_clause('COALESCE(client,\'\')', clients)}",
                                     clients)] if clients else []
    else:
        ids = [int(i) for i in body.get("ids", [])]
    exclude = {int(i) for i in body.get("exclude", [])}
    ids = [i for i in ids if i not in collector.running and i not in exclude]
    if exclude and not ids:
        return {"started": 0, "error": "After skipping those servers there is nothing left to scan."}
    overrides, missing = runtime_auth(ids, body)
    if missing:
        return {"started": 0, "need_auth": missing}
    n = collector.start_scans(ids, overrides)
    if n:
        db.audit("escaneo", f"{n} servers")
    return {"started": n}


@app.get("/api/activity")
async def api_activity():
    """What is running right now: scans, remote executions and open terminals."""
    scans = []
    if collector.running:
        ids = list(collector.running)
        names = {r["id"]: r["name"] for r in db.q(f"SELECT id, name FROM vms WHERE id IN ({','.join('?' * len(ids))})", ids)}
        scans = [{"id": i, "name": names.get(i, str(i)), "state": s} for i, s in collector.running.items()]
    running_jobs = [dict(r) for r in db.q("""SELECT j.id, j.command, j.target_count,
        SUM(r.status NOT IN ('pending','running')) done FROM jobs j JOIN job_results r ON r.job_id=j.id
        WHERE j.finished_at IS NULL GROUP BY j.id ORDER BY j.id""")]
    terms = [{"vm_id": s["vm_id"], "vm_name": s["vm_name"], "since": s["since"], "become": s["become"]}
             for s in terminal.ACTIVE.values()]
    return {"scans": scans, "jobs": running_jobs, "terminals": terms}


@app.get("/api/scan/status")
async def api_scan_status():
    return {"running": {str(k): v for k, v in collector.running.items()}}


# ---------- credentials ----------

@app.get("/credentials")
async def cred_list(request: Request):
    creds = db.q("""SELECT c.*, (SELECT COUNT(*) FROM vms WHERE credential_id=c.id) vm_count
                    FROM credentials c WHERE owner_vm_id IS NULL ORDER BY name""")
    own = db.q1("SELECT COUNT(*) n FROM credentials WHERE owner_vm_id IS NOT NULL")["n"]
    return render(request, "credentials.html", creds=creds, own_count=own)


@app.get("/credentials/new")
async def cred_new(request: Request):
    return render(request, "credential_form.html", cred=None)


@app.get("/credentials/{cred_id}/edit")
async def cred_edit_form(request: Request, cred_id: int):
    return render(request, "credential_form.html", cred=db.q1("SELECT * FROM credentials WHERE id=?", (cred_id,)))


async def _save_cred(request, cred_id=None):
    form = await request.form()
    name, username = form.get("name", "").strip(), form.get("username", "").strip()
    if not name or not username:
        return render(request, "credential_form.html", cred=None, error="Name and user are required.")
    fields = {"name": name, "username": username, "notes": form.get("notes", "").strip()}
    key_file = form.get("private_key_file")
    key_text = form.get("private_key", "").strip()
    if key_file is not None and getattr(key_file, "filename", ""):
        key_text = (await key_file.read()).decode("utf-8", "replace").strip()
    secrets_in = {"password_enc": form.get("password", ""), "private_key_enc": key_text,
                  "key_passphrase_enc": form.get("key_passphrase", ""),
                  "sudo_password_enc": form.get("sudo_password", "")}
    for col, val in secrets_in.items():
        if val or cred_id is None:
            fields[col] = vault.encrypt(val)
    for col in ("password_enc", "private_key_enc", "key_passphrase_enc", "sudo_password_enc"):
        if form.get(f"clear_{col}"):
            fields[col] = None
    try:
        if cred_id is None:
            fields["created_at"] = db.now()
            db.ex(f"INSERT INTO credentials({', '.join(fields)}) VALUES({', '.join('?' * len(fields))})",
                  tuple(fields.values()))
            db.audit("credencial_creada", name)
        else:
            db.ex(f"UPDATE credentials SET {', '.join(f'{k}=?' for k in fields)} WHERE id=?",
                  (*fields.values(), cred_id))
            db.audit("credencial_editada", name)
    except sqlite3.IntegrityError:
        cred = db.q1("SELECT * FROM credentials WHERE id=?", (cred_id,)) if cred_id else None
        return render(request, "credential_form.html", cred=cred, error=f"A credential named “{name}” already exists.")
    return redirect("/credentials")


@app.post("/credentials/new")
async def cred_create(request: Request):
    return await _save_cred(request)


@app.post("/credentials/{cred_id}/edit")
async def cred_edit(request: Request, cred_id: int):
    return await _save_cred(request, cred_id)


@app.post("/credentials/{cred_id}/delete")
async def cred_delete(request: Request, cred_id: int):
    c = db.q1("SELECT name FROM credentials WHERE id=?", (cred_id,))
    db.ex("DELETE FROM credentials WHERE id=?", (cred_id,))
    db.audit("credencial_eliminada", c["name"] if c else str(cred_id))
    return redirect("/credentials")


@app.post("/api/stepup")
async def api_stepup(request: Request):
    body = await request.json()
    if await stepup(body.get("password", ""), body.get("what", "")[:100]):
        return {"ok": True}
    return JSONResponse({"error": "Wrong master password"}, status_code=403)


@app.post("/api/credentials/{cred_id}/reveal")
async def cred_reveal(cred_id: int):
    if not stepup_valid():
        return {"stepup": True}
    c = db.q1("SELECT * FROM credentials WHERE id=?", (cred_id,))
    if not c:
        return JSONResponse({"error": "Not found"}, status_code=404)
    db.audit("credencial_revelada", c["name"])
    return {"password": vault.decrypt(c["password_enc"]) or "", "sudo_password": vault.decrypt(c["sudo_password_enc"]) or ""}


# ---------- search ----------

def run_search(p):
    pkg = (p.get("pkg") or "").strip()
    if not pkg:
        return []
    where = ["p.name = ?" if p.get("exact") else "p.name LIKE ?"]
    args = [pkg if p.get("exact") else f"%{pkg}%"]
    # Family and distribution are those of where the package is: the container's or the host's
    multi_where(p, where, args, "v", {"os_family": "c.os_family, v.os_family", "os_name": "c.os_name, v.os_name"})
    if p.get("where") == "host":
        where.append("p.container IS NULL")
    elif p.get("where") == "containers":
        where.append("p.container IS NOT NULL")
    rows = db.q(f"""SELECT v.id vm_id, v.name vm_name, v.host, v.client, v.environment, v.last_ok_at,
                    COALESCE(c.os_name, v.os_name) os_name, COALESCE(c.os_version, v.os_version) os_version,
                    CASE WHEN p.source='probe' THEN '' ELSE COALESCE(c.os_family, v.os_family) END os_family,
                    p.name, p.version, p.arch, p.source, p.container, p.vendor, c.image, v.os_id
                    FROM packages p JOIN vms v ON v.id=p.vm_id
                    LEFT JOIN containers c ON c.vm_id=p.vm_id AND c.name=p.container
                    WHERE {' AND '.join(where)}
                    ORDER BY v.client, v.name, p.container IS NOT NULL, p.container, p.name LIMIT 20000""", args)
    op, ver = p.get("op"), (p.get("ver") or "").strip()
    out = []
    for r in rows:
        if not versions.matches(r["version"], op, ver, r["os_family"]):
            continue
        r = dict(r)
        # End of life of the package (only products tracked by endoflife.date) and who built it
        product = eol.product_for(r["name"])
        st = eol.status(product, r["version"]) if product else {"state": "none", "eol": None, "cycle": None}
        third = eol.third_party(r["os_id"], r) if not r["container"] else None
        r.update(eol_product=product, eol_state=st["state"], eol_date=st["eol"], eol_cycle=st["cycle"],
                 origin="third" if third else "distro" if third is False else "unknown")
        out.append(r)
    support, origin = as_list(p.get("support")), as_list(p.get("origin"))
    return [r for r in out if (not support or r["eol_state"] in support) and (not origin or r["origin"] in origin)]


@app.get("/search")
async def search(request: Request):
    p = query_dict(request)
    results = run_search(p) if p.get("pkg") else None
    affected = len({r["vm_id"] for r in results}) if results else 0
    return render(request, "search.html", p=p, results=results, affected=affected, clients=distinct("client"),
                  envs=distinct("environment"), tags=all_tags(), qs=urlencode(p, doseq=True))


# ---------- CVE lookup ----------

async def cve_result(cve_id, refresh=False):
    """Vendor data for the CVE (cached a few hours) and its comparison with the inventory."""
    data = None if refresh else cve.cached(cve_id)
    if not data:
        fetched = await asyncio.to_thread(cve.fetch, cve_id, db.get_setting("http_proxy", ""), cve.inventory_families())
        answered = any(s["error"] is None for s in fetched["sources"].values())
        data = cve.store(cve_id, fetched) if answered else {**fetched, "fetched_at": None}
    if not cve.kev_loaded()[0]:          # first lookup before the daily download: get the KEV catalog now
        catalog, _ = await asyncio.to_thread(cve.download_kev, db.get_setting("http_proxy", ""))
        if catalog:
            cve.store_kev(catalog)
    results = cve.evaluate(cve.rules_of(data), cve.vendor_data(data))
    sources = [(cve.SOURCE_NAMES[k], "error" if s["error"] else "found" if s["data"] else "none", s["error"])
               for k, s in data["sources"].items()]
    return data, results, sources


def cve_filter(results, p):
    """Filters of the CVE page: status, operating system and organization (several values each)."""
    states, oses, orgs = as_list(p.get("state")), as_list(p.get("os")), as_list(p.get("client"))
    return [r for r in results
            if (not states or r["state"] in states) and (not oses or r["os"] in oses)
            and (not orgs or (r["client"] or NONE_VALUE) in orgs)]


@app.get("/cve")
async def cve_page(request: Request):
    p = query_dict(request)
    raw = (p.get("id") or "").strip()
    cve_id = cve.normalize(raw)
    ctx = {"p": p, "cve_id": cve_id, "error": None, "results": None}
    if raw and not cve_id:
        ctx["error"] = "Write a CVE ID like CVE-2024-6387"
    elif cve_id:
        data, results, sources = await cve_result(cve_id, refresh=bool(p.get("refresh")))
        if p.get("refresh") or not {k for k, v in p.items() if v} - {"id"}:   # the lookup itself, not every filter change on it
            db.audit("cve_consulta", cve_id)
        shown = cve_filter(results, p)
        counts = {s: len({(r["vm_id"]) for r in results if r["state"] == s}) for s in cve.STATES}
        ctx.update(state_options=[(s, cve.STATE_LABELS[s]) for s in cve.STATES if counts[s]],
                   os_options=[(o, o) for o in sorted({r["os"] for r in results})],
                   org_options=[(c or NONE_VALUE, c or "(no organization)")
                                for c in sorted({r["client"] or "" for r in results})])
        ctx.update(results=shown, all_count=len(results), counts=counts, sources=sources, info=cve.info_of(data),
                   vendor=cve.vendor_summary(data), unevaluated=cve.unevaluated(data),
                   watched=watch.get(cve_id), watch_history=watch.history(cve_id, limit=200),   # paged on the page
                   watch_events=watch.events(cve_id, limit=200), event_labels=watch.EVENT_LABELS,
                   kev=cve.kev_info(cve_id), kev_loaded=cve.kev_loaded(), epss=kev.epss(cve_id), fetched_at=data.get("fetched_at"),
                   missing_sources=cve.missing_sources(), qs=urlencode(p, doseq=True),
                   vulnerable_ids=sorted({r["vm_id"] for r in shown      # respects the filters
                                          if r["state"] in cve.BAD_STATES}))
    return render(request, "cve.html", states=cve.STATE_LABELS, **ctx)


# ---------- followed CVEs ----------

async def check_watch(cve_id):
    """Asks the sources again (no cache) and records the result and its changes."""
    data, results, _ = await cve_result(cve_id, refresh=True)
    return watch.record(cve_id, results, cve._failed(data["sources"]))


# ---------- software that no package installed ----------

def unmanaged_app(path):
    """Application a path belongs to: /opt/jira/jre/bin/java -> /opt/jira; /usr/local/bin/x -> itself."""
    parts = path.split("/")
    return "/".join(parts[:3]) if len(parts) > 3 and parts[1] in ("opt", "srv") else path


def probe_for(path, probes):
    """Name of the version probe that already covers this program (same executable name), or None."""
    return probes.get(path.rsplit("/", 1)[-1])


def ignored_apps():
    return {r["app"] for r in db.q("SELECT app FROM unmanaged_ignored")}


def unmanaged_rows(vm_id=None):
    probes = {r["bin"]: r["name"] for r in db.q("SELECT name, bin FROM probes WHERE enabled=1")}
    ignored = ignored_apps()
    sql = ("SELECT u.vm_id, u.path, u.running, v.name vm_name, v.client FROM unmanaged u JOIN vms v ON v.id=u.vm_id"
           + (" WHERE u.vm_id=?" if vm_id else "") + " ORDER BY u.running DESC, u.path")
    return [{**dict(r), "app": unmanaged_app(r["path"]), "exe": r["path"].rsplit("/", 1)[-1],
             "probe": probe_for(r["path"], probes), "ignored": unmanaged_app(r["path"]) in ignored}
            for r in db.q(sql, (vm_id,) if vm_id else ())]


@app.post("/software/unmanaged/ignore")
async def unmanaged_ignore(request: Request):
    """Hides (or shows again) an application of the unmanaged software list, on every server."""
    form = await request.form()
    app_key = (form.get("app") or "").strip()[:500]
    if app_key.startswith("/"):
        if form.get("undo"):
            db.ex("DELETE FROM unmanaged_ignored WHERE app=?", (app_key,))
            db.audit("software_ignorado", f"{app_key} shown again")
        else:
            db.ex("INSERT OR IGNORE INTO unmanaged_ignored(app, ignored_at) VALUES(?,?)", (app_key, db.now()))
            db.audit("software_ignorado", f"{app_key} ignored")
    back = form.get("back") or "/software/unmanaged"
    return redirect(back if back.startswith("/") and not back.startswith("//") else "/software/unmanaged")


@app.get("/software/unmanaged")
async def unmanaged_page(request: Request):
    """Every server's software installed outside the packages, grouped by application.
    Ignored applications are listed apart (?show=ignored)."""
    show_ignored = request.query_params.get("show") == "ignored"
    groups = {}
    for r in unmanaged_rows():
        if r["ignored"] != show_ignored:
            continue
        g = groups.setdefault(r["app"], {"app": r["app"], "servers": {}, "exes": {}, "running": set(),
                                         "probes": set()})
        g["servers"][r["vm_id"]] = r["vm_name"]
        g["exes"][r["exe"]] = r["path"]
        if r["running"]:
            g["running"].add(r["vm_id"])
        if r["probe"]:
            g["probes"].add(r["probe"])
    apps = sorted(groups.values(), key=lambda g: (-len(g["running"]), -len(g["servers"]), g["app"]))
    scanned = db.q1("SELECT COUNT(DISTINCT vm_id) n FROM unmanaged")["n"]
    present = {unmanaged_app(r["path"]) for r in db.q("SELECT DISTINCT path FROM unmanaged")}
    return render(request, "unmanaged.html", apps=apps, scanned=scanned, show_ignored=show_ignored,
                  n_ignored=len(ignored_apps() & present), n_pending=len(present - ignored_apps()))


@app.get("/cve/watch")
async def cve_watch_page(request: Request):
    return render(request, "cve_watch.html", watched=watch.overview(),
                  events=watch.events(limit=40), event_labels=watch.EVENT_LABELS)


def kev_tag_id():
    row = db.q1("SELECT id FROM tags WHERE name=?", (kev.TAG,))
    return row["id"] if row else None


@app.get("/cve/kev")
async def cve_kev_page(request: Request):
    items = kev.exposure()
    ransom = sum(1 for i in items if (i["info"].get("knownRansomwareCampaignUse") or "").lower() == "known")
    return render(request, "cve_kev.html", items=items, st=kev.status(), exposed=kev.exposed_servers(),
                  ransom=ransom, kev_tag_id=kev_tag_id(), online=eol.enabled(), state_labels=cve.STATE_LABELS,
                  epss_date=epss_date())


# ---------- reports per organization ----------

def report_request(request):
    """(data, file name base) of the report asked in the URL, or (None, None) when no server matches.
    Parameters: template, sections (repeated), client / environment / tag (repeated, as in the inventory),
    title and intro (free texts)."""
    params = query_dict(request)
    where, args = [], []
    multi_where(params, where, args, "vms")
    ids = [r["id"] for r in db.q("SELECT id FROM vms" + (" WHERE " + " AND ".join(where) if where else ""), args)]
    if not ids:
        return None, None
    template = request.query_params.get("template") or "full"
    title = (request.query_params.get("title") or "")[:150]
    intro = (request.query_params.get("intro") or "")[:3000]
    data = report.build(ids, template, request.query_params.getlist("sections"), title, intro, report_scope(params))
    clients = params.get("client") or []
    base = clients[0] if len(clients) == 1 else ("all" if not where else "selection")
    base = "no_organization" if base == NONE_VALUE else base
    return data, re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{data['template']}_{base}").strip("_") or "report"


def report_scope(params):
    """Readable description of the chosen servers (for the report header)."""
    parts = []
    tr = i18n._
    for field, label in (("client", "Organization"), ("environment", "Environment")):
        vals = as_list(params.get(field))
        if vals:
            names = [tr("(no organization)") if v == NONE_VALUE and field == "client" else tr("(none)") if v == NONE_VALUE
                     else v for v in vals]
            parts.append(f"{tr(label)}: {', '.join(names)}")
    tags = [int(t) for t in as_list(params.get("tag")) if str(t).isdigit()]
    if tags:
        names = [r["name"] for r in db.q(f"SELECT name FROM tags WHERE {in_clause('id', tags)} ORDER BY name", tags)]
        parts.append(f"{tr('Tags')}: {', '.join(names)}")
    return " · ".join(parts) if parts else tr("All servers")


@app.get("/reports")
async def reports_page(request: Request):
    template = request.query_params.get("template") or "executive"
    if template not in report.TEMPLATES:
        template = "executive"
    envs = [r[0] for r in db.q("SELECT DISTINCT environment FROM vms WHERE COALESCE(environment,'')<>'' ORDER BY 1")]
    clients = [r[0] for r in db.q("SELECT DISTINCT client FROM vms WHERE COALESCE(client,'')<>'' ORDER BY 1")]
    return render(request, "reports.html", orgs=report.organizations(), none_value=NONE_VALUE, template=template,
                  templates_=report.TEMPLATES, sections=report.SECTIONS,
                  client_opts=[(c, c) for c in clients] + [(NONE_VALUE, "(no organization)")],
                  env_opts=[(e, e) for e in envs] + [(NONE_VALUE, "(none)")],
                  tag_opts=[(t["id"], t["name"]) for t in all_tags()],
                  params=query_dict(request))


@app.get("/reports/view")
async def report_view(request: Request):
    data, _ = report_request(request)
    if data is None:
        return redirect("/reports")
    db.audit("informe", f"{data['template_label']} ({data['scope']}): printable report")
    return render(request, "report.html", r=data, state_labels=cve.STATE_LABELS, event_labels=watch.EVENT_LABELS,
                  epss_date=epss_date(), query=request.url.query)


@app.get("/reports/export.xlsx")
async def report_xlsx(request: Request):
    data, name = report_request(request)
    if data is None:
        return redirect("/reports")
    blob = report.xlsx(data, i18n._)
    db.audit("informe", f"{data['template_label']} ({data['scope']}): Excel report")
    return file_response(blob, f"report_{name}_{datetime.now(db.TZ):%Y%m%d}.xlsx", XLSX)


def epss_date():
    """Date of the downloaded EPSS scores (from the file's own header), or None."""
    m = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", db.get_setting("epss_meta", "") or "")
    return m.group(1) if m else None


@app.post("/cve/watch")
async def cve_watch_add(request: Request):
    form = await request.form()
    cve_id = cve.normalize(form.get("cve"))
    if not cve_id:
        return redirect("/cve")
    watch.follow(cve_id, form.get("note", ""))
    db.audit("cve_seguimiento", f"{cve_id} followed")
    if not (watch.get(cve_id) or {})["checked_at"]:
        await check_watch(cve_id)                  # first check right away
    return redirect(f"/cve?id={cve_id}")


@app.post("/cve/watch/{cve_id}/check")
async def cve_watch_check(cve_id: str):
    cve_id = cve.normalize(cve_id)
    if cve_id and watch.get(cve_id):
        await check_watch(cve_id)
    return redirect(f"/cve?id={cve_id}" if cve_id else "/cve/watch")


@app.post("/cve/watch/{cve_id}/delete")
async def cve_watch_delete(cve_id: str):
    cve_id = cve.normalize(cve_id)
    if cve_id:
        watch.unfollow(cve_id)
        db.audit("cve_seguimiento", f"{cve_id} no longer followed")
    return redirect("/cve/watch")


@app.get("/cve.csv")
async def cve_csv(request: Request):
    p = query_dict(request)
    cve_id = cve.normalize(p.get("id"))
    if not cve_id:
        return redirect("/cve")
    _, results, _ = await cve_result(cve_id)
    results = cve_filter(results, p)
    return csv_response(f"{cve_id}.csv", ["CVE", "Server", "Host", "Organization", "Environment", "Where", "Image",
                                         "OS", "Source package", "Packages", "Installed", "Fixed in", "Advisory",
                                         "Data from", "Status"],
                        [(cve_id, r["server"], r["host"], r["client"], r["environment"],
                          f"container {r['container']}" if r["container"] else "host", r["image"] or "", r["os"],
                          r["package"], " ".join(r["binaries"]), r["installed"], r["fixed"] or "", r["advisory"],
                          r["via"], cve.STATE_LABELS[r["state"]])
                         for r in results])


@app.get("/search.csv")
async def search_csv(request: Request):
    rows = run_search(query_dict(request))
    return csv_response("package_search.csv", ["Server", "Host", "Organization", "Environment", "Where", "Image", "OS", "OS version",
                                          "Package", "Version", "Architecture", "Source", "Last successful scan",
                                          "End of security support", "Support status", "Origin"],
                        [(r["vm_name"], r["host"], r["client"], r["environment"],
                          f"container {r['container']}" if r["container"] else "host", r["image"] or "",
                          r["os_name"], r["os_version"], r["name"], r["version"], r["arch"], r["source"],
                          r["last_ok_at"], r["eol_date"] or "", SUPPORT_LABELS[r["eol_state"]],
                          ORIGIN_LABELS[r["origin"]]) for r in rows])


SUPPORT_LABELS = {"eol": "End of life", "soon": "Ends soon", "ok": "Supported", "unknown": "Unknown",
                  "none": "Not tracked"}
ORIGIN_LABELS = {"third": "Third party", "distro": "Distribution", "unknown": "?"}


@app.get("/api/packages/suggest")
async def pkg_suggest(term: str = ""):
    if len(term) < 2:
        return []
    return [r["name"] for r in db.q("SELECT DISTINCT name FROM packages WHERE name LIKE ? ORDER BY name LIMIT 15",
                                    (f"{term}%",))]


# ---------- bulk commands ----------

@app.get("/commands")
async def commands(request: Request):
    p = dict(request.query_params)
    vms = db.q("SELECT id, name, host, client, environment, os_family, os_name, os_version, last_scan_status, credential_id "
               "FROM vms ORDER BY client, name")
    recent = db.q("""SELECT j.*, SUM(r.status='ok') ok, SUM(r.status='failed') fail, SUM(r.status='error') err,
                     SUM(r.status IN ('pending','running')) pend FROM jobs j
                     LEFT JOIN job_results r ON r.job_id=j.id GROUP BY j.id ORDER BY j.id DESC LIMIT 100""")   # paginated, 10 per page
    preselect = {int(i) for i in p.get("ids", "").split(",") if i.isdigit()}
    seed_saved_commands()
    saved = [dict(r) for r in db.q("SELECT * FROM saved_commands ORDER BY name COLLATE NOCASE")]
    return render(request, "commands.html", vms=vms, recent=recent, preselect=preselect,
                  clients=distinct("client"), envs=distinct("environment"), command=p.get("command", ""),
                  sudo=p.get("sudo") == "1", timeout=int(p["timeout"]) if p.get("timeout", "").isdigit() else 60,
                  tags=all_tags(), vm_tags=tags_by_vm(), saved=saved, saved_id=p.get("saved", ""))


# ---------- command library ----------

SEED_COMMANDS = [
    ("Package version", "Installed version of the given package (RHEL and Debian/Ubuntu).",
     "rpm -q {{package}} 2>/dev/null || dpkg-query -W -f='${Package} ${Version}\\n' {{package}} 2>&1", 0),
    ("Is the service active?", "Status of a systemd service.", "systemctl is-active {{service}}; systemctl is-enabled {{service}}", 0),
    ("Listening ports with process", "Which process listens on each port (needs sudo to see all).",
     "ss -tulpn", 1),
    ("Users with a shell", "Accounts that can log in.",
     "awk -F: '$7 !~ /(nologin|false)$/ {print $1\" \"$7}' /etc/passwd", 0),
    ("Last logins", "Last 10 logins.", "last -n 10 -a 2>/dev/null | head -n 12", 0),
    ("Disk space", "File system usage.", "df -hP -x tmpfs -x devtmpfs", 0),
    ("Reboot needed?", "Checks whether a reboot is needed after updating.",
     "if [ -f /var/run/reboot-required ]; then echo 'YES (reboot-required)'; "
     "elif command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r; else echo 'Cannot tell'; fi", 0),
    ("Pending security updates", "According to the local dnf/apt cache (downloads nothing).",
     "if command -v dnf >/dev/null 2>&1; then dnf -q -C updateinfo list --security 2>/dev/null; "
     "else apt list --upgradable 2>/dev/null | grep -i security; fi", 0),
    ("sudo rules", "Effective sudoers content.",
     "cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -Ev '^\\s*(#|$)'", 1),
]


def seed_saved_commands():
    if db.get_setting("commands_seeded"):
        return
    for name, desc, cmd, sudo in SEED_COMMANDS:
        db.ex("INSERT INTO saved_commands(name, description, command, use_sudo, timeout_s, created_at) "
              "VALUES(?,?,?,?,?,?)", (name, desc, cmd, sudo, 60, db.now()))
    db.set_setting("commands_seeded", 1)


@app.post("/api/saved-commands")
async def saved_command_save(request: Request):
    b = await request.json()
    name, command = (b.get("name") or "").strip()[:100], (b.get("command") or "").strip()
    if not name or not command:
        return JSONResponse({"error": "Enter a name and a command"}, status_code=400)
    vals = (name, (b.get("description") or "").strip()[:300], command, 1 if b.get("sudo") else 0,
            max(5, min(int(b.get("timeout") or 60), 3600)))
    if b.get("id"):
        db.ex("UPDATE saved_commands SET name=?, description=?, command=?, use_sudo=?, timeout_s=? WHERE id=?",
              (*vals, int(b["id"])))
        cmd_id = int(b["id"])
    else:
        cmd_id = db.ex("INSERT INTO saved_commands(name, description, command, use_sudo, timeout_s, created_at) "
                       "VALUES(?,?,?,?,?,?)", (*vals, db.now()))
    db.audit("comando_guardado", name)
    return {"id": cmd_id}


@app.post("/api/saved-commands/{cmd_id}/delete")
async def saved_command_delete(cmd_id: int):
    row = db.q1("SELECT name FROM saved_commands WHERE id=?", (cmd_id,))
    db.ex("DELETE FROM saved_commands WHERE id=?", (cmd_id,))
    db.audit("comando_eliminado", row["name"] if row else str(cmd_id))
    return {"ok": True}


# ---------- tags ----------

@app.get("/tags")
async def tags_page(request: Request):
    catalogs = {}
    for kind, title in CATALOG_KINDS.items():
        counts = {r["v"]: r["n"] for r in db.q(f"SELECT {kind} v, COUNT(*) n FROM vms GROUP BY {kind}")}
        catalogs[kind] = {"title": title, "items": [(name, counts.get(name, 0)) for name in distinct(kind)],
                          "none": counts.get("", 0) + counts.get(None, 0)}
    return render(request, "tags.html", tags=all_tags(), colors=TAG_COLORS, catalogs=catalogs,
                  msg=flash_text(request))


@app.post("/catalog/{kind}/new")
async def catalog_new(request: Request, kind: str):
    form = await request.form()
    if kind in CATALOG_KINDS:
        ensure_catalog(kind, form.get("name", "").strip()[:60])
    return redirect(f"/tags#{kind}")


@app.post("/catalog/{kind}/rename")
async def catalog_rename(request: Request, kind: str):
    form = await request.form()
    old, new = form.get("old", ""), form.get("name", "").strip()[:60]
    if kind not in CATALOG_KINDS or not new or new == old:
        return redirect(f"/tags#{kind}")
    with db.tx() as c:
        c.execute("DELETE FROM catalog WHERE kind=? AND name=?", (kind, old))
        c.execute("INSERT OR IGNORE INTO catalog(kind, name) VALUES(?,?)", (kind, new))
        n = c.execute(f"UPDATE vms SET {kind}=? WHERE {kind}=?", (new, old)).rowcount
    db.bump()
    db.audit("catalogo_renombrado", f"{kind}: {old} → {new} ({n} servers)")
    return flash("/tags", "renamed", f"#{kind}", a=old, b=new, n=n)


@app.post("/catalog/{kind}/delete")
async def catalog_delete(request: Request, kind: str):
    form = await request.form()
    name = form.get("name", "")
    if kind not in CATALOG_KINDS:
        return redirect("/tags#tags")
    with db.tx() as c:
        c.execute("DELETE FROM catalog WHERE kind=? AND name=?", (kind, name))
        n = c.execute(f"UPDATE vms SET {kind}='' WHERE {kind}=?", (name,)).rowcount
    db.bump()
    db.audit("catalogo_eliminado", f"{kind}: {name} ({n} servers)")
    return flash("/tags", f"deleted_{kind}", f"#{kind}", a=name, n=n)


@app.post("/tags/new")
async def tag_create(request: Request):
    form = await request.form()
    if form.get("name", "").strip():
        tag_id = get_or_create_tag(form["name"])
        if form.get("color") in TAG_COLORS:
            db.ex("UPDATE tags SET color=? WHERE id=?", (form["color"], tag_id))
    return redirect("/tags#tags")


@app.post("/tags/{tag_id}/edit")
async def tag_edit(request: Request, tag_id: int):
    form = await request.form()
    name = normalize_tag(form.get("name", ""))
    try:
        if name:
            db.ex("UPDATE tags SET name=? WHERE id=?", (name, tag_id))
        if form.get("color") in TAG_COLORS:
            db.ex("UPDATE tags SET color=? WHERE id=?", (form["color"], tag_id))
    except sqlite3.IntegrityError:
        pass
    db.bump()
    return redirect("/tags#tags")


@app.post("/tags/{tag_id}/delete")
async def tag_delete(request: Request, tag_id: int):
    db.ex("DELETE FROM tags WHERE id=?", (tag_id,))
    db.bump()
    return redirect("/tags#tags")


# ---------- charts ----------

def seed_charts():
    if db.get_setting("charts_seeded"):
        return
    for i, (title, kind, dim) in enumerate([("Operating systems", "bar", "os"),   # bars: all of them are visible
                                            ("Kernel versions", "bar", "kernel"),
                                            ("Age of the last update", "bar", "update_age")]):
        db.ex("INSERT INTO charts(title, kind, dimension, filters, position) VALUES(?,?,?,?,?)",
              (title, kind, dim, "{}", i))
    db.set_setting("charts_seeded", 1)


def chart_from_body(body):
    filters = {f: charts.as_list(body.get("filters", {}).get(f))[:100] for f in charts.FILTERS}
    return {"title": (body.get("title") or "Chart").strip()[:80],
            "kind": body.get("kind") if body.get("kind") in charts.KINDS else "pie",
            "dimension": body.get("dimension") if body.get("dimension") in charts.DIMENSIONS else "os",
            "package": (body.get("package") or "").strip()[:200],
            "filters": json.dumps({k: v for k, v in filters.items() if v}),
            # Optional limit of categories / servers shown (empty = all)
            "max_results": min(int(body["max_results"]), 500) if str(body.get("max_results") or "").isdigit()
            and int(body["max_results"]) > 0 else None}


@app.get("/api/charts")
async def charts_list():
    out = []
    for c in db.q("SELECT * FROM charts ORDER BY position, id"):
        filters = json.loads(c["filters"] or "{}")
        data = charts.data(c, filters)
        data["labels"] = [i18n.translate_text(label) for label in data["labels"]]
        out.append({**dict(c), "title": i18n.translate_text(c["title"]), "filters": filters, "data": data})
    return {"version": db.data_version, "charts": out}


@app.get("/api/charts/version")
async def charts_version():
    return {"version": db.data_version}


@app.post("/api/charts")
async def chart_create(request: Request):
    c = chart_from_body(await request.json())
    pos = db.q1("SELECT COALESCE(MAX(position), 0) + 1 n FROM charts")["n"]
    db.ex("INSERT INTO charts(title, kind, dimension, package, filters, max_results, position) VALUES(?,?,?,?,?,?,?)",
          (*c.values(), pos))
    return {"ok": True}


@app.post("/api/charts/{chart_id}")
async def chart_update(request: Request, chart_id: int):
    body = await request.json()
    if body.get("delete"):
        db.ex("DELETE FROM charts WHERE id=?", (chart_id,))
    elif "move" in body:
        ids = [r["id"] for r in db.q("SELECT id FROM charts ORDER BY position, id")]
        if chart_id in ids:
            i = ids.index(chart_id)
            j = max(0, min(len(ids) - 1, i + int(body["move"])))
            ids[i], ids[j] = ids[j], ids[i]
            with db.tx() as tx:
                tx.executemany("UPDATE charts SET position=? WHERE id=?", [(n, cid) for n, cid in enumerate(ids)])
    else:
        c = chart_from_body(body)
        db.ex("UPDATE charts SET title=?, kind=?, dimension=?, package=?, filters=?, max_results=? WHERE id=?", (*c.values(), chart_id))
    return {"ok": True}


@app.post("/api/jobs")
async def create_job(request: Request):
    body = await request.json()
    ids = [int(i) for i in body.get("ids", [])]
    command = (body.get("command") or "").strip()
    if not ids or not command:
        return JSONResponse({"error": "Select servers and write a command"}, status_code=400)
    if len(command) > 20000:   # stored in full in the run and in the audit log
        return JSONResponse({"error": "The command is too long (more than 20,000 characters): copy a script to the servers instead"},
                            status_code=400)
    timeout_s = max(5, min(int(body.get("timeout") or 60), 3600))
    if not stepup_valid():
        return {"stepup": True}
    dangers = safety.check(command) if safety.enabled() else []
    if dangers and body.get("confirm_danger") != safety.CONFIRM_WORD:
        return {"danger": dangers}
    if dangers:
        db.audit("comando_peligroso_confirmado", f"{'; '.join(dangers)} → {command}")
    exclude = {int(i) for i in body.get("exclude", [])}
    ids = [i for i in ids if i not in exclude]
    if not ids:
        return JSONResponse({"error": "After skipping those servers there is nothing left to run on."}, status_code=400)
    overrides, missing = runtime_auth(ids, body)
    if missing:
        return {"need_auth": missing}
    return {"job_id": jobs.create_job(ids, command, bool(body.get("sudo")), timeout_s, overrides)}


@app.get("/jobs/{job_id}")
async def job_page(request: Request, job_id: int):
    job = db.q1("SELECT * FROM jobs WHERE id=?", (job_id,))
    if not job:
        return redirect("/commands")
    # "Repeat" goes back to Remote execution with the same command, servers, sudo and max time
    ids = [r["vm_id"] for r in db.q("SELECT vm_id FROM job_results WHERE job_id=? AND vm_id IS NOT NULL", (job_id,))]
    repeat = "/commands?" + urlencode({"command": job["command"], "ids": ",".join(map(str, ids)),
                                       "sudo": job["use_sudo"], "timeout": job["timeout_s"] or 60})
    return render(request, "job.html", job=job, repeat=repeat)


@app.get("/api/jobs/{job_id}")
async def job_api(job_id: int, q: str = ""):
    """Light status of every server of a run (polled while it runs): no full output, only its first line and
    size; the output of one server is loaded when it is expanded. q = text to look for in name, host or output."""
    job = db.q1("SELECT * FROM jobs WHERE id=?", (job_id,))
    if not job:
        return JSONResponse({"error": "Not found"}, status_code=404)
    where, args = ["r.job_id=?"], [job_id]
    if q.strip():
        like = f"%{q.strip()[:200]}%"
        where.append("(r.vm_name LIKE ? OR v.host LIKE ? OR r.stdout LIKE ? OR r.stderr LIKE ?)")
        args += [like] * 4
    results = db.q(f"""SELECT r.vm_id, r.vm_name, r.status, r.exit_code, r.finished_at, v.client, v.host,
                              substr(COALESCE(NULLIF(r.stdout, ''), r.stderr, ''), 1, 300) first,
                              length(COALESCE(r.stdout, '')) + length(COALESCE(r.stderr, '')) size
                       FROM job_results r LEFT JOIN vms v ON v.id=r.vm_id
                       WHERE {' AND '.join(where)} ORDER BY r.vm_name""", args)
    total = db.q1("SELECT COUNT(*) n FROM job_results WHERE job_id=?", (job_id,))["n"]
    return {"finished": bool(job["finished_at"]), "total": total, "results": [dict(r) for r in results]}


@app.get("/api/jobs/{job_id}/output/{vm_id}")
async def job_output(job_id: int, vm_id: int):
    """Full output of one server of a run (loaded when its row is expanded)."""
    r = db.q1("SELECT stdout, stderr, status, finished_at FROM job_results WHERE job_id=? AND vm_id=?", (job_id, vm_id))
    if not r:
        return JSONResponse({"error": "Not found"}, status_code=404)
    return dict(r)


@app.post("/api/jobs/{job_id}/cancel")
async def job_cancel(job_id: int):
    if not jobs.cancel_job(job_id):
        return JSONResponse({"error": "That run has already finished"}, status_code=409)
    db.audit("ejecucion_cancelada", f"#{job_id}")
    return {"ok": True}


@app.get("/jobs/{job_id}/export.csv")
async def job_csv(job_id: int):
    rows = db.q("""SELECT r.*, v.client, v.host FROM job_results r LEFT JOIN vms v ON v.id=r.vm_id
                   WHERE job_id=? ORDER BY r.vm_name""", (job_id,))
    return csv_response(f"run_{job_id}.csv", ["Server", "Host", "Organization", "Status", "Exit code", "Salida", "Errors"],
                        [(r["vm_name"], r["host"], r["client"], r["status"], r["exit_code"], r["stdout"], r["stderr"])
                         for r in rows])


# ---------- audit and settings ----------

@app.get("/audit")
async def audit_page(request: Request):
    return audit_view(request)


def audit_view(request, error=None):
    verify = None
    if request.query_params.get("verify"):
        checked, keyed, problems = db.verify_audit(vault.audit_key())
        verify = {"checked": checked, "keyed": keyed, "problems": problems[:50], "total_problems": len(problems)}
        db.audit("auditoria_verificada", f"{checked} records, {len(problems)} problems")
    return render(request, "audit.html", rows=db.q("SELECT * FROM audit ORDER BY id DESC LIMIT 1000"),
                  verify=verify, syslog_target=db.get_setting("syslog_target", ""), error=error)


@app.get("/audit/export.jsonl")
async def audit_export():
    lines = [json.dumps({k: r[k] for k in ("id", "ts", "action", "detail", "prev_hash", "hash", "keyed")},
                        ensure_ascii=False) for r in db.q("SELECT * FROM audit ORDER BY id")]
    db.audit("auditoria_exportada", f"{len(lines)} records")
    return file_response(("\n".join(lines) + "\n").encode(), f"auditoria_{datetime.now(db.TZ):%Y%m%d_%H%M}.jsonl",
                         "application/x-ndjson")


@app.post("/audit/syslog")
async def audit_syslog(request: Request):
    target = (await request.form()).get("target", "").strip()
    try:
        syslog.configure(target)
    except (ValueError, OSError) as e:
        return audit_view(request, error=f"Invalid syslog target: {e}")
    db.set_setting("syslog_target", target)
    db.audit("syslog_configurado", target or "disabled")
    return redirect("/audit")


@app.get("/scan-info")
async def scan_info(request: Request):
    probes = collector.active_probes()
    return render(request, "scan_info.html", script=collector.host_script(probes).strip(),
                  container_script=collector.container_script(probes).strip())


@app.get("/settings")
async def settings_page(request: Request):
    return settings_view(request)


def settings_view(request, error=None):
    return render(request, "settings.html", s={k: db.get_setting(k, d) for k, d in DEFAULT_SETTINGS.items()},
                  safe_mode=safety.enabled(), safe_rules=safety.RULES, p=prefs(), accents=ACCENTS,
                  probes=db.q("SELECT * FROM probes ORDER BY name"),
                  hostkey_policy=db.get_setting("hostkey_policy", "confirm"),
                  online={"enabled": eol.enabled(), "proxy": db.get_setting("http_proxy", ""),
                          "min_hours": online_min_hours(),
                          "last": eol.last_update(),
                          "attempt": db.get_setting("online_last_attempt", None),
                          "errors": json.loads(db.get_setting("online_errors", "{}") or "{}")},
                  known_hosts_lines=len([l for l in db.get_setting("known_hosts", "").splitlines()
                                         if l.strip() and not l.startswith("#")]),
                  date_formats=DATE_FORMATS, timezones=TIMEZONES,
                  msg=flash_text(request), error=error)


BIN_RE = re.compile(r"^[\w./+\-]{1,120}$")


def probe_problem(name, binary, command, regex):
    if not name or not binary or not command or not regex:
        return f"Probe '{name or '?'}': fill in name, executable, command and expression"
    if not BIN_RE.match(binary):
        return f"Probe '{name}': the executable can only contain letters, numbers, / . _ + -"
    try:
        if re.compile(regex).groups < 1:
            return f"Probe '{name}': the expression needs a ( ) group with the version"
    except re.error as e:
        return f"Probe '{name}': invalid regular expression ({e})"
    if safety.check(command):
        return f"Probe '{name}': the command looks dangerous; probes must only read versions"
    return None


def probe_cpe(value, errors):
    """Optional product of a probe as CPE 'vendor:product' (e.g. grafana:grafana), used by the CVE lookup."""
    value = (value or "").strip().lower()
    if value.startswith("cpe:2.3:"):
        value = ":".join(value.split(":")[3:5])     # a full CPE is accepted too
    if value and not re.fullmatch(r"[a-z0-9_.\-~]+:[a-z0-9_.\-~]+", value):
        errors.append(f"The product must look like vendor:product (e.g. grafana:grafana), not “{value}”")
        return None
    return value or None


@app.post("/settings/probes")
async def settings_probes(request: Request):
    form = await request.form()
    errors = []
    for p in db.q("SELECT id FROM probes"):
        pid = p["id"]
        vals = [form.get(f"{k}_{pid}", "").strip() for k in ("name", "bin", "command", "regex")]
        problem = probe_problem(*vals)
        if problem:
            errors.append(problem)
            continue
        n_err = len(errors)
        cpe = probe_cpe(form.get(f"cpe_{pid}", ""), errors)
        if len(errors) > n_err:     # a wrong product does not erase the one saved before
            cpe = db.q1("SELECT cpe FROM probes WHERE id=?", (pid,))["cpe"]
        db.ex("UPDATE probes SET name=?, bin=?, command=?, regex=?, enabled=?, cpe=? WHERE id=?",
              (*vals, 1 if form.get(f"enabled_{pid}") else 0, cpe, pid))
    new = [form.get(f"new_{k}", "").strip() for k in ("name", "bin", "command", "regex")]
    if any(new):
        problem = probe_problem(*new)
        if problem:
            errors.append(problem)
        else:
            db.ex("INSERT INTO probes(name, bin, command, regex, cpe) VALUES(?,?,?,?,?)",
                  (*new, probe_cpe(form.get("new_cpe", ""), errors)))
    db.audit("sondas", "Version detection changed")
    if errors:   # shown directly (error texts do not travel in the URL)
        return settings_view(request, error=" · ".join(errors))
    return flash("/settings", "saved", "#probes")


@app.post("/settings/probes/{pid}/delete")
async def settings_probe_delete(pid: int):
    p = db.q1("SELECT name FROM probes WHERE id=?", (pid,))
    if p:
        db.ex("DELETE FROM probes WHERE id=?", (pid,))
        db.audit("sondas", f"Version detection deleted: {p['name']}")
    return flash("/settings", "probe_deleted", "#probes")


@app.post("/settings/online")
async def settings_online(request: Request):
    form = await request.form()
    proxy = form.get("http_proxy", "").strip()
    if proxy and not re.fullmatch(r"https?://[\w.\-@:%]+(:\d+)?/?", proxy):
        return settings_view(request, error="The proxy must look like http://proxy.example.com:8080")
    db.set_setting("online_updates", "1" if form.get("online_updates") else "0")
    db.set_setting("http_proxy", proxy)
    hours = str(form.get("online_min_hours", "")).strip()
    if hours.isdigit() and 1 <= int(hours) <= 168:
        db.set_setting("online_min_hours", hours)
    db.audit("ajustes", "Online data settings changed")
    return flash("/settings", "saved", "#online")


@app.post("/settings/online/refresh")
async def settings_online_refresh():
    data, errors = await refresh_online_data()
    db.audit("ajustes", f"Online data updated: {len(data)} products, {len(errors)} errors")
    return flash("/settings", "online_updated", "#online", n=len(data))


@app.post("/settings/safe-mode")
async def settings_safe_mode(request: Request):
    form = await request.form()
    on = "1" if form.get("safe_mode") else "0"
    db.set_setting("safe_mode", on)
    db.audit("modo_seguro", "enabled" if on == "1" else "DISABLED")
    return flash("/settings", "saved", "#safe-mode")


@app.post("/settings/appearance")
async def settings_appearance(request: Request):
    form = await request.form()
    choices = {"theme": ("auto", "light", "dark"), "accent": tuple(ACCENTS), "density": ("normal", "compact"),
               "date_format": tuple(DATE_FORMATS), "timezone": tuple(TIMEZONES)}
    for key, allowed in choices.items():
        if form.get(key) in allowed:
            db.set_setting(f"pref_{key}", form[key])
    cols = [c for c in form.get("vm_columns", "").split(",") if c in VM_COLUMNS]
    db.set_setting("pref_vm_columns", json.dumps(cols or DEFAULT_VM_COLUMNS))
    apply_timezone()
    return flash("/settings", "saved", "#appearance")


DEFAULT_SETTINGS = {"scan_concurrency": 15, "command_concurrency": 20, "auto_scan_hours": 0, "auto_lock_minutes": 15,
                    "retention_jobs_days": 90, "retention_history_days": 365, "retention_audit_days": 730}


@app.post("/settings")
async def settings_save(request: Request):
    form = await request.form()
    for key in DEFAULT_SETTINGS:
        value = clamp_setting(key, form.get(key, DEFAULT_SETTINGS[key]))
        if value is not None:
            db.set_setting(key, value)
    db.audit("ajustes", "Settings changed")
    return flash("/settings", "saved")


@app.post("/settings/password")
async def settings_password(request: Request):
    form = await request.form()
    new = form.get("new", "")
    if len(new) < 10 or new != form.get("new2"):
        return settings_view(request, error="The new password must have 10+ characters and match")
    if not await check_master(form.get("old", "")):
        return settings_view(request, error="The current password is wrong")
    salt = os.urandom(16)
    vault.rekey(await asyncio.to_thread(derive_key, new, salt), salt)
    db.audit("password_maestra", "Master password changed")
    return flash("/settings", "master_changed")


# ---------- backups ----------

def backup_page(request, **ctx):
    counts = {k: db.q1(f"SELECT COUNT(*) n FROM {t}")["n"] for k, t in
              (("vms", "vms"), ("commands", "saved_commands"), ("charts", "charts"), ("tags", "tags"))}
    counts["credentials"] = db.q1("SELECT COUNT(*) n FROM credentials WHERE owner_vm_id IS NULL")["n"]
    counts["catalog"] = db.q1("SELECT COUNT(*) n FROM catalog")["n"]
    counts["watch"] = " + ".join(str(db.q1(f"SELECT COUNT(*) n FROM {t}")["n"])
                                 for t in ("probes", "cve_watch", "unmanaged_ignored"))
    return render(request, "backup.html", sections=backup.SECTIONS, counts=counts, **ctx)


@app.get("/backup")
async def backup_get(request: Request):
    return backup_page(request)


@app.get("/settings/backup")
async def backup_db():
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
    tmp.close()
    dest = sqlite3.connect(tmp.name)
    db.conn().backup(dest)
    dest.close()
    db.audit("copia_seguridad", "Exact copy (.db) downloaded")
    name = f"lcc_copia_exacta_{datetime.now(db.TZ):%Y%m%d_%H%M}.db"
    return FileResponse(tmp.name, filename=name, background=BackgroundTask(os.unlink, tmp.name))


def collect_export(sections):
    tag_names = {t["id"]: t["name"] for t in db.q("SELECT id, name FROM tags")}
    data = {"format": backup.FORMAT, "version": 1, "created_at": db.now(), "sections": sorted(sections)}
    if "organization" in sections:
        data["clients"] = [r["name"] for r in db.q("SELECT name FROM catalog WHERE kind='client' ORDER BY name")]
        data["environments"] = [r["name"] for r in db.q("SELECT name FROM catalog WHERE kind='environment' ORDER BY name")]
        data["tags"] = [{"name": t["name"], "color": t["color"]} for t in db.q("SELECT * FROM tags ORDER BY name")]
    if "credentials" in sections:
        data["credentials"] = [{
            "name": c["name"], "username": c["username"], "notes": c["notes"],
            "password": vault.decrypt(c["password_enc"]), "sudo_password": vault.decrypt(c["sudo_password_enc"]),
            "private_key": vault.decrypt(c["private_key_enc"]), "key_passphrase": vault.decrypt(c["key_passphrase_enc"]),
        } for c in db.q("SELECT * FROM credentials WHERE owner_vm_id IS NULL ORDER BY name")]
    if "vms" in sections:
        tmap = tags_by_vm()
        data["vms"] = []
        for v in db.q("""SELECT vms.*, c.name cred_name, c.owner_vm_id cred_own, c.username cred_user,
                         c.password_enc, c.sudo_password_enc FROM vms LEFT JOIN credentials c ON c.id=vms.credential_id
                         ORDER BY vms.client, vms.name"""):
            item = {k: v[k] for k in ("name", "host", "port", "client", "environment", "notes", "host_key")}
            item["tags"] = [t["name"] for t in tmap.get(v["id"], [])]
            jump = db.q1("SELECT client, host, port FROM vms WHERE id=?", (v["jump_vm_id"],)) if v["jump_vm_id"] else None
            if jump:    # the bastion, by organization + host + port (ids change between installations)
                item["jump"] = dict(jump)
            if v["cred_own"]:
                item["own_credential"] = {"username": v["cred_user"], "password": vault.decrypt(v["password_enc"]),
                                          "sudo_password": vault.decrypt(v["sudo_password_enc"])}
            elif v["cred_name"]:
                item["credential"] = v["cred_name"]
            data["vms"].append(item)
    if "commands" in sections:
        data["commands"] = [{k: r[k] for k in ("name", "description", "command", "use_sudo", "timeout_s")}
                            for r in db.q("SELECT * FROM saved_commands ORDER BY name")]
    if "charts" in sections:
        data["charts"] = []
        for r in db.q("SELECT * FROM charts ORDER BY position, id"):
            filters = json.loads(r["filters"] or "{}")
            if filters.get("tag"):      # tag ids are local to each installation: exported by name
                filters["tag"] = [tag_names[int(t)] for t in as_list(filters["tag"])
                                  if str(t).isdigit() and int(t) in tag_names]
            data["charts"].append({k: r[k] for k in ("title", "kind", "dimension", "package", "max_results")}
                                  | {"filters": filters})
    if "watch" in sections:
        data["probes"] = [{k: r[k] for k in ("name", "bin", "command", "regex", "enabled", "cpe")}
                          for r in db.q("SELECT * FROM probes ORDER BY name")]
        data["cve_watch"] = [{"cve": r["cve"], "note": r["note"], "added_at": r["added_at"]}
                             for r in db.q("SELECT * FROM cve_watch ORDER BY added_at")]
        data["unmanaged_ignored"] = [dict(r) for r in db.q("SELECT app, ignored_at FROM unmanaged_ignored ORDER BY app")]
    if "settings" in sections:
        data["settings"] = {k: db.get_setting(k, d) for k, d in DEFAULT_SETTINGS.items()}
        data["settings"].update({k: v for k in EXTRA_SETTINGS if (v := db.get_setting(k, None)) is not None})
    return data


# Other settings carried by the full export (appearance, dashboard, online data). Security-sensitive ones (known
# host keys, host key policy, safe mode, syslog) are not: they belong to each installation.
EXTRA_SETTINGS = ("pref_theme", "pref_accent", "pref_density", "pref_date_format", "pref_timezone", "pref_vm_columns",
                  "dashboard_layout", "dashboard_widgets", "online_updates", "online_min_hours")
SETTING_LIMITS = {"scan_concurrency": (1, 100), "command_concurrency": (1, 100), "auto_scan_hours": (0, 720),
                  "auto_lock_minutes": (0, 1440), "retention_jobs_days": (1, 3650),
                  "retention_history_days": (1, 3650), "retention_audit_days": (30, 3650), "online_min_hours": (1, 168)}


def clamp_setting(key, value):
    """Value of a numeric setting within its limits (None if it is not a number)."""
    lo, hi = SETTING_LIMITS[key]
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return None


def apply_import(data, update):
    """Merges an export with what already exists. Returns a summary per section."""
    summary = {}

    def count(section, key):
        summary.setdefault(section, {"added": 0, "updated": 0, "unchanged": 0})[key] += 1

    for name in data.get("clients", []):
        ensure_catalog("client", name)
    for name in data.get("environments", []):
        ensure_catalog("environment", name)
    for t in data.get("tags", []):
        exists = db.q1("SELECT id FROM tags WHERE name=?", (t["name"],))
        tag_id = get_or_create_tag(t["name"])
        if t.get("color") in TAG_COLORS and (update or not exists):
            db.ex("UPDATE tags SET color=? WHERE id=?", (t["color"], tag_id))
        count("Tags", "added" if not exists else "updated" if update else "unchanged")
    if "clients" in data or "environments" in data:
        summary["Organizations and environments"] = {"total": len(data.get("clients", [])) + len(data.get("environments", []))}

    for c in data.get("credentials", []):
        row = db.q1("SELECT id FROM credentials WHERE name=? AND owner_vm_id IS NULL", (c["name"],))
        if row and not update:
            count("Shared credentials", "unchanged")
            continue
        fields = {"username": c["username"], "notes": c.get("notes"),
                  "password_enc": vault.encrypt(c.get("password")), "sudo_password_enc": vault.encrypt(c.get("sudo_password")),
                  "private_key_enc": vault.encrypt(c.get("private_key")),
                  "key_passphrase_enc": vault.encrypt(c.get("key_passphrase"))}
        if row:
            db.ex(f"UPDATE credentials SET {', '.join(f'{k}=?' for k in fields)} WHERE id=?", (*fields.values(), row["id"]))
            count("Shared credentials", "updated")
        else:
            fields.update(name=c["name"], created_at=db.now())
            db.ex(f"INSERT INTO credentials({', '.join(fields)}) VALUES({', '.join('?' * len(fields))})",
                  tuple(fields.values()))
            count("Shared credentials", "added")

    shared = {r["name"].lower(): r["id"] for r in shared_creds()}
    jumps = []
    for v in data.get("vms", []):
        ensure_catalog("client", v.get("client"))
        ensure_catalog("environment", v.get("environment"))
        dup = find_duplicate(v.get("client"), v["host"], v.get("port") or 22)
        if dup and not update:
            count("Servers", "unchanged")
            continue
        fields = {"name": v["name"], "client": v.get("client") or "", "environment": v.get("environment") or "",
                  "notes": v.get("notes") or ""}
        if dup:
            vm_id = dup["id"]
            db.ex(f"UPDATE vms SET {', '.join(f'{k}=?' for k in fields)} WHERE id=?", (*fields.values(), vm_id))
            count("Servers", "updated")
        else:
            fields.update(host=v["host"], port=v.get("port") or 22, host_key=v.get("host_key"), created_at=db.now())
            vm_id = db.ex(f"INSERT INTO vms({', '.join(fields)}) VALUES({', '.join('?' * len(fields))})",
                          tuple(fields.values()))
            count("Servers", "added")
        own = v.get("own_credential")
        if own and own.get("username"):
            set_own_credential(vm_id, own["username"], own.get("password") or "", own.get("sudo_password") or "")
        elif v.get("credential") and v["credential"].lower() in shared:
            db.ex("UPDATE vms SET credential_id=? WHERE id=?", (shared[v["credential"].lower()], vm_id))
            db.ex("DELETE FROM credentials WHERE owner_vm_id=?", (vm_id,))
        if v.get("tags"):
            current = [t["id"] for t in tags_by_vm().get(vm_id, [])]
            set_vm_tags(vm_id, current, ",".join(v["tags"]))
        if v.get("jump"):
            jumps.append((vm_id, v["jump"]))
    for vm_id, j in jumps:          # once every server exists, so the bastion can be found
        target = find_duplicate(j.get("client") or "", j.get("host") or "", j.get("port") or 22)
        if target and target["id"] != vm_id:
            db.ex("UPDATE vms SET jump_vm_id=? WHERE id=?", (target["id"], vm_id))

    for cmd in data.get("commands", []):
        row = db.q1("SELECT id FROM saved_commands WHERE name=?", (cmd["name"],))
        vals = (cmd["name"], cmd.get("description"), cmd["command"], int(cmd.get("use_sudo") or 0),
                int(cmd.get("timeout_s") or 60))
        if row and not update:
            count("Saved commands", "unchanged")
        elif row:
            db.ex("UPDATE saved_commands SET name=?, description=?, command=?, use_sudo=?, timeout_s=? WHERE id=?",
                  (*vals, row["id"]))
            count("Saved commands", "updated")
        else:
            db.ex("INSERT INTO saved_commands(name, description, command, use_sudo, timeout_s, created_at) "
                  "VALUES(?,?,?,?,?,?)", (*vals, db.now()))
            count("Saved commands", "added")
    if "commands" in data:
        db.set_setting("commands_seeded", 1)

    for ch in data.get("charts", []):
        filters = dict(ch.get("filters") or {})
        if filters.get("tag"):          # by name (a single string in older exports)
            filters["tag"] = [str(get_or_create_tag(n)) for n in as_list(filters["tag"]) if str(n).strip()]
        if db.q1("SELECT id FROM charts WHERE title=? AND dimension=?", (ch["title"], ch["dimension"])):
            count("Charts", "unchanged")
            continue
        c = chart_from_body({**ch, "filters": filters})
        pos = db.q1("SELECT COALESCE(MAX(position), 0) + 1 n FROM charts")["n"]
        db.ex("INSERT INTO charts(title, kind, dimension, package, filters, max_results, position) VALUES(?,?,?,?,?,?,?)",
              (*c.values(), pos))
        count("Charts", "added")
    if "charts" in data:
        db.set_setting("charts_seeded", 1)

    for p in data.get("probes", []):
        # The same checks as in Settings: a detection runs on every server, the file is not trusted blindly
        fields = [str(p.get(k) or "").strip() for k in ("name", "bin", "command", "regex")]
        if probe_problem(*fields):
            count("Version detections", "unchanged")
            continue
        cpe = probe_cpe(p.get("cpe"), [])
        row = db.q1("SELECT id FROM probes WHERE name=?", (fields[0],))
        vals = (*fields, 1 if p.get("enabled", 1) else 0, cpe)
        if row and not update:
            count("Version detections", "unchanged")
        elif row:
            db.ex("UPDATE probes SET name=?, bin=?, command=?, regex=?, enabled=?, cpe=? WHERE id=?", (*vals, row["id"]))
            count("Version detections", "updated")
        else:
            db.ex("INSERT INTO probes(name, bin, command, regex, enabled, cpe) VALUES(?,?,?,?,?,?)", vals)
            count("Version detections", "added")
    for w in data.get("cve_watch", []):
        if not cve.CVE_RE.match(w.get("cve") or ""):
            continue
        exists = db.q1("SELECT 1 FROM cve_watch WHERE cve=?", (w["cve"],))
        if not exists:      # checked again by the maintenance loop within minutes
            db.ex("INSERT INTO cve_watch(cve, note, added_at) VALUES(?,?,?)", (w["cve"], w.get("note"), w.get("added_at") or db.now()))
        elif update:
            db.ex("UPDATE cve_watch SET note=? WHERE cve=?", (w.get("note"), w["cve"]))
        count("Followed CVEs", "added" if not exists else "updated" if update else "unchanged")
    for u in data.get("unmanaged_ignored", []):
        if u.get("app"):
            exists = db.q1("SELECT 1 FROM unmanaged_ignored WHERE app=?", (u["app"],))
            db.ex("INSERT OR IGNORE INTO unmanaged_ignored(app, ignored_at) VALUES(?,?)", (u["app"], u.get("ignored_at") or db.now()))
            count("Ignored software", "unchanged" if exists else "added")

    applied = 0
    for k, val in (data.get("settings") or {}).items():
        if k in SETTING_LIMITS:          # numbers: within the same limits as in Settings
            val = clamp_setting(k, val)
            if val is None:
                continue
        elif k not in EXTRA_SETTINGS:
            continue
        db.set_setting(k, val)
        applied += 1
    if data.get("settings"):
        summary["Settings"] = {"applied": applied}
        apply_timezone()
    db.bump()
    return summary


@app.post("/backup/export")
async def backup_export(request: Request):
    form = await request.form()
    sections = [s for s in backup.SECTIONS if form.get(f"s_{s}")]
    pw, pw2 = form.get("file_password", ""), form.get("file_password2", "")
    if not sections:
        return backup_page(request, error="Tick at least one thing to export.")
    if len(pw) < 10 or pw != pw2:
        return backup_page(request, error="The file password must have 10+ characters and match.")
    if not await check_master(form.get("master_password", "")):
        return backup_page(request, error="Wrong master password: nothing was exported.")
    data = collect_export(sections)
    blob = await asyncio.to_thread(backup.encrypt, data, pw)
    db.audit("exportacion_completa", ", ".join(sections))
    return file_response(blob, f"lcc_export_{datetime.now(db.TZ):%Y%m%d_%H%M}.lcc", "application/octet-stream")


@app.post("/backup/import")
async def backup_import(request: Request):
    form = await request.form()
    upload = form.get("file")
    if not await check_master(form.get("master_password", "")):
        return backup_page(request, error="Wrong master password: nothing was imported.")
    try:
        data = await asyncio.to_thread(backup.decrypt, await upload.read(), form.get("file_password", ""))
    except backup.BackupError as e:
        return backup_page(request, error=str(e))
    except Exception as e:
        return backup_page(request, error=f"Could not read the file: {e}")
    summary = apply_import(data, form.get("mode") == "update")
    db.audit("importacion_completa", f"{getattr(upload, 'filename', '')}: {summary}")
    return backup_page(request, summary=summary, imported_at=data.get("created_at"))


@app.post("/backup/restore-db")
async def backup_restore_db(request: Request):
    form = await request.form()
    if busy():   # scans, runs or terminals in progress would keep writing into the restored copy
        return backup_page(request, error="Scans, runs or terminals are in progress: wait until they finish (or close them) and restore again.")
    raw = await form["file"].read()
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
    tmp.write(raw)
    tmp.close()
    try:
        check = sqlite3.connect(tmp.name)
        ok = check.execute("SELECT value FROM settings WHERE key='vault_salt'").fetchone()
        check.close()
        if not ok:
            raise ValueError
    except Exception:
        os.unlink(tmp.name)
        return backup_page(request, error="That file is not an exact copy (.db) of this application.")
    # Saves the current database just in case and replaces it with the copy
    safety = os.path.join(db.DATA_DIR, f"antes_de_restaurar_{datetime.now(db.TZ):%Y%m%d_%H%M%S}.db")
    dest = sqlite3.connect(safety)
    db.conn().backup(dest)
    dest.close()
    db.close()
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(db.DB_PATH + suffix):
            os.unlink(db.DB_PATH + suffix)
    shutil.move(tmp.name, db.DB_PATH)
    global stepup_until
    stepup_until = 0.0
    sessions.clear()
    vault.lock()
    ssh.session_auth.clear()
    apply_timezone()                # the restored copy may use another time zone
    db.audit("restauracion", f"Exact copy restored; the previous one was saved as {os.path.basename(safety)}")
    resp = redirect("/login")
    resp.delete_cookie(SESSION_COOKIE)
    return resp


# ---------- automatic scan ----------

async def auto_scan_loop():
    while True:
        await asyncio.sleep(60)
        try:
            hours = int(db.get_setting("auto_scan_hours", 0))
            if hours <= 0 or not vault.unlocked:
                continue
            # Servers that ask for credentials when connecting are only scanned automatically if they are "remembered"
            due = [r for r in db.q("""SELECT * FROM vms WHERE
                                      last_scan_at IS NULL OR last_scan_at < datetime(lnow(), ?)""",
                                   (f"-{hours} hours",)) if not ssh.needs(r)]
            started = collector.start_scans([r["id"] for r in due])
            if started:
                db.audit("escaneo_automatico", f"{started} servers")
        except Exception:
            pass


def apply_retention():
    """Deletes old history according to Settings. The current inventory is never deleted."""
    days = {k: int(db.get_setting(k, d)) for k, d in DEFAULT_SETTINGS.items() if k.startswith("retention_")}
    deleted = 0
    with db.tx() as c:
        cutoff = f"-{days['retention_jobs_days']} days"
        deleted += c.execute("DELETE FROM jobs WHERE created_at < datetime(lnow(),?)", (cutoff,)).rowcount
        cutoff = f"-{days['retention_history_days']} days"
        deleted += c.execute("DELETE FROM scan_history WHERE finished_at < datetime(lnow(),?)",
                             (cutoff,)).rowcount
        # Followed CVEs: old checks and events (the first check of each CVE is kept as its starting point)
        deleted += c.execute("""DELETE FROM cve_watch_history WHERE checked_at < datetime(lnow(),?)
                                AND id NOT IN (SELECT MIN(id) FROM cve_watch_history GROUP BY cve)""",
                             (cutoff,)).rowcount
        deleted += c.execute("DELETE FROM cve_watch_events WHERE at < datetime(lnow(),?)", (cutoff,)).rowcount
        # Many scans in a row with nothing new: only the last 500 per server are kept (and their changes)
        deleted += c.execute("""DELETE FROM scan_history WHERE id IN (SELECT id FROM (SELECT id, ROW_NUMBER()
                                OVER (PARTITION BY vm_id ORDER BY id DESC) rn FROM scan_history) WHERE rn > 500)""").rowcount
        cutoff = f"-{days['retention_audit_days']} days"
        last = c.execute("SELECT id, hash FROM audit WHERE ts < datetime(lnow(),?) ORDER BY id DESC LIMIT 1",
                         (cutoff,)).fetchone()
        if last:   # anchor of the chain: the first record kept must point to the last one deleted
            c.execute("INSERT INTO settings(key, value) VALUES('audit_anchor', ?) "
                      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (last[1] or "",))
            deleted += c.execute("DELETE FROM audit WHERE id <= ?", (last[0],)).rowcount
        # Runs: besides the age limit, only the latest 1000 are kept (each one can hold the output of many servers)
        deleted += c.execute("DELETE FROM jobs WHERE id NOT IN (SELECT id FROM jobs ORDER BY id DESC LIMIT 1000)").rowcount
    db.conn().execute("PRAGMA optimize")
    if deleted > 5000:
        db.conn().execute("VACUUM")
    return deleted


def maybe_auto_lock():
    minutes = int(db.get_setting("auto_lock_minutes", DEFAULT_SETTINGS["auto_lock_minutes"]))
    if minutes > 0 and vault.unlocked and time.time() - last_activity > minutes * 60 and not busy():
        lock_all(f"Automatic lock after {minutes} min of inactivity")
        return True
    return False


_online_lock = asyncio.Lock()
ONLINE_MIN_HOURS = 12   # default: at login, refresh only if the last attempt is older than this


async def refresh_online_data():
    """Downloads the public end-of-life data (only product release cycles; nothing from the inventory).
    Only one download at a time: a second call waits for the first one and reuses its result."""
    async with _online_lock:
        data, index, errors = await asyncio.to_thread(eol.download, db.get_setting("http_proxy", ""))
        eol.store(data, index)
        eol.sync_tags()
        # CISA catalog of actively exploited vulnerabilities, for the CVE lookup
        catalog, kev_error = await asyncio.to_thread(cve.download_kev, db.get_setting("http_proxy", ""))
        if catalog:
            cve.store_kev(catalog)
            kev.prune(catalog)          # CVEs that are no longer candidates
        else:
            errors["cisa-kev"] = kev_error
        epss_error = await refresh_epss()
        if epss_error:
            errors["epss"] = epss_error
        db.set_setting("online_last_attempt", db.now())
        db.set_setting("online_errors", json.dumps(errors))
        return data, errors


EPSS_LOCK = asyncio.Lock()


async def refresh_epss():
    """EPSS: probability of exploitation of every CVE (one public file, ~3 MB). Returns the error, or None."""
    async with EPSS_LOCK:                      # the daily refresh and the KEV task never load it at the same time
        rows, meta, error = await asyncio.to_thread(kev.download_epss, db.get_setting("http_proxy", ""))
        if not rows:
            return error
        kev.epss_begin()
        for i in range(0, len(rows), 20000):   # in pieces, so the app keeps answering meanwhile
            kev.store_epss_chunk(rows[i:i + 20000])
            await asyncio.sleep(0)
        kev.epss_commit()
        db.set_setting("epss_meta", meta or "")
        db.set_setting("epss_fetched_at", db.now())
        # The replaced table leaves its space free inside the file: compacted so the file does not stay bigger
        free, total = (db.conn().execute(f"PRAGMA {p}").fetchone()[0] for p in ("freelist_count", "page_count"))
        if free > total / 5:
            db.conn().execute("VACUUM")
        return None


def epss_age_hours():
    last = db.get_setting("epss_fetched_at", None)
    try:
        return (datetime.now(db.TZ) - datetime.strptime(last, "%Y-%m-%d %H:%M:%S").replace(tzinfo=db.TZ)).total_seconds() / 3600
    except (TypeError, ValueError):
        return float("inf")


def online_min_hours():
    try:
        return max(1, min(168, int(db.get_setting("online_min_hours", ONLINE_MIN_HOURS))))
    except (TypeError, ValueError):
        return ONLINE_MIN_HOURS


def online_due(max_age_s):
    """Automatic refresh allowed (switch on) and the last attempt is older than max_age_s (or never)."""
    if not (vault.initialized and eol.enabled()) or _online_lock.locked():
        return False
    age = online_attempt_age()
    return age is None or age > max_age_s


async def _refresh_in_background():
    try:
        await refresh_online_data()
    except Exception:
        pass   # offline or proxy problem: the error is shown in Settings on the next attempt


def online_attempt_age():
    last = db.get_setting("online_last_attempt", None)
    try:
        return (datetime.now(db.TZ) - datetime.strptime(last, "%Y-%m-%d %H:%M:%S").replace(tzinfo=db.TZ)).total_seconds()
    except (TypeError, ValueError):
        return None


async def maintenance_loop():
    """Every minute: lock on inactivity. Once a day: cleanup of old history and online data refresh."""
    last_cleanup = 0.0
    while True:
        await asyncio.sleep(60)
        try:
            maybe_auto_lock()
            if vault.initialized and time.time() - last_cleanup > 86400:
                last_cleanup = time.time()
                cve.prune()                 # old CVE lookups (also pruned on every new lookup)
                n = apply_retention()
                if n:
                    db.audit("limpieza_historial", f"{n} old records deleted")
            if online_due(86400):
                await refresh_online_data()
            # Followed CVEs: one per minute at most, so the checks are spread out
            if vault.initialized and eol.enabled():
                pending = watch.due()
                if pending:
                    try:
                        await check_watch(pending[0])
                    except Exception as e:
                        # Marked as checked (with the error): otherwise it would be retried every minute
                        # and the other followed CVEs would never get their turn
                        db.ex("UPDATE cve_watch SET checked_at=?, last_error=? WHERE cve=?",
                              (db.now(), f"{type(e).__name__}: {e}"[:300], pending[0]))
        except Exception:
            pass


async def kev_recompute():
    """Compares the kept vendor data of every checked KEV CVE with the current inventory (no network)."""
    for cve_id in kev.checked_cves():
        kev.evaluate_one(cve_id)
        await asyncio.sleep(0)          # the app keeps answering between CVEs
    kev.sync_tag()


async def kev_loop():
    """Automatic exposure to actively exploited vulnerabilities: checks the KEV candidates a few per minute
    (new ones first, the rest weekly) and recalculates the exposure whenever the inventory changes."""
    seen, catalog_retry, epss_retry = None, 0.0, 0.0
    while True:
        await asyncio.sleep(KEV_INTERVAL)
        try:
            if not (vault.initialized and eol.enabled()):
                continue
            catalog = cve.kev_catalog()
            if not kev.catalog_has_products(catalog):
                # No catalog yet, or one from an older version without product names: download it now
                if time.time() - catalog_retry > 3600:
                    catalog_retry = time.time()
                    new, _ = await asyncio.to_thread(cve.download_kev, db.get_setting("http_proxy", ""))
                    if new:
                        cve.store_kev(new)
                continue
            # EPSS: if it was never downloaded (or is older than a day), without waiting for the daily refresh
            if time.time() - epss_retry > 3600 and epss_age_hours() > 24:
                epss_retry = time.time()
                await refresh_epss()
                continue
            sig = kev.inventory_signature()
            if sig != seen:
                seen = sig
                await kev_recompute()
                continue
            pending = kev.due(1)
            if pending:
                try:
                    fetched = await asyncio.to_thread(cve.fetch, pending[0], db.get_setting("http_proxy", ""), cve.inventory_families())
                except Exception as e:
                    fetched = {"sources": {"all": {"data": None, "error": f"{type(e).__name__}: {e}"}}}
                kev.record(pending[0], fetched)
                kev.sync_tag()
        except Exception:
            pass


KEV_INTERVAL = 20      # seconds between two KEV checks: ~180 per hour, gentle with the public sources
_background = set()


def startup():
    db.conn()
    apply_timezone()
    try:
        syslog.configure(db.get_setting("syslog_target", ""))
    except (ValueError, OSError):
        pass
    collector.seed_probes()
    # Runs left half-done by a restart are closed so they do not always show as "in progress"
    db.ex("UPDATE job_results SET status='error', stderr='Interrupted by an application restart' "
          "WHERE status IN ('pending','running')")
    db.ex("UPDATE jobs SET finished_at=? WHERE finished_at IS NULL", (db.now(),))
    for loop in (auto_scan_loop, maintenance_loop, kev_loop):
        _background.add(asyncio.create_task(loop()))


@asynccontextmanager
async def lifespan(_app):
    startup()
    yield
    for task in _background:
        task.cancel()


app.router.lifespan_context = lifespan
