"""Automatic exposure to actively exploited vulnerabilities (CISA KEV catalog) and their EPSS score.

The KEV catalog lists ~2,000 CVEs, most of them for products that never run on a Linux server (Windows,
routers, phones...). Checking each one with every source would take days and thousands of requests, so:

1. Prefilter (local, instant): a KEV entry is a candidate when its product name looks like something in the
   inventory (installed package or its source package, version detection, unmanaged program). The match is
   deliberately generous: a wrong candidate only costs one lookup, a missed one would hide an exposure.
2. Precise check (background, a few per minute): the candidates are looked up with the same sources and rules
   as the CVE lookup page (Red Hat, Ubuntu, Debian, Alpine, CVE.org, NVD), and the vendor data is kept.
3. The kept vendor data is compared again with the inventory, without the network, whenever it changes (new
   scans), so the exposure follows the patches. New KEV entries are checked first; the rest once a week.

Nothing about the inventory leaves the machine: only CVE IDs are asked to the public sources, as in the lookup.
"""
import csv
import gzip
import io
import json
import re

from . import cve, db

RECHECK_DAYS = 7             # vendor data of each candidate is asked again once a week
RETRY_HOURS = 1              # a check where a source failed is retried after an hour
TAG = "KEV"                  # automatic tag of the servers exposed to an actively exploited vulnerability

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_MAX_BYTES = 30_000_000

# Words that say nothing about which software it is
STOPWORDS = {"server", "servers", "client", "data", "center", "enterprise", "linux", "http", "https", "framework",
             "management", "multiple", "products", "product", "system", "systems", "web", "application",
             "applications", "edition", "suite", "platform", "service", "services", "core", "open", "source",
             "manager", "console", "gateway", "and", "for", "the", "with", "secure", "security", "remote", "access",
             "network", "networks", "cloud", "mobile", "desktop", "studio", "express", "standard", "professional",
             "plugin", "module", "library", "runtime", "engine", "agent", "tools", "connect", "portal", "appliance",
             "software", "firmware", "player", "graphics", "device", "interface", "unit", "driver", "processing",
             "user", "help", "desk", "backup", "media", "file", "files", "session", "policy", "unified",
             "communications", "control", "firewall", "router", "camera", "endpoint", "integrated", "builtin"}
# KEV product names that are known under other package names (generous: the precise check decides)
ALIASES = {
    "kernel": ["kernel", "linux"], "httpserver": ["httpd", "apache2"], "log4j": ["log4j", "liblog4j"],
    "log4j2": ["log4j", "liblog4j2"], "javase": ["java", "openjdk", "jdk", "jre"], "jre": ["java", "openjdk"],
    "jdk": ["java", "openjdk"], "glibc": ["glibc", "libc6"], "gnuclibrary": ["glibc", "libc6"],
    "openssh": ["openssh", "ssh"], "polkit": ["polkit", "policykit"], "policykit": ["polkit", "policykit"],
    "bash": ["bash"], "openssl": ["openssl", "libssl"], "mysql": ["mysql", "mariadb"], "samba": ["samba"],
    "springframework": ["spring", "libspring"], "struts": ["struts"], "xz": ["xz", "liblzma"],
}


def norm(text):
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def keys_for(vendor, product):
    """Names a KEV entry could be installed as (normalized)."""
    keys = set()
    full = norm(product)
    for k in (full, norm(re.sub(re.escape(vendor or ""), "", product or "", flags=re.I))):
        if k:
            keys.add(k)
            keys.update(ALIASES.get(k, []))
    for word in re.findall(r"[A-Za-z][A-Za-z0-9+]*", product or ""):
        w = norm(word)
        if len(w) >= 3 and w not in STOPWORDS:
            keys.add(w)
            keys.update(ALIASES.get(w, []))
    return {k for k in keys if k not in STOPWORDS}


def inventory_names():
    """Normalized names of everything installed: packages, their source packages, version detections and
    unmanaged programs."""
    names = set()
    for r in db.q("SELECT DISTINCT name FROM packages UNION SELECT DISTINCT src_name FROM packages "
                  "UNION SELECT name FROM probes"):
        if r[0]:
            names.add(norm(r[0]))
    for r in db.q("SELECT DISTINCT path FROM unmanaged"):
        names.add(norm(r["path"].rsplit("/", 1)[-1]))
    names.discard("")
    return names


def is_candidate(entry, names, prefixes):
    for k in keys_for(entry.get("vendorProject"), entry.get("product")):
        if k in names:
            return True
        if len(k) >= 4 and any(n.startswith(k) for n in prefixes.get(k[:4], ())):
            return True
    return False


def inventory_signature():
    """Changes when the inventory changes (a scan, a server added or deleted): cheap to read every few seconds."""
    r = db.q1("SELECT (SELECT MAX(id) FROM scan_history) s, (SELECT COUNT(*) FROM vms) n, "
              "(SELECT COUNT(*) FROM probes WHERE enabled=1) p")
    return (r["s"], r["n"], r["p"])


_CANDIDATES = {}


def candidates(catalog=None):
    """KEV CVEs whose product looks like something in the inventory (kept until the inventory or catalog change)."""
    catalog = catalog if catalog is not None else (cve.kev_catalog() or {})
    key = (id(catalog), len(catalog), inventory_signature())
    if _CANDIDATES.get("key") == key:
        return _CANDIDATES["list"]
    names = inventory_names()
    prefixes = {}
    for n in names:
        prefixes.setdefault(n[:4], []).append(n)
    found = [c for c, e in catalog.items() if is_candidate(e, names, prefixes)]
    _CANDIDATES.update(key=key, list=found)
    return found


def catalog_has_products(catalog):
    """Catalogs downloaded by older versions kept no product name: the prefilter needs a new download."""
    return bool(catalog) and all("product" in e for e in list(catalog.values())[:20])


# ---------- background checks ----------

def due(limit=1):
    """Candidates to check now: never checked (newest KEV entries first), a failed check after an hour, the
    others after a week."""
    catalog = cve.kev_catalog() or {}
    cands = candidates(catalog)
    if not cands:
        return []
    checks = {r["cve"]: r for r in db.q("SELECT cve, checked_at, last_error FROM kev_checks")}
    week = db.q1("SELECT datetime(lnow(), ?) t", (f"-{RECHECK_DAYS} days",))["t"]
    hour = db.q1("SELECT datetime(lnow(), ?) t", (f"-{RETRY_HOURS} hours",))["t"]
    never = sorted((c for c in cands if c not in checks), key=lambda c: catalog[c].get("dateAdded", ""), reverse=True)
    old = sorted((c for c in cands if c in checks and (checks[c]["checked_at"] or "") < (hour if checks[c]["last_error"]
                                                                                           else week)),
                 key=lambda c: checks[c]["checked_at"] or "")
    return (never + old)[:limit]


def record(cve_id, fetched):
    """Keeps the vendor data of one check and compares it with the inventory."""
    failed = cve._failed(fetched["sources"])
    answered = any(s.get("error") is None for s in fetched["sources"].values())
    old = db.q1("SELECT data FROM kev_checks WHERE cve=?", (cve_id,))
    # A failed source does not erase the data of the last good check
    data = json.dumps({"sources": fetched["sources"]}) if answered and not failed or not old else old["data"]
    error = ("Sources that did not answer: " + ", ".join(cve.SOURCE_NAMES.get(f, f) for f in failed)) if failed else None
    db.ex("INSERT INTO kev_checks(cve, checked_at, last_error, data) VALUES(?,?,?,?) ON CONFLICT(cve) DO UPDATE "
          "SET checked_at=excluded.checked_at, last_error=excluded.last_error, data=excluded.data",
          (cve_id, db.now(), error, data))
    evaluate_one(cve_id)


def evaluate_one(cve_id):
    """Current exposure of the inventory to one checked KEV CVE (only the bad states are kept)."""
    row = db.q1("SELECT data FROM kev_checks WHERE cve=?", (cve_id,))
    results = []
    if row and row["data"]:
        data = json.loads(row["data"])
        results = [r for r in cve.evaluate(cve.rules_of(data), cve.vendor_data(data)) if r["state"] in cve.BAD_STATES]
    with db.tx() as c:
        c.execute("DELETE FROM kev_hits WHERE cve=?", (cve_id,))
        c.executemany("""INSERT INTO kev_hits(cve, vm_id, container, package, installed, fixed, state, advisory, via, note)
                         VALUES(?,?,?,?,?,?,?,?,?,?)""",
                      [(cve_id, r["vm_id"], r["container"], r["package"], r.get("installed"), r.get("fixed"),
                        r["state"], r.get("advisory") or "", r.get("via") or "", r.get("note") or "") for r in results])
    return len(results)


def checked_cves():
    return [r["cve"] for r in db.q("SELECT cve FROM kev_checks ORDER BY cve")]


def prune(catalog):
    """Checks of CVEs that left the catalog or are no longer candidates (software removed) are deleted."""
    keep = set(candidates(catalog))
    gone = [c for c in checked_cves() if c not in keep]
    with db.tx() as c:
        c.executemany("DELETE FROM kev_checks WHERE cve=?", [(g,) for g in gone])
        c.executemany("DELETE FROM kev_hits WHERE cve=?", [(g,) for g in gone])
    return len(gone)


def sync_tag():
    """Adds or removes the KEV tag: servers (or their containers) exposed to an actively exploited vulnerability."""
    exposed = {r["vm_id"] for r in db.q("SELECT DISTINCT vm_id FROM kev_hits")}
    with db.tx() as c:
        row = c.execute("SELECT id FROM tags WHERE name=?", (TAG,)).fetchone()
        tag_id = row["id"] if row else c.execute("INSERT INTO tags(name, color) VALUES(?,?)", (TAG, "#e34948")).lastrowid
        current = {r["vm_id"] for r in c.execute("SELECT vm_id FROM vm_tags WHERE tag_id=?", (tag_id,))}
        c.executemany("DELETE FROM vm_tags WHERE vm_id=? AND tag_id=?", [(v, tag_id) for v in current - exposed])
        c.executemany("INSERT OR IGNORE INTO vm_tags(vm_id, tag_id) VALUES(?,?)", [(v, tag_id) for v in exposed - current])
    db.bump()
    return len(exposed)


# ---------- what the pages show ----------

def status():
    """Progress of the automatic checks, for the page."""
    catalog = cve.kev_catalog()
    cands = candidates(catalog) if catalog else []
    checked = db.q1("SELECT COUNT(*) n, MAX(checked_at) last, SUM(last_error IS NOT NULL) failed FROM kev_checks")
    return {"catalog": len(catalog or {}), "candidates": len(cands), "checked": checked["n"] or 0,
            "failed": checked["failed"] or 0, "last": checked["last"], "has_products": catalog_has_products(catalog),
            "fetched_at": cve.kev_loaded()[1]}


def exposure(vm_id=None, client=None, vm_ids=None):
    """[{cve, info, epss, cvss, rows: [...]}] for the KEV CVEs that affect the inventory (or one server / organization
    / set of servers), most urgent first (ransomware use, then EPSS)."""
    where, args = [], []
    if vm_ids is not None:
        ids = sorted({int(i) for i in vm_ids})
        if not ids:
            return []
        where.append(f"h.vm_id IN ({','.join('?' * len(ids))})")
        args += ids
    if vm_id:
        where.append("h.vm_id=?")
        args.append(vm_id)
    if client is not None:
        where.append("COALESCE(v.client, '')=?")
        args.append(client)
    rows = db.q(f"""SELECT h.*, v.name server, v.host, v.client, v.environment,
                          COALESCE(c.os_name, v.os_name) os_name, COALESCE(c.os_version, v.os_version) os_version
                   FROM kev_hits h JOIN vms v ON v.id=h.vm_id
                   LEFT JOIN containers c ON c.vm_id=h.vm_id AND c.name=h.container
                   {'WHERE ' + ' AND '.join(where) if where else ''}
                   ORDER BY h.cve DESC, v.client, v.name, h.container""", args)
    out = {}
    for r in rows:
        item = out.setdefault(r["cve"], {"cve": r["cve"], "info": cve.kev_info(r["cve"]) or {},
                                         "epss": epss(r["cve"]), "rows": []})
        item["rows"].append(dict(r))
    scores = cvss_of(list(out))
    for item in out.values():
        item["cvss"] = scores.get(item["cve"])
        item["servers"] = len({r["vm_id"] for r in item["rows"]})
        item["nofix"] = all(r["state"] != "vulnerable" for r in item["rows"])
    ransom = lambda i: (i["info"].get("knownRansomwareCampaignUse") or "").lower() == "known"
    return sorted(out.values(), key=lambda i: (not ransom(i), -((i["epss"] or {}).get("score") or 0),
                                               i["info"].get("dateAdded", "")), reverse=False)


def cvss_of(cve_ids):
    """{cve: CVSS base score} from the data already stored by the checks (Red Hat, Ubuntu or NVD): nothing is
    asked to the internet. Followed CVEs and recent lookups are used too when the KEV check has none."""
    out = {}
    ids = list(dict.fromkeys(cve_ids))
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        ph = ",".join("?" * len(part))
        rows = db.q(f"SELECT cve, data FROM kev_checks WHERE cve IN ({ph}) AND data IS NOT NULL", part)
        rows += db.q(f"SELECT key cve, data FROM online_data WHERE source='cve' AND key IN ({ph})", part)
        for r in rows:
            if r["cve"] in out:
                continue
            try:
                score = cve.info_of(json.loads(r["data"])).get("cvss")
                if score not in (None, ""):
                    out[r["cve"]] = round(float(score), 1)
            except (ValueError, TypeError, KeyError):
                continue
    return out


def exposed_servers(client=None):
    sql = "SELECT COUNT(DISTINCT h.vm_id) n FROM kev_hits h JOIN vms v ON v.id=h.vm_id"
    if client is not None:
        return db.q1(sql + " WHERE COALESCE(v.client, '')=?", (client,))["n"]
    return db.q1(sql)["n"]


# ---------- EPSS (FIRST.org): probability of exploitation in the next 30 days ----------

def download_epss(proxy=""):
    """(rows [(cve, score, percentile)], model/date line, error). Runs in a worker thread."""
    opener = cve._opener(proxy)
    try:
        with opener.open(EPSS_URL, timeout=90) as resp:
            raw = resp.read(EPSS_MAX_BYTES + 1)
        if len(raw) > EPSS_MAX_BYTES:
            return None, None, "file too large"
        text = gzip.decompress(raw).decode("utf-8", "replace")
    except Exception as e:
        return None, None, f"{type(e).__name__}: {e}"
    lines = text.splitlines()
    meta = lines[0].lstrip("#") if lines and lines[0].startswith("#") else ""
    reader = csv.DictReader(io.StringIO("\n".join(lines[1:] if meta else lines)))
    rows = []
    for r in reader:
        try:
            if cve.CVE_RE.match(r.get("cve") or ""):
                rows.append((r["cve"], float(r["epss"]), float(r["percentile"])))
        except (TypeError, ValueError, KeyError):
            continue
    if not rows:
        return None, None, "unexpected format"
    return rows, meta, None


def epss_begin():
    """Each download fills a new table that replaces the old one at the end: the data never accumulates (CVEs
    that leave the file go too) and the lookups never see it half loaded."""
    with db.tx() as c:
        c.execute("DROP TABLE IF EXISTS epss_new")
        c.execute("CREATE TABLE epss_new (cve TEXT PRIMARY KEY, score REAL, percentile REAL) WITHOUT ROWID")


def store_epss_chunk(rows):
    with db.tx() as c:
        c.executemany("INSERT OR REPLACE INTO epss_new(cve, score, percentile) VALUES(?,?,?)", rows)


def epss_commit():
    with db.tx() as c:
        c.execute("DROP TABLE IF EXISTS epss")
        c.execute("ALTER TABLE epss_new RENAME TO epss")


def epss(cve_id):
    r = db.q1("SELECT score, percentile FROM epss WHERE cve=?", (cve_id,))
    return {"score": r["score"], "percentile": r["percentile"]} if r else None
