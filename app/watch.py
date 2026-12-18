"""Followed CVEs: re-checked every day so the evolution of the exposure can be seen without searching again.

Each check keeps the counts per state (history) and compares the result per server/container/package with the
previous one, recording the changes as events: a fix published by a vendor where there was none, servers that
got patched, servers newly affected. A check where a source failed is not compared (servers would seem to
disappear and look patched): it is only recorded as an error and retried on the next round.
"""
import json
from datetime import datetime

from . import cve, db

OK_STATES = ("patched", "upstream_patched", "not_affected")
NO_FIX = ("vulnerable_nofix", "wontfix")
EVENT_LABELS = {"first_check": "First check", "fix_published": "Fix published", "patched": "Patched",
                "new_affected": "Newly affected", "check_failed": "Check failed"}
DUE_HOURS = 20          # automatic re-check when the last one is older than this
MAX_NAMES = 8           # servers named in an event before "and N more"


def _key(r):
    return f"{r['vm_id']}|{r['container'] or ''}|{r['package']}"


def _where(r):
    return f"{r['server']}" + (f" ({r['container']})" if r.get("container") else "")


def snapshot(results):
    return {_key(r): {"state": r["state"], "fixed": r["fixed"], "server": r["server"], "container": r["container"],
                      "package": r["package"]} for r in results}


def counts(results):
    """{state: number of servers} like the CVE lookup page."""
    return {s: len({r["vm_id"] for r in results if r["state"] == s}) for s in cve.STATES}


def _names(items):
    names = sorted({_where(i) for i in items})
    extra = len(names) - MAX_NAMES
    return ", ".join(names[:MAX_NAMES]) + (f" and {extra} more" if extra > 0 else "")


def diff(old, new):
    """[(kind, detail)] between two snapshots."""
    events, patched, affected, fixes = [], [], [], {}
    for k, n in new.items():
        o = old.get(k)
        if o is None:
            if n["state"] in cve.BAD_STATES:
                affected.append(n)
        elif o["state"] in cve.BAD_STATES and n["state"] in OK_STATES:
            patched.append(n)
        elif o["state"] in NO_FIX and n["state"] == "vulnerable" and n["fixed"]:
            fixes.setdefault((n["package"], n["fixed"]), []).append(n)
    for k, o in old.items():
        if k not in new and o["state"] in cve.BAD_STATES:
            patched.append({**o, "removed": True})          # no longer installed / no longer involved
    for (package, fixed), items in sorted(fixes.items()):
        events.append(("fix_published", f"{package} {fixed}: {_names(items)}"))
    if patched:
        events.append(("patched", f"{len({_where(p) for p in patched})}: {_names(patched)}"))
    if affected:
        events.append(("new_affected", f"{len({_where(a) for a in affected})}: {_names(affected)}"))
    return events


# ---------- storage ----------

def follow(cve_id, note=""):
    db.ex("""INSERT INTO cve_watch(cve, note, added_at) VALUES(?,?,?)
             ON CONFLICT(cve) DO UPDATE SET note=excluded.note""", (cve_id, (note or "").strip()[:300], db.now()))


def unfollow(cve_id):
    with db.tx() as c:
        for table in ("cve_watch_events", "cve_watch_history", "cve_watch"):
            c.execute(f"DELETE FROM {table} WHERE cve=?", (cve_id,))


def get(cve_id):
    return db.q1("SELECT * FROM cve_watch WHERE cve=?", (cve_id,))


def record(cve_id, results, failed):
    """Stores one check. failed: sources that did not answer (then nothing is compared)."""
    w = get(cve_id)
    if not w:
        return []
    ts = db.now()
    if failed:
        msg = "Sources that did not answer: " + ", ".join(cve.SOURCE_NAMES.get(f, f) for f in failed)
        with db.tx() as c:
            c.execute("UPDATE cve_watch SET checked_at=?, last_error=? WHERE cve=?", (ts, msg, cve_id))
            # Retried every hour while a source is down: the same failure is recorded once, not every hour
            if w["last_error"] != msg:
                c.execute("INSERT INTO cve_watch_events(cve, at, kind, detail) VALUES(?,?,?,?)",
                          (cve_id, ts, "check_failed", msg))
        return [("check_failed", msg)]
    new = snapshot(results)
    old = json.loads(w["snapshot"]) if w["snapshot"] else None
    events = diff(old, new) if old is not None else [("first_check", _summary(counts(results)))]
    with db.tx() as c:
        c.execute("UPDATE cve_watch SET checked_at=?, last_error=NULL, snapshot=? WHERE cve=?",
                  (ts, json.dumps(new), cve_id))
        c.execute("INSERT INTO cve_watch_history(cve, checked_at, counts) VALUES(?,?,?)",
                  (cve_id, ts, json.dumps(counts(results))))
        c.executemany("INSERT INTO cve_watch_events(cve, at, kind, detail) VALUES(?,?,?,?)",
                      [(cve_id, ts, k, d) for k, d in events])
    return events


def _summary(c):
    bad = sum(c.get(s, 0) for s in cve.BAD_STATES)
    return f"{bad} affected, {c.get('patched', 0) + c.get('upstream_patched', 0)} patched"


def history(cve_id, limit=30):
    rows = db.q("SELECT checked_at, counts FROM cve_watch_history WHERE cve=? ORDER BY checked_at DESC LIMIT ?",
                (cve_id, limit))
    return [{"at": r["checked_at"], **json.loads(r["counts"] or "{}")} for r in rows]


def events(cve_id=None, limit=50, since_days=None):
    where, args = [], []
    if cve_id:
        where.append("cve=?")
        args.append(cve_id)
    if since_days:
        where.append("at >= datetime(lnow(),?)")
        args.append(f"-{int(since_days)} days")
    sql = "SELECT * FROM cve_watch_events" + (" WHERE " + " AND ".join(where) if where else "") + \
          " ORDER BY at DESC, id DESC LIMIT ?"
    return db.q(sql, (*args, limit))


def overview():
    """Followed CVEs with their current and first counts of affected servers."""
    out = []
    for w in db.q("SELECT * FROM cve_watch ORDER BY added_at DESC"):
        # Only the first and the latest check are needed (not the whole history, which grows every day)
        hist = [r for r in (db.q1(f"SELECT counts FROM cve_watch_history WHERE cve=? ORDER BY checked_at {o}, id {o} LIMIT 1",
                                  (w["cve"],)) for o in ("ASC", "DESC")) if r]
        first = json.loads(hist[0]["counts"]) if hist else {}
        last = json.loads(hist[-1]["counts"]) if hist else {}
        bad = lambda c: sum(c.get(s, 0) for s in cve.BAD_STATES)
        ev = db.q1("SELECT kind, detail, at FROM cve_watch_events WHERE cve=? ORDER BY at DESC, id DESC LIMIT 1",
                   (w["cve"],))
        out.append({**dict(w), "affected_first": bad(first) if hist else None, "affected_now": bad(last) if hist else None,
                    "no_fix_now": last.get("vulnerable_nofix", 0) + last.get("wontfix", 0) if hist else None,
                    "patched_now": (last.get("patched", 0) + last.get("upstream_patched", 0)) if hist else None,
                    "last_event": dict(ev) if ev else None, "kev": cve.kev_info(w["cve"]), "epss": _epss(w["cve"])})
    return out


def _epss(cve_id):
    r = db.q1("SELECT score, percentile FROM epss WHERE cve=?", (cve_id,))
    return {"score": r["score"], "percentile": r["percentile"]} if r else None


def due():
    """Followed CVEs whose last check is older than DUE_HOURS (or never checked)."""
    out = []
    for w in db.q("SELECT cve, checked_at, last_error FROM cve_watch ORDER BY checked_at IS NOT NULL, checked_at"):
        try:
            age = (datetime.now(db.TZ) - datetime.strptime(w["checked_at"], "%Y-%m-%d %H:%M:%S")
                   .replace(tzinfo=db.TZ)).total_seconds() if w["checked_at"] else None
        except ValueError:
            age = None
        limit = 3600 if w["last_error"] else DUE_HOURS * 3600      # a failed check is retried after an hour
        if age is None or age > limit:
            out.append(w["cve"])
    return out
