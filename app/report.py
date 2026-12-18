"""Reports: several templates (executive summary, vulnerabilities, patching, end of life, complete) over any set of
servers (organizations, environments, tags), with the sections and charts chosen by the user. The same data feeds
the printable page (save as PDF from the browser) and the Excel file (with native Excel charts).
Nothing is asked to the servers or to the internet: only what the app already knows is used."""
import io
import json
import math

from openpyxl import Workbook
from openpyxl.chart import BarChart, PieChart, Reference
from openpyxl.chart.label import DataLabelList
from openpyxl.chart.series import DataPoint
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

from . import cve, db, eol, kev

STALE_UPDATE_DAYS = 30
STALE_SCAN_DAYS = 7
TOP_EXECUTIVE = 10            # the executive summary lists only the most urgent exploited vulnerabilities

SECTIONS = {
    "kpis": "Key figures",
    "charts": "Charts",
    "kev": "Actively exploited vulnerabilities (CISA KEV)",
    "followed": "Followed CVEs that affect it",
    "patch": "Patch status",
    "support": "Support status",
    "problems": "Servers that could not be checked",
    "orgs": "By organization",
    "servers": "Servers",
}
TEMPLATES = {
    "executive": {"label": "Executive summary",
                  "desc": "One or two pages for management: key figures, charts and only the most urgent issues.",
                  "sections": ["kpis", "charts", "kev", "support", "orgs"],
                  "charts": ["exposure", "support", "patch_age", "os"]},
    "vulnerabilities": {"label": "Vulnerabilities",
                        "desc": "Actively exploited vulnerabilities and followed CVEs, with CVSS, EPSS, affected "
                                "servers and the fixed version.",
                        "sections": ["kpis", "charts", "kev", "followed"],
                        "charts": ["exposure", "kev_cvss", "kev_epss", "kev_fix"]},
    "patching": {"label": "Patch status",
                 "desc": "Pending and security updates, age of the last update and reboots pending.",
                 "sections": ["kpis", "charts", "patch", "problems"],
                 "charts": ["patch_age", "security", "reboot"]},
    "eol": {"label": "End of life",
            "desc": "Operating systems and third-party applications without security support, or about to lose it.",
            "sections": ["kpis", "charts", "support"],
            "charts": ["support", "apps_support", "eol_os"]},
    "full": {"label": "Complete report",
             "desc": "Everything: every section and chart, and the list of servers.",
             "sections": list(SECTIONS),
             "charts": ["exposure", "support", "patch_age", "security", "kev_cvss", "os"]},
}

# Colors (validated categorical palette and status colors: see the dataviz reference)
SERIES = "#257de0"
GOOD, WARNING, SERIOUS, CRITICAL, UNKNOWN = "#0aac23", "#fbb315", "#f18a59", "#dc3c3d", "#a3a3a3"
SUPPORT = {"ok": "Supported", "soon": "Ends soon", "eol": "End of life", "unknown": "Unknown"}


def organizations():
    """[{client, servers, exposed, last_ok}] for the quick list of reports."""
    rows = db.q("SELECT COALESCE(client,'') c, COUNT(*) n, MAX(last_ok_at) last_ok FROM vms GROUP BY 1 ORDER BY 1")
    exposed = {r["c"]: r["n"] for r in db.q("""SELECT COALESCE(v.client,'') c, COUNT(DISTINCT h.vm_id) n
                                               FROM kev_hits h JOIN vms v ON v.id=h.vm_id GROUP BY 1""")}
    return [{"client": r["c"], "servers": r["n"], "last_ok": r["last_ok"], "exposed": exposed.get(r["c"], 0)} for r in rows]


def options(template, sections):
    """(template key, chosen sections in the template's order): unknown values fall back to the defaults."""
    template = template if template in TEMPLATES else "full"
    chosen = [s for s in SECTIONS if s in (sections or [])] or TEMPLATES[template]["sections"]
    return template, chosen


def build(vm_ids, template="full", sections=None, title="", intro="", scope=""):
    """Everything the report shows for the given servers."""
    template, sections = options(template, sections)
    ids = set(vm_ids)
    servers = [dict(v) for v in db.q("SELECT * FROM vms ORDER BY client, environment, name") if v["id"] in ids]
    tags = {}
    for r in db.q("SELECT vt.vm_id, t.name FROM vm_tags vt JOIN tags t ON t.id=vt.tag_id ORDER BY t.name"):
        if r["vm_id"] in ids:
            tags.setdefault(r["vm_id"], []).append(r["name"])
    stale_upd = db.q1("SELECT datetime(lnow(), ?) t", (f"-{STALE_UPDATE_DAYS} days",))["t"]
    stale_scan = db.q1("SELECT datetime(lnow(), ?) t", (f"-{STALE_SCAN_DAYS} days",))["t"]
    days = {r["id"]: r["d"] for r in db.q("SELECT id, julianday(lnow()) - julianday(last_pkg_update) d FROM vms")}
    support, apps, app_states = [], [], {"ok": 0, "soon": 0, "eol": 0, "unknown": 0}
    for v in servers:
        v["tags"] = tags.get(v["id"], [])
        v["support"] = eol.os_status(v) if v["os_name"] else {"state": "unknown"}
        v["update_days"] = days.get(v["id"])
        v["stale_update"] = bool(v["last_pkg_update"] and v["last_pkg_update"] < stale_upd)
        v["stale_scan"] = not v["last_ok_at"] or v["last_ok_at"] < stale_scan
        if v["support"]["state"] in ("eol", "soon"):
            support.append(v)
        for a in eol.app_status(v["id"], v["os_id"]):
            if a["third_party"]:
                app_states[a["state"] if a["state"] in app_states else "unknown"] += 1
                if a["state"] in ("eol", "soon"):
                    apps.append({**a, "server": v["name"], "vm_id": v["id"]})
    exploited = kev.exposure(vm_ids=ids) if ids else []
    followed_cves = followed(ids)
    kev_servers = {r["vm_id"] for k in exploited for r in k["rows"]}
    summary = {
        "servers": len(servers),
        "scan_ok": sum(1 for v in servers if not v["stale_scan"]),
        "scan_error": sum(1 for v in servers if v["last_scan_status"] == "error"),
        "never": sum(1 for v in servers if not v["last_ok_at"]),
        "os_eol": sum(1 for v in servers if v["support"]["state"] == "eol"),
        "os_soon": sum(1 for v in servers if v["support"]["state"] == "soon"),
        "apps_eol": len({a["vm_id"] for a in apps if a["state"] == "eol"}),
        "kev_servers": len(kev_servers),
        "kev_cves": len(exploited),
        "kev_critical": sum(1 for k in exploited if (k.get("cvss") or 0) >= 9),
        "followed": len(followed_cves),
        "security": sum(1 for v in servers if (v["pending_security"] or 0) > 0),
        "security_total": sum(v["pending_security"] or 0 for v in servers),
        "updates_total": sum(v["pending_updates"] or 0 for v in servers),
        "reboot": sum(1 for v in servers if v["reboot_required"] == 1),
        "stale_update": sum(1 for v in servers if v["stale_update"]),
    }
    patch = sorted([v for v in servers if (v["pending_security"] or 0) > 0 or v["stale_update"] or v["reboot_required"] == 1],
                   key=lambda v: (-(v["pending_security"] or 0), -(v["update_days"] or 0)))
    data = {"template": template, "template_label": TEMPLATES[template]["label"], "sections": sections,
            "title": title.strip(), "intro": intro.strip(), "scope": scope, "generated_at": db.now(),
            "summary": summary, "servers": servers, "kev": exploited, "kev_shown": exploited[:TOP_EXECUTIVE]
            if template == "executive" else exploited, "followed": followed_cves, "support": support, "apps": apps,
            "patch": patch, "problems": [v for v in servers if v["last_scan_status"] == "error" or not v["last_ok_at"]],
            "orgs": by_organization(servers, kev_servers)}
    data["charts"] = [c for c in (chart(k, data, app_states, kev_servers) for k in TEMPLATES[template]["charts"]) if c]
    return data


def by_organization(servers, kev_servers):
    out = {}
    for v in servers:
        o = out.setdefault(v["client"] or "", {"client": v["client"] or "", "servers": 0, "exposed": 0, "os_eol": 0,
                                               "security": 0, "stale_update": 0, "reboot": 0})
        o["servers"] += 1
        o["exposed"] += v["id"] in kev_servers
        o["os_eol"] += v["support"]["state"] == "eol"
        o["security"] += (v["pending_security"] or 0) > 0
        o["stale_update"] += v["stale_update"]
        o["reboot"] += v["reboot_required"] == 1
    return sorted(out.values(), key=lambda o: o["client"].lower())


def followed(ids):
    """Followed CVEs that still affect the given servers (from the last check of each one)."""
    out = []
    watch = db.q("SELECT cve, note, checked_at, snapshot FROM cve_watch ORDER BY cve DESC")
    scores = kev.cvss_of([w["cve"] for w in watch])
    for w in watch:
        try:
            snap = json.loads(w["snapshot"] or "{}")
        except ValueError:
            continue
        rows = [{**s, "vm_id": int(k.split("|", 1)[0])} for k, s in snap.items()
                if s.get("state") in cve.BAD_STATES and k.split("|", 1)[0].isdigit() and int(k.split("|", 1)[0]) in ids]
        if rows:
            out.append({"cve": w["cve"], "note": w["note"], "checked_at": w["checked_at"], "rows": rows,
                        "servers": len({r["vm_id"] for r in rows}), "kev": cve.kev_info(w["cve"]),
                        "epss": kev.epss(w["cve"]), "cvss": scores.get(w["cve"])})
    return out


# ---------- charts ----------

def _bucket(value, edges):
    for label, test in edges:
        if test(value):
            return label
    return None


def chart(key, d, app_states, kev_servers):
    """{key, title, kind: donut|bars, items: [{label, value, color}], total} or None when there is nothing."""
    servers, s = d["servers"], d["summary"]
    if not servers:
        return None
    if key == "exposure":
        return _donut(key, "Exposure to exploited vulnerabilities (KEV)", [
            ("Exposed", s["kev_servers"], CRITICAL), ("Not exposed", s["servers"] - s["kev_servers"], GOOD)], "servers")
    if key == "support":
        counts = {k: sum(1 for v in servers if v["support"]["state"] == k) for k in SUPPORT}
        return _donut(key, "Operating system support", [(SUPPORT[k], counts[k], c) for k, c in
                      (("ok", GOOD), ("soon", WARNING), ("eol", CRITICAL), ("unknown", UNKNOWN))], "servers")
    if key == "apps_support":
        return _donut(key, "Third-party applications support", [(SUPPORT[k], app_states[k], c) for k, c in
                      (("ok", GOOD), ("soon", WARNING), ("eol", CRITICAL), ("unknown", UNKNOWN))], "applications")
    if key == "reboot":
        r = s["reboot"]
        return _donut(key, "Reboot required", [("Required", r, WARNING), ("Not required", s["servers"] - r, GOOD)], "servers")
    if key == "patch_age":
        edges = [("< 7 days", lambda x: x is not None and x < 7), ("7-30 days", lambda x: x is not None and x < 30),
                 ("30-90 days", lambda x: x is not None and x < 90), ("90-365 days", lambda x: x is not None and x < 365),
                 ("> 1 year", lambda x: x is not None), ("Unknown", lambda x: True)]
        colors = [GOOD, GOOD, WARNING, SERIOUS, CRITICAL, UNKNOWN]
        counts = {label: 0 for label, _ in edges}
        for v in servers:
            counts[_bucket(v["update_days"], edges)] += 1
        return _bars(key, "Age of the last update", [(l, counts[l], c) for (l, _), c in zip(edges, colors)], "servers")
    if key == "security":
        edges = [("0", lambda x: x == 0), ("1-5", lambda x: x is not None and x <= 5),
                 ("6-20", lambda x: x is not None and x <= 20), ("> 20", lambda x: x is not None), ("Unknown", lambda x: True)]
        colors = [GOOD, WARNING, SERIOUS, CRITICAL, UNKNOWN]
        counts = {label: 0 for label, _ in edges}
        for v in servers:
            counts[_bucket(v["pending_security"], edges)] += 1
        return _bars(key, "Pending security updates per server", [(l, counts[l], c) for (l, _), c in zip(edges, colors)],
                     "servers")
    if key == "os":
        counts = {}
        for v in servers:
            name = f"{v['os_name'] or 'Unknown'} {v['os_version'] or ''}".strip()
            counts[name] = counts.get(name, 0) + 1
        top = sorted(counts.items(), key=lambda x: (-x[1], x[0]))
        items = [(n, c, SERIES) for n, c in top[:8]]
        if len(top) > 8:
            items.append(("Other", sum(c for _, c in top[8:]), UNKNOWN))
        return _bars(key, "Operating systems", items, "servers")
    if key == "eol_os":
        counts = {}
        for v in servers:
            if v["support"]["state"] in ("eol", "soon"):
                name = f"{v['os_name'] or ''} {v['os_version'] or ''}".strip()
                counts[(name, v["support"]["state"])] = counts.get((name, v["support"]["state"]), 0) + 1
        items = [(n, c, CRITICAL if st == "eol" else WARNING) for (n, st), c in sorted(counts.items(), key=lambda x: -x[1])[:10]]
        return _bars(key, "Systems without support or about to lose it", items, "servers") if items else None
    if key in ("kev_cvss", "kev_epss", "kev_fix"):
        if not d["kev"]:
            return None
        if key == "kev_cvss":
            edges = [("Critical (9-10)", lambda x: x is not None and x >= 9), ("High (7-8.9)", lambda x: x is not None and x >= 7),
                     ("Medium (4-6.9)", lambda x: x is not None and x >= 4), ("Low (< 4)", lambda x: x is not None),
                     ("Unknown", lambda x: True)]
            counts = {l: 0 for l, _ in edges}
            for k in d["kev"]:
                counts[_bucket(k.get("cvss"), edges)] += 1
            return _bars(key, "Exploited vulnerabilities by severity (CVSS)",
                         [(l, counts[l], c) for (l, _), c in zip(edges, [CRITICAL, SERIOUS, WARNING, GOOD, UNKNOWN])], "CVE")
        if key == "kev_epss":
            edges = [("≥ 50%", lambda x: x is not None and x >= .5), ("10-50%", lambda x: x is not None and x >= .1),
                     ("1-10%", lambda x: x is not None and x >= .01), ("< 1%", lambda x: x is not None), ("Unknown", lambda x: True)]
            counts = {l: 0 for l, _ in edges}
            for k in d["kev"]:
                counts[_bucket((k["epss"] or {}).get("score"), edges)] += 1
            return _bars(key, "Exploited vulnerabilities by probability of exploitation (EPSS)",
                         [(l, counts[l], c) for (l, _), c in zip(edges, [CRITICAL, SERIOUS, WARNING, GOOD, UNKNOWN])], "CVE")
        fix = sum(1 for k in d["kev"] if not k["nofix"])
        return _donut(key, "Is there a fixed version?", [("Fix available", fix, WARNING),
                                                         ("No fix yet", len(d["kev"]) - fix, CRITICAL)], "CVE")
    return None


def _bars(key, title, items, unit):
    top = max([v for _, v, _ in items] or [0]) or 1
    return {"key": key, "title": title, "kind": "bars", "unit": unit, "total": sum(v for _, v, _ in items),
            "items": [{"label": l, "value": v, "color": c, "pct": round(100 * v / top, 1)} for l, v, c in items]}


def _donut(key, title, items, unit):
    """Slices as SVG paths of a ring (outer radius 60, inner 38, centre 70,70)."""
    total = sum(v for _, v, _ in items)
    out, angle = [], -math.pi / 2
    for label, value, color in items:
        share = value / total if total else 0
        path = None
        if value and share >= 0.9999:
            path = "M70 10 A60 60 0 1 1 69.99 10 L69.99 32 A38 38 0 1 0 70 32 Z"
        elif value:
            end = angle + share * 2 * math.pi
            large = 1 if share > 0.5 else 0
            p = lambda r, a: f"{70 + r * math.cos(a):.2f} {70 + r * math.sin(a):.2f}"
            path = (f"M{p(60, angle)} A60 60 0 {large} 1 {p(60, end)} L{p(38, end)} "
                    f"A38 38 0 {large} 0 {p(38, angle)} Z")
            angle = end
        out.append({"label": label, "value": value, "color": color, "path": path,
                    "share": round(100 * share) if total else 0})
    return {"key": key, "title": title, "kind": "donut", "unit": unit, "total": total, "items": out}


# ---------- Excel ----------

HEAD_FILL = PatternFill("solid", fgColor="1E293B")


def _sheet(wb, title, headers, rows, widths=None):
    ws = wb.create_sheet(title[:31])
    ws.append(headers)
    for r in rows:
        ws.append(["" if x is None else x for x in r])
        for cell in ws[ws.max_row]:          # a value starting with '=' must stay text, never a formula
            if cell.data_type == "f":
                cell.data_type = "s"
    for i, _ in enumerate(headers, start=1):
        c = ws.cell(row=1, column=i)
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = HEAD_FILL
        ws.column_dimensions[get_column_letter(i)].width = (widths or {}).get(i, 20)
    ws.freeze_panes = "A2"
    if rows:
        ws.auto_filter.ref = ws.dimensions
    return ws


def _excel_charts(wb, charts, tr):
    """One small table per chart and its native Excel chart beside it."""
    ws = wb.create_sheet(tr("Charts")[:31], 1)
    ws.column_dimensions["A"].width = 34
    row = 1
    for c in charts:
        ws.cell(row=row, column=1, value=tr(c["title"])).font = Font(bold=True, size=12)
        ws.cell(row=row + 1, column=1, value=tr("Item")).font = Font(bold=True)
        ws.cell(row=row + 1, column=2, value=tr(c["unit"].capitalize()) if c["unit"] != "CVE" else "CVE").font = Font(bold=True)
        for i, it in enumerate(c["items"]):
            ws.cell(row=row + 2 + i, column=1, value=tr(it["label"]))
            ws.cell(row=row + 2 + i, column=2, value=it["value"])
        n = len(c["items"])
        labels = Reference(ws, min_col=1, min_row=row + 2, max_row=row + 1 + n)
        values = Reference(ws, min_col=2, min_row=row + 1, max_row=row + 1 + n)
        if c["kind"] == "donut":
            ch = PieChart()
        else:
            ch = BarChart()
            ch.type = "bar"
            ch.legend = None
            ch.y_axis.majorGridlines = None
            ch.x_axis.scaling.orientation = "maxMin"       # first bucket on top, as on the page
        ch.add_data(values, titles_from_data=True)
        ch.set_categories(labels)
        ch.title = tr(c["title"])
        ch.dataLabels = DataLabelList()
        ch.dataLabels.showVal = True
        series = ch.series[0]
        for i, it in enumerate(c["items"]):
            pt = DataPoint(idx=i)
            pt.graphicalProperties.solidFill = it["color"].lstrip("#")
            pt.graphicalProperties.line.solidFill = "FFFFFF"
            series.dPt.append(pt)
        ch.height, ch.width = 7.5, 13
        ws.add_chart(ch, f"D{row}")
        row += max(n + 4, 17)


def xlsx(data, tr):
    """Excel file of the report, with the chosen sections. tr: translation of the texts (headers and labels)."""
    wb = Workbook()
    wb.remove(wb.active)
    s, parts = data["summary"], set(data["sections"])
    _sheet(wb, tr("Summary"), [tr("Item"), tr("Value")], [
        [tr("Report"), data["title"] or tr(data["template_label"])],
        [tr("Servers included"), data["scope"]],
        [tr("Generated"), data["generated_at"]],
        [tr("Servers"), s["servers"]],
        [tr("Successful scan in the last 7 days"), s["scan_ok"]],
        [tr("Scan failed"), s["scan_error"]],
        [tr("Never scanned successfully"), s["never"]],
        [tr("Exploited vulnerabilities (KEV) affecting it"), s["kev_cves"]],
        [tr("Servers exposed to exploited vulnerabilities"), s["kev_servers"]],
        [tr("Followed CVEs that affect it"), s["followed"]],
        [tr("OS without security support"), s["os_eol"]],
        [tr("OS support ends within 90 days"), s["os_soon"]],
        [tr("Servers with third-party applications past end of life"), s["apps_eol"]],
        [tr("With pending security updates"), s["security"]],
        [tr("Pending security updates"), s["security_total"]],
        [tr("Reboot required"), s["reboot"]],
        [tr("Not updated in 30+ days"), s["stale_update"]],
    ] + ([[tr("Introduction"), data["intro"]]] if data["intro"] else []), {1: 50, 2: 40})
    if "charts" in parts and data["charts"]:
        _excel_charts(wb, data["charts"], tr)
    if "kev" in parts:
        _sheet(wb, tr("Exploited (KEV)"),
               [tr("CVE"), tr("Name"), tr("In KEV since"), "CVSS", "EPSS", tr("Ransomware"), tr("Server"),
                tr("Container"), tr("Package"), tr("Installed"), tr("Fixed in"), tr("Status")],
               [[k["cve"], k["info"].get("vulnerabilityName"), k["info"].get("dateAdded"), k.get("cvss"),
                 round(k["epss"]["score"], 4) if k["epss"] else None, k["info"].get("knownRansomwareCampaignUse"),
                 r["server"], r["container"], r["package"], r["installed"], r["fixed"], tr(cve.STATE_LABELS[r["state"]])]
                for k in data["kev_shown"] for r in k["rows"]], {2: 45})
    if "followed" in parts:
        _sheet(wb, tr("Followed CVEs"),
               [tr("CVE"), tr("Note"), "CVSS", "EPSS", "KEV", tr("Server"), tr("Container"), tr("Package"), tr("Fixed in"),
                tr("Status"), tr("Last check")],
               [[f["cve"], f["note"], f.get("cvss"), round(f["epss"]["score"], 4) if f["epss"] else None,
                 tr("Yes") if f["kev"] else "", r.get("server"), r.get("container"), r.get("package"), r.get("fixed"),
                 tr(cve.STATE_LABELS.get(r.get("state"), r.get("state") or "")), f["checked_at"]]
                for f in data["followed"] for r in f["rows"]])
    if "patch" in parts:
        _sheet(wb, tr("Patch status"),
               [tr("Server"), tr("Organization"), tr("Environment"), tr("OS"), tr("Last package update"),
                tr("Days since the last update"), tr("Pending updates"), tr("Pending security updates"), tr("Reboot required")],
               [[v["name"], v["client"], v["environment"], f"{v['os_name'] or ''} {v['os_version'] or ''}".strip(),
                 v["last_pkg_update"], int(v["update_days"]) if v["update_days"] is not None else None,
                 v["pending_updates"], v["pending_security"], tr("Yes") if v["reboot_required"] == 1 else ""]
                for v in data["patch"]], {4: 30})
    if "support" in parts:
        support = [[v["name"], v["os_name"], v["os_version"], v["support"].get("eol"), tr(SUPPORT[v["support"]["state"]])]
                   for v in data["support"]]
        support += [[a["server"], f"{a['product']} ({a['package']})", a.get("version"), a.get("eol"), tr(SUPPORT[a["state"]])]
                    for a in data["apps"]]
        _sheet(wb, tr("Support status"), [tr("Server"), tr("Component"), tr("Version"), tr("End of security support"),
                                          tr("Status")], support, {2: 40})
    if "problems" in parts and data["problems"]:
        _sheet(wb, tr("Not checked"), [tr("Server"), tr("IP/hostname"), tr("Last successful scan"), tr("Error")],
               [[v["name"], v["host"], v["last_ok_at"], (v["last_scan_error"] or "")[:300]] for v in data["problems"]],
               {4: 60})
    if "orgs" in parts:
        _sheet(wb, tr("By organization"),
               [tr("Organization"), tr("Servers"), tr("Exposed to exploited vulnerabilities"), tr("OS without security support"),
                tr("With pending security updates"), tr("Not updated in 30+ days"), tr("Reboot required")],
               [[o["client"] or tr("(no organization)"), o["servers"], o["exposed"], o["os_eol"], o["security"],
                 o["stale_update"], o["reboot"]] for o in data["orgs"]], {1: 30})
    if "servers" in parts:
        _sheet(wb, tr("Servers"),
               [tr("Server"), tr("IP/hostname"), tr("Organization"), tr("Environment"), tr("OS"), tr("Version"),
                tr("Kernel"), tr("OS support"), tr("Last successful scan"), tr("Last package update"),
                tr("Pending security updates"), tr("Reboot required"), tr("Tags")],
               [[v["name"], v["host"], v["client"], v["environment"], v["os_name"], v["os_version"], v["kernel"],
                 tr(SUPPORT[v["support"]["state"]]), v["last_ok_at"], v["last_pkg_update"], v["pending_security"],
                 tr("Yes") if v["reboot_required"] == 1 else "", ", ".join(v["tags"])] for v in data["servers"]])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
