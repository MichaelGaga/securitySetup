"""Client-ready reports as HTML, printed to PDF by the app's web view.

Three kinds:
  full       every device, network check, account and finding with fix steps, plus sign-off
  summary    one or two pages in plain English for the business owner
  checklist  the hand checks plus every finding, with tick boxes
"""

from html import escape
from typing import Any, Dict, List


CHECKLIST = [
    ("router_password", "Router admin password changed from the factory one"),
    ("router_firmware", "Router firmware is up to date"),
    ("guest_wifi", "Guest Wi-Fi has a password and is kept apart from staff devices"),
    ("mfa_email", "2-step sign-in is on for every email account"),
    ("mfa_money", "2-step sign-in is on for banking, domain and cloud admin logins"),
    ("backups", "Backups run by themselves, and a restore was tested in the last 3 months"),
    ("offsite", "A copy of the backup is kept off-site or in the cloud"),
    ("leavers", "Former staff accounts are switched off everywhere"),
    ("passwords", "Staff use a password manager, not a notebook or one shared password"),
    ("phones", "Work phones and tablets have a passcode and automatic updates"),
    ("iot", "Cameras, printers and smart devices have their default passwords changed"),
]
TITLES = {"full": "Security audit report", "summary": "Security summary", "checklist": "Security checklist"}
SEV = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "good": "Good", "info": "Seen", "fixed": "Fixed"}

CSS = """
@font-face{font-family:'Inter';src:url('../fonts/Inter-Regular.otf');font-weight:400}
@font-face{font-family:'Inter';src:url('../fonts/Inter-SemiBold.otf');font-weight:600}
@font-face{font-family:'Inter';src:url('../fonts/Inter-Bold.otf');font-weight:700}
@font-face{font-family:'Source Serif 4';src:url('../fonts/SourceSerif4-Regular.woff2')}
@font-face{font-family:'IBM Plex Mono';src:url('../fonts/IBMPlexMono-Regular.woff2')}
*{box-sizing:border-box}
body{margin:0;font:400 10.5pt/1.5 Inter,sans-serif;color:#1c2540}
h1,h2,h3{font-family:'Source Serif 4',Georgia,serif;font-weight:400;color:#0f1d4a;margin:0}
h1{font-size:30pt;line-height:1.1}
h2{font-size:17pt;margin:22px 0 10px;padding-top:4px;border-top:1px solid #d9e1f2;padding-top:14px}
h3{font-size:12.5pt;margin:0 0 6px}
.mono{font-family:'IBM Plex Mono',monospace;text-transform:uppercase;letter-spacing:.05em;font-size:8pt;color:#5b6478}
.muted{color:#5b6478}
.top{display:flex;justify-content:space-between;align-items:flex-start;gap:20px;padding-bottom:16px;border-bottom:2px solid #1550e8}
.score{text-align:right}.score b{display:block;font-size:44pt;line-height:1;color:#1550e8}
.three{display:flex;gap:10px;margin:16px 0}.three div{flex:1;border:1px solid #d9e1f2;padding:10px 12px}
.three b{display:block;font-size:20pt;color:#0f1d4a;margin-top:4px}
.bad{color:#c4122f}.warn{color:#7f5a00}.good{color:#0d7a4a}
table{width:100%;border-collapse:collapse;margin:6px 0 4px;page-break-inside:auto}
th{text-align:left;font:500 7.5pt 'IBM Plex Mono',monospace;text-transform:uppercase;letter-spacing:.05em;color:#5b6478;background:#f4f7fe;padding:7px 8px;border-bottom:1px solid #d9e1f2}
td{padding:7px 8px;border-bottom:1px solid #e3e9f5;vertical-align:top}
tr{page-break-inside:avoid}
.sev{display:inline-block;padding:2px 7px;font:500 7.5pt 'IBM Plex Mono',monospace;text-transform:uppercase;letter-spacing:.04em;white-space:nowrap}
.s-critical{background:#fde7eb;color:#c4122f}.s-high{background:#fff0df;color:#a84f00}.s-medium{background:#fff5d1;color:#7f5a00}
.s-low{background:#e7effd;color:#1550e8}.s-good,.s-fixed{background:#e1f5ec;color:#0d7a4a}.s-info{background:#eef1f6;color:#5b6478}
.bars{display:flex;flex-direction:column;gap:8px}.bars .r{display:flex;align-items:center;gap:12px}
.bars .r span{width:90px}.bars .r i{flex:1;height:8px;background:#e4ebfa;position:relative;display:block}
.bars .r i u{position:absolute;left:0;top:0;bottom:0;background:#1550e8}.bars .r i u.lo{background:#f07a2a}
.bars .r b{width:30px;text-align:right}
.find{border:1px solid #d9e1f2;padding:12px 14px;margin:10px 0;page-break-inside:avoid}
.find .h{display:flex;gap:10px;align-items:center;margin-bottom:6px}
.find ol{margin:6px 0 0 18px;padding:0}.find li{margin:3px 0}
.meta{display:flex;gap:20px;margin-top:8px;font-size:9pt;color:#5b6478}
.act{display:flex;gap:12px;align-items:center;padding:8px 0;border-bottom:1px solid #e3e9f5}
.act .n{font:500 9pt 'IBM Plex Mono',monospace;color:#1550e8;width:20px}.act .t{flex:1}
.box{display:inline-block;width:13px;height:13px;border:1.5px solid #0f1d4a;margin-right:10px;vertical-align:-2px;text-align:center;font-size:9pt;line-height:11px}
.ck{padding:7px 0;border-bottom:1px solid #e3e9f5;page-break-inside:avoid}.ck .sub{margin-left:25px;font-size:9pt;color:#5b6478}
.sign{margin-top:26px;display:flex;gap:30px}.sign div{flex:1;border-top:1px solid #0f1d4a;padding-top:6px;font-size:9pt;color:#5b6478;margin-top:46px}
.foot{margin-top:24px;font-size:8.5pt;color:#5b6478;border-top:1px solid #d9e1f2;padding-top:10px}
.pb{page-break-before:always}
"""


def e(s: Any) -> str:
    return escape(str(s if s is not None else ""))


def sev(s: str) -> str:
    return f'<span class="sev s-{e(s)}">{SEV.get(s, e(s))}</span>'


def tone(t: str) -> str:
    return {"bad": "bad", "warn": "warn", "good": "good", "muted": "muted"}.get(t or "", "")


def _header(m: Dict, kind: str) -> str:
    c = m["client"]
    return f"""<div class="top"><div><div class="mono">{TITLES[kind]}</div><h1>{e(c.get('name') or 'Unnamed client')}</h1>
<div class="muted" style="margin-top:8px">Scanned {e(m['scanned_at'])} · Prepared by {e(m.get('business') or '')}</div></div>
<div class="score"><b>{m['score']['score']}</b><span class="mono">Out of 100 · {e(m['score']['grade'])}</span></div></div>"""


def _open(m: Dict) -> List[Dict]:
    return [f for f in m["findings"] if not f.get("fixed") and f.get("in_report", True)]


def _numbers(m: Dict) -> str:
    sc, prev = m["score"], m.get("prev_score")
    diff = "First scan" if prev is None else f"{sc['score'] - prev:+d}"
    crit = sum(1 for f in _open(m) if f["sev"] == "critical")
    return f"""<div class="three"><div><span class="mono">Open findings</span><b>{len(_open(m))}</b></div>
<div><span class="mono">Critical</span><b class="{'bad' if crit else ''}">{crit}</b></div>
<div><span class="mono">Devices found</span><b>{len(m['devices'])}</b></div>
<div><span class="mono">Change since last scan</span><b>{diff}</b></div></div>"""


def _areas(m: Dict) -> str:
    rows = "".join(f'<div class="r"><span>{e(k)}</span><i><u class="{"lo" if v < 60 else ""}" style="width:{v}%"></u></i><b>{v}</b></div>'
                   for k, v in m["score"]["areas"].items())
    return f'<div class="bars">{rows}</div>'


def _actions(m: Dict, n: int) -> str:
    items = _open(m)[:n]
    if not items:
        return '<p>Nothing open.</p>'
    return "".join(f'<div class="act"><span class="n">{i:02d}</span><span class="t">{e(f["title"])}<div class="muted" style="font-size:9pt">{e(f["where"])}</div></span>{sev(f["sev"])}</div>'
                   for i, f in enumerate(items, 1))


def _working_well(m: Dict) -> List[str]:
    good = []
    for d in m["devices"]:
        if d.get("deep"):
            for c in d.get("checks", []):
                if c.get("tone") == "good":
                    good.append(f"{c['label']} ({d['name']})")
    for r in (m.get("network") or {}).get("dns_rows", []):
        if r.get("tone") == "good":
            good.append(r["label"])
    return good[:10]


def _devices(m: Dict) -> str:
    rows = "".join(f"""<tr><td><b>{e(d['name'])}</b><div class="muted">{e('This PC' if d.get('this_pc') else d['kind'])} · {e(d['ip'])}</div></td>
<td>{e(d['os'])}<div class="{tone(d.get('os_tone'))}">{e(d.get('os_note'))}</div></td><td class="{tone(d.get('av_tone'))}">{e(d['av'])}</td>
<td class="{tone(d.get('enc_tone'))}">{e(d['enc'])}</td><td class="{tone(d.get('fw_tone'))}">{e(d['fw'])}</td><td>{sev(d['status'])}</td></tr>""" for d in m["devices"])
    return f"<table><tr><th>Device</th><th>OS and updates</th><th>Antivirus</th><th>Encryption</th><th>Firewall</th><th>Status</th></tr>{rows}</table>"


def _threats(m: Dict) -> str:
    included = {f["id"] for f in m["findings"] if f.get("in_report", True)}
    out = ["<h2>Threat Detection</h2><p>These checks capture a moment in time. "
           "A match needs review. Hidden or short-lived activity can be missed.</p>"]
    for d in m["devices"]:
        if not d.get("deep"):
            continue
        out.append(f'<h3>{e(d["name"])} &middot; {e(d.get("checked_at"))}</h3>')
        rows = [f'<tr><td>{e(c["label"])}</td><td>{e(c["value"])}</td></tr>'
                for c in d.get("threats", []) if not c["finding"] or c["finding"] in included]
        out.append("<table>" + "".join(rows) + "</table>" if rows else "<p>No results included.</p>")
    return "".join(out)


def _network(m: Dict) -> str:
    n = m.get("network") or {}
    out = [f'<p class="muted">Network {e(n.get("range") or "unknown")} · Public address {e(n.get("public_ip") or "not found")}</p>']
    out.append("<h3>Router</h3><table>" + "".join(f'<tr><td>{e(r["label"])}</td><td class="{tone(r.get("tone"))}">{e(r["value"])}</td></tr>' for r in n.get("router_rows", [])) + "</table>")
    if n.get("wifi"):
        out.append("<h3 style='margin-top:12px'>Wi-Fi</h3><table><tr><th>Name</th><th>Security</th><th>Band</th><th>Status</th></tr>" + "".join(
            f'<tr><td>{e(w["ssid"])}</td><td class="{tone(w.get("tone"))}">{e(w["security"])}</td><td>{e(w.get("band") or w.get("radio"))}</td><td>{sev(w["status"])}</td></tr>' for w in n["wifi"]) + "</table>")
    ports = n.get("open_from_internet") or []
    out.append("<h3 style='margin-top:12px'>Open to the internet</h3>")
    if ports:
        out.append("<table><tr><th>Port</th><th>What it is</th><th>Seen by</th><th>Risk</th></tr>" + "".join(
            f'<tr><td>{o["port"]}</td><td>{e(o["what"])}</td><td>{e(o["source"])}</td><td>{sev(o["sev"])}</td></tr>' for o in ports) + "</table>")
    else:
        out.append(f'<p>{"No open ports were seen from the internet." if n.get("internet_checked") else "The outside check could not be reached during the scan."}</p>')
    if (n.get("email") or {}).get("lookup_ok"):
        out.append(f"<h3 style='margin-top:12px'>Email domain: {e(n['email']['domain'])}</h3><table>" + "".join(
            f'<tr><td>{e(r["label"])}</td><td class="{tone(r.get("tone"))}">{e(r["value"])}</td></tr>' for r in n.get("dns_rows", [])) + "</table>")
    return "".join(out)


def _pentest(m: Dict) -> str:
    pt = m.get("pentest") or {}
    rows = []
    for r in pt.get("devices", []):
        parts = []
        if r.get("risky"):
            parts.append(", ".join(f"{x['label']} open" for x in r["risky"]))
        if r.get("admin_open"):
            parts.append(f"{len(r['admin_open'])} open sign-in page{'s' if len(r['admin_open']) != 1 else ''}")
        if r.get("anon_ftp"):
            parts.append("anonymous FTP")
        weak = [p for p, t in (r.get("tls") or {}).items() if t.get("old_tls") or t.get("self_signed") or t.get("cert_expired")]
        if weak:
            parts.append("weak secure page")
        if r.get("reachable_holes"):
            parts.append(f"{len(r['reachable_holes'])} reachable known hole{'s' if len(r['reachable_holes']) != 1 else ''}")
        rows.append(f'<tr><td><b>{e(r.get("name"))}</b><div class="muted">{e(r.get("kind"))} · {e(r.get("ip"))}</div></td>'
                    f'<td>{len(r.get("open_ports") or [])}</td><td>{e("; ".join(parts) or "nothing stood out")}</td></tr>')
    return (f'<p class="muted">Active testing connects to each device and reads what it sends back. It changes nothing, '
            f'tries no passwords, and fires no holes. Run with the owner\'s permission on {e(m.get("client") or "the network")}.</p>'
            f"<table><tr><th>Device</th><th>Open ports</th><th>What the active test found</th></tr>{''.join(rows)}</table>"
            "<p class='muted'>Every item above also appears in Findings, with how to fix it.</p>")


def _accounts(m: Dict) -> str:
    rows = []
    for a in m["accounts"]:
        if a["kind"] == "local":
            rows.append(f'<tr><td><b>{e(a["name"])}</b><div class="muted">{e(a["sub"])}</div></td><td class="{tone(a.get("c1_tone"))}">{e(a["c1"])}</td>'
                        f'<td class="{tone(a.get("c2_tone"))}">{e(a["c2"])}</td><td class="{tone(a.get("c3_tone"))}">{e(a["c3"])}</td><td>{e(a.get("last"))}</td><td>{sev(a["status"])}</td></tr>')
        else:
            rows.append(f'<tr><td><b>{e(a["name"])}</b><div class="muted">{e(a["sub"])}</div></td><td colspan="3" class="{tone(a.get("breach_tone"))}">Data breaches: {e(a["breach_text"])}</td><td></td><td>{sev(a["status"])}</td></tr>')
    return f"<table><tr><th>Account</th><th>Admin</th><th>Switched on</th><th>Password</th><th>Last sign-in</th><th>Status</th></tr>{''.join(rows)}</table>"


def _finding_blocks(m: Dict) -> str:
    out = []
    for f in _open(m):
        steps = "".join(f"<li>{e(s)}</li>" for s in f["steps"])
        out.append(f"""<div class="find"><div class="h">{sev(f['sev'])}<span class="muted">{e(f['where'])}</span></div><h3>{e(f['title'])}</h3>
<div>{e(f['why'])}</div><ol>{steps}</ol><div class="meta"><span>Effort: {e(f['effort'])}</span><span>Score gain if fixed: +{f['gain']}</span></div></div>""")
    fixed = [f for f in m["findings"] if f.get("fixed")]
    if fixed:
        out.append("<h3 style='margin-top:14px'>Fixed since the scan</h3><table>" + "".join(
            f'<tr><td>{e(f["title"])}</td><td class="muted">{e(f["where"])}</td><td>{sev("fixed")} {e(f.get("fixed_on"))}</td></tr>' for f in fixed) + "</table>")
    return "".join(out) or "<p>Nothing open.</p>"


def _checklist(m: Dict) -> str:
    ck = m["client"].get("checklist") or {}
    hand = "".join(f'<div class="ck"><span class="box">{"✓" if ck.get(k) else ""}</span>{e(t)}</div>' for k, t in CHECKLIST)
    scan = "".join(f'<div class="ck"><span class="box">{"✓" if f.get("fixed") else ""}</span>{e(f["title"])}<div class="sub">{e(f["where"])} · {SEV[f["sev"]]}</div></div>'
                   for f in m["findings"] if f.get("in_report", True))
    return f"<h2>Check by hand</h2><p class='muted'>These can't be read by a scan.</p>{hand}<h2>From the scan</h2>{scan or '<p>Nothing found.</p>'}"


def _foot(m: Dict) -> str:
    return (f'<div class="foot">This audit read settings, checked local activity and looked at what was reachable. Nothing was changed, and no passwords were tried. '
            f'Results reflect {e(m["scanned_date"])}. Security Audit {e(m["version"])}.</div>')


def render(m: Dict[str, Any], kind: str = "full") -> str:
    kind = kind if kind in TITLES else "full"
    parts = [_header(m, kind)]
    if kind == "checklist":
        parts.append(_checklist(m))
    else:
        parts += [_numbers(m), "<h2>Summary</h2>", f"<p>{e(m.get('summary'))}</p>", "<h2>Score by area</h2>", _areas(m)]
        if kind == "summary":
            good = _working_well(m)
            if good:
                parts.append("<h2>Already working well</h2><p>" + e(" · ".join(good)) + "</p>")
            parts += ["<h2>What to do next</h2>", _actions(m, 8)]
        else:
            parts += ["<h2>Top actions</h2>", _actions(m, 5),
                      '<h2 class="pb">Devices</h2>', _devices(m), _threats(m), "<h2>Network</h2>", _network(m)]
            if m.get("pentest"):
                parts += ['<h2 class="pb">Active testing (Pentest Pack)</h2>', _pentest(m)]
            parts += ["<h2>Accounts</h2>", _accounts(m), '<h2 class="pb">Findings and how to fix them</h2>', _finding_blocks(m),
                      '<div class="pb"></div>', _checklist(m),
                      '<h2>Sign-off</h2><p>Reviewed with the business owner.</p><div class="sign"><div>Auditor</div><div>Business owner</div><div>Date</div></div>']
    parts.append(_foot(m))
    return f'<!doctype html><html><head><meta charset="utf-8"><title>{TITLES[kind]}</title><style>{CSS}</style></head><body>{"".join(parts)}</body></html>'


def file_name(m: Dict[str, Any], kind: str, stamp: str) -> str:
    import re
    who = re.sub(r"[^A-Za-z0-9 _-]+", "", m["client"].get("name") or "Client").strip() or "Client"
    return f"{who} - {TITLES.get(kind, TITLES['full'])} - {stamp}.pdf"
