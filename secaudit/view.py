"""Builds everything the screens show from the saved scans of the current client.

If the app was run on several PCs for the same client (for example from a USB stick),
each PC's latest results are combined: every PC becomes a fully checked device, and
the network part comes from the newest scan.
"""

from datetime import datetime
from typing import Any, Dict, List

from . import __version__, rules
from .dates import nice_date, nice_time
from .paths import pentest_enabled
from .store import Store


def analyse_scan(scan: Dict[str, Any]) -> Dict[str, Any]:
    """One scan on its own: the PC, its network, and the findings from both."""
    today = datetime.fromisoformat(scan["scanned_at"]).date()
    pc = rules.analyse_pc(scan.get("facts") or {}, today)
    pc["device"]["checked_at"] = nice_time(scan["scanned_at"])
    inet = dict(scan.get("internet") or {})
    net = rules.analyse_network(scan.get("facts") or {}, scan.get("lan"), inet, scan.get("email"))
    em_accounts, em_findings = rules.email_accounts(scan.get("breaches") or [])
    findings = pc["findings"] + net["findings"] + em_findings
    return {"pc": pc, "net": net, "email_accounts": em_accounts, "findings": findings,
            "score": rules.score(findings)["score"]}


def _dedupe(findings: List[Dict]) -> List[Dict]:
    seen, out = set(), []
    for f in findings:
        if f["id"] not in seen:
            seen.add(f["id"])
            out.append(f)
    return out


def _lan_key(d: Dict) -> str:
    mac = d.get("mac") or ""
    return mac.upper() if mac and not d.get("private_mac") else d.get("ip", "")


def _seen_history(scans: List[Dict]) -> Dict[str, tuple]:
    """For each device on the network: when it was first seen and in how many scans."""
    seen: Dict[str, tuple] = {}
    for s in reversed(scans):  # oldest first
        for d in (s.get("lan") or {}).get("devices") or []:
            k = _lan_key(d)
            if k:
                first, n = seen.get(k, (s.get("scanned_at") or "", 0))
                seen[k] = (first, n + 1)
    return seen


def build(store: Store) -> Dict[str, Any]:
    client = store.client()
    scans = store.scans()
    settings = store.settings
    base = {
        "version": __version__, "business": settings.get("business_name") or "",
        "client": client, "clients": store.clients(), "guide_done": bool(settings.get("guide_done")),
        "guide_step": settings.get("guide_step") or "", "data_dir": str(store.root),
        "pentest_enabled": pentest_enabled(), "pentest_ok": bool(settings.get("pentest_consent")),
    }
    if not scans:
        return {**base, "has_scan": False, "devices": [], "accounts": [], "findings": [],
                "history": [], "network": None, "score": rules.score([]), "pcs": [], "pentest": None}

    latest_per_pc: Dict[str, Dict] = {}
    for s in scans:  # newest first
        latest_per_pc.setdefault((s.get("computer") or "").lower(), s)
    newest = scans[0]
    main = analyse_scan(newest)
    others = [analyse_scan(s) for k, s in latest_per_pc.items() if s is not newest]

    devices = [main["pc"]["device"]] + [o["pc"]["device"] for o in others]
    seen = _seen_history(scans)
    for d in rules.lan_devices(newest.get("lan"), main["net"].get("hotspot") or ""):
        first, count = seen.get(_lan_key(d), ("", 0))
        if first:
            d["net"].append({"label": "First seen", "value": nice_date(first), "tone": ""})
            d["net"].append({"label": "Seen in", "value": f"{count} of {len(scans)} scan{'s' if len(scans) != 1 else ''}", "tone": ""})
        deep = next((x for x in devices if (d["ip"] and x.get("ip") == d["ip"]) or (d["name"] or "").lower() == x["name"].lower()), None)
        if deep:  # a PC scanned in full: keep its full checks and add what the network says about it
            deep.update(net=d["net"], services=d["services"], announces=d["announces"], vendor=d["vendor"],
                        holes=d["holes"], heard=d["heard"])
            continue
        devices.append(d)

    findings = main["findings"] + [f for o in others for f in o["pc"]["findings"]]
    findings = _dedupe(findings)
    fixed = client.get("fixed") or {}
    left_out = set(client.get("left_out") or [])
    for f in findings:
        mark = fixed.get(f["id"])
        f["fixed"] = bool(mark and mark >= newest["scanned_at"])
        f["in_report"] = f["id"] not in left_out
        f["fixed_on"] = nice_date(mark) if f["fixed"] else ""
    findings = rules.sort_findings(findings)
    for d in devices:
        d["findings"] = [f["id"] for f in findings if f.get("device") == d["name"] or (f["where"].endswith(d["ip"]) if d["ip"] else False)
                         or f" · {d['ip']} ·" in f["where"]]
        open_sev = [f["sev"] for f in findings if f["id"] in d["findings"] and not f["fixed"]]
        if d.get("deep"):
            d["status"] = rules.worst(open_sev) or "good"

    accounts = main["pc"]["accounts"] + [a for o in others for a in o["pc"]["accounts"]]
    # breach results may have been checked after the scan: the client file has the newest
    breach_results = client.get("breaches") or newest.get("breaches") or []
    em_accounts, em_findings = rules.email_accounts(breach_results)
    if client.get("breaches"):
        findings = [f for f in findings if f["kind"] != "breached"]
        for f in em_findings:
            mark = fixed.get(f["id"])
            f.update(fixed=bool(mark and mark >= (client.get("breaches_checked") or "")), in_report=f["id"] not in left_out, fixed_on="")
        findings = rules.sort_findings(findings + em_findings)
    accounts = accounts + em_accounts

    pentest = newest.get("pentest") if base["pentest_enabled"] else None
    if pentest:
        names = {d["ip"]: d["name"] for d in devices if d.get("ip")}
        pt_findings = rules.pentest_findings(pentest, names)
        for f in pt_findings:
            mark = fixed.get(f["id"])
            f.update(fixed=bool(mark and mark >= newest["scanned_at"]),
                     in_report=f["id"] not in left_out, fixed_on=nice_date(mark) if mark else "")
        findings = rules.sort_findings(findings + pt_findings)
        for d in devices:  # link the new pentest findings to their device and refresh its status
            d["findings"] = [f["id"] for f in findings if f.get("device") == d["name"] or (f["where"].endswith(d["ip"]) if d["ip"] else False)
                             or f" · {d['ip']} ·" in f["where"]]
            if d.get("deep"):
                d["status"] = rules.worst([f["sev"] for f in findings if f["id"] in d["findings"] and not f["fixed"]]) or "good"

    sc = rules.score(findings)
    history = []
    prev_score = None
    for i, s in enumerate(scans[:12]):
        a = analyse_scan(s) if s is not newest else main
        history.append({"file": s.get("_file"), "computer": s.get("computer"), "date": nice_date(s["scanned_at"]),
                        "when": nice_time(s["scanned_at"]), "score": a["score"], "latest": i == 0})
    if len(scans) > 1:
        prev_score = history[1]["score"]

    pcs = sorted({(s.get("computer") or "") for s in scans})
    net = main["net"]
    model = {
        **base, "has_scan": True, "scanned_at": nice_time(newest["scanned_at"]), "scanned_date": nice_date(newest["scanned_at"]),
        "computer": newest.get("computer"), "pcs": pcs,
        "devices": devices, "accounts": accounts, "findings": findings, "network": net,
        "score": sc, "prev_score": prev_score, "history": history,
        "needs_attention": sum(1 for d in devices if d["status"] in ("critical", "high", "medium")),
        "admins": sum(1 for a in accounts if a.get("admin") and a.get("enabled")),
        "breached": sum(1 for a in accounts if a.get("breach_tone") == "bad"),
        "pentest": _pentest_view(pentest, devices) if pentest else None,
    }
    model["summary"] = summary_text(model)
    return model


def _pentest_view(pentest: Dict, devices: List[Dict]) -> Dict[str, Any]:
    """Shapes the active-test results for the Pentest page: one row per device, with its name."""
    names = {d["ip"]: d["name"] for d in devices if d.get("ip")}
    kinds = {d["ip"]: d.get("kind") for d in devices if d.get("ip")}
    rows = []
    for r in pentest.get("devices") or []:
        ip = r.get("ip") or ""
        issues = (len(r.get("risky") or []) + len(r.get("admin_open") or [])
                  + (1 if r.get("anon_ftp") else 0) + len(r.get("reachable_holes") or [])
                  + sum(1 for t in (r.get("tls") or {}).values()
                        if t.get("old_tls") or t.get("self_signed") or t.get("cert_expired")))
        rows.append({**r, "name": names.get(ip) or ip, "kind": kinds.get(ip) or "Unknown device", "issues": issues})
    rows.sort(key=lambda x: (-x["issues"], x["ip"]))
    return {"checked_at": nice_time(pentest.get("checked_at") or ""), "tested": pentest.get("tested", 0),
            "devices": rows, "issues": sum(r["issues"] for r in rows)}


def top_findings(model: Dict[str, Any], n: int = 5) -> List[Dict]:
    return [f for f in model.get("findings", []) if not f.get("fixed")][:n]


def summary_text(model: Dict[str, Any]) -> str:
    """A short plain-English summary for the report."""
    sc = model["score"]
    who = model["client"].get("name") or "This business"
    grade = sc["grade"].lower()
    trend = ""
    if model.get("prev_score") is not None:
        diff = sc["score"] - model["prev_score"]
        trend = " and improving" if diff > 0 else " but slipping" if diff < 0 else ""
    parts = [f"{who} is in {grade} shape{trend}."]
    urgent = [f for f in model["findings"] if not f.get("fixed") and f["sev"] in ("critical", "high")]
    if urgent:
        n = len(urgent)
        parts.append(f"{n} issue{'s need' if n != 1 else ' needs'} attention soon.")
        names = [u["title"].rstrip(".") for u in urgent[:2]]
        parts.append(("The most urgent: " + " and ".join(n[0].lower() + n[1:] if n[:2] != n[:2].upper() else n for n in names) + "."))
    else:
        parts.append("Nothing urgent was found.")
    return " ".join(parts)
