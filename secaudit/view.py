"""Builds everything the screens show from the saved scans of the current client.

If the app was run on several PCs for the same client (for example from a USB stick),
each PC's latest results are combined: every PC becomes a fully checked device, and
the network part comes from the newest scan.
"""

from datetime import datetime
from typing import Any, Dict, List

from . import __version__, rules
from .dates import nice_date, nice_time
from .store import Store


def analyse_scan(scan: Dict[str, Any]) -> Dict[str, Any]:
    """One scan on its own: the PC, its network, and the findings from both."""
    today = datetime.fromisoformat(scan["scanned_at"]).date()
    pc = rules.analyse_pc(scan.get("facts") or {}, today)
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


def build(store: Store) -> Dict[str, Any]:
    client = store.client()
    scans = store.scans()
    settings = store.settings
    base = {
        "version": __version__, "business": settings.get("business_name") or "",
        "client": client, "clients": store.clients(), "guide_done": bool(settings.get("guide_done")),
        "guide_step": settings.get("guide_step") or "", "data_dir": str(store.root),
    }
    if not scans:
        return {**base, "has_scan": False, "devices": [], "accounts": [], "findings": [],
                "history": [], "network": None, "score": rules.score([]), "pcs": []}

    latest_per_pc: Dict[str, Dict] = {}
    for s in scans:  # newest first
        latest_per_pc.setdefault((s.get("computer") or "").lower(), s)
    newest = scans[0]
    main = analyse_scan(newest)
    others = [analyse_scan(s) for k, s in latest_per_pc.items() if s is not newest]

    devices = [main["pc"]["device"]] + [o["pc"]["device"] for o in others]
    deep_ips = {d["ip"] for d in devices if d.get("ip")}
    deep_names = {d["name"].lower() for d in devices}
    for d in rules.lan_devices(newest.get("lan")):
        if d["ip"] in deep_ips or (d["name"] or "").lower() in deep_names:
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
    }
    model["summary"] = summary_text(model)
    return model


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
