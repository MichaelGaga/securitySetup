"""Turns raw facts into what the app shows: devices, network, accounts, findings, score.

Pure Python with no Windows calls, so every rule can be tested with sample data.
"""

import math
from datetime import date, datetime
from typing import Any, Dict, List, Optional

from .collect.activity import SIGNALS
from .dates import ago_text, days_ago, nice_date
from .fixes import FIXES
from .ps import as_list

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
WEIGHT = {"critical": 12, "high": 6, "medium": 2.5, "low": 0.7}
CAP = {"critical": 74, "high": 89}  # any open critical keeps the score under 75, any high under 90
AREAS = ["Devices", "Network", "Accounts", "Patching"]

# Windows 11 versions: build -> (version, end for Home/Pro, end for Enterprise/Education)
WIN11 = {
    22000: ("21H2", date(2023, 10, 10), date(2024, 10, 8)),
    22621: ("22H2", date(2024, 10, 8), date(2025, 10, 14)),
    22631: ("23H2", date(2025, 11, 11), date(2026, 11, 10)),
    26100: ("24H2", date(2026, 10, 13), date(2027, 10, 12)),
    26200: ("25H2", date(2027, 10, 12), date(2028, 10, 10)),
}
WIN10_END = date(2025, 10, 14)
SERVER_END = {"2012": date(2023, 10, 10), "2016": date(2027, 1, 12), "2019": date(2029, 1, 9),
              "2022": date(2031, 10, 14), "2025": date(2034, 10, 10)}
LAPTOP_CHASSIS = {8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32}
RISKY_LISTEN = {21: "FTP", 23: "Telnet", 5800: "VNC", 5900: "VNC", 3306: "MySQL database",
                1433: "SQL Server database", 5432: "PostgreSQL database", 27017: "MongoDB database",
                6379: "Redis database", 9200: "Elasticsearch"}
CRITICAL_INTERNET = {3389: "Remote desktop", 445: "Windows file sharing", 139: "Windows file sharing",
                     23: "Telnet", 21: "FTP", 5900: "VNC screen sharing", 3306: "MySQL database",
                     1433: "SQL Server database", 22: "SSH remote login"}


def _f(kind: str, sev: str, title: str, where: str, *, key: str = "", device: str = "", why: str = "",
       steps: Optional[List[str]] = None) -> Dict[str, Any]:
    fx = FIXES[kind]
    return {"id": f"{kind}:{key or where}".lower().replace(" ", "-"), "kind": kind, "sev": sev,
            "area": fx["area"], "title": title, "where": where, "device": device,
            "why": why or fx["why"], "steps": steps or fx["steps"], "effort": fx["effort"],
            "gain": WEIGHT[sev]}


def _on(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes")


# ---------------------------------------------------------------- this PC ---
def os_status(os: Dict, today: date, last_update_days: Optional[int]):
    """Returns (headline, note, tone, finding_kind_or_None, sev)."""
    cap = (os.get("caption") or "").replace("Microsoft ", "").strip()
    build = int(os.get("build") or 0)
    ed = (os.get("edition") or "").lower()
    enterprise = any(k in ed for k in ("enterprise", "education"))
    if not cap:
        return "Not Windows", "Checks need Windows", "muted", None, None
    if "server" in cap.lower():
        year = next((y for y in SERVER_END if y in cap), None)
        end = SERVER_END.get(year)
        if end and today > end:
            return cap, "No longer supported", "bad", "os_unsupported", "critical"
        return cap, f"Supported until {nice_date(end)}" if end else "Server", "good", None, None
    if build >= 22000:
        known = WIN11.get(build)
        name = f"Windows 11 {known[0] if known else (os.get('display_version') or '')}".strip()
        if known:
            end = known[2] if enterprise else known[1]
            if today > end:
                return name, "Version past end of support", "bad", "os_version_old", "high"
        return name, "Supported", "good", None, None
    if build >= 10240:
        name = f"Windows 10 {os.get('display_version') or os.get('release_id') or ''}".strip()
        if "ltsc" in ed or "enterprises" in ed or "ltsb" in ed.replace(" ", ""):
            return name, "Long-term edition", "warn", None, None
        if today > WIN10_END:
            if last_update_days is not None and last_update_days <= 45:
                return name, "On extended updates only", "warn", "os_extended", "high"
            return name, "No longer supported", "bad", "os_unsupported", "critical"
        return name, "Supported", "good", None, None
    return cap, "No longer supported", "bad", "os_unsupported", "critical"


def last_update(facts: Dict) -> Optional[datetime]:
    dates = []
    for h in as_list(facts.get("update_history")) + as_list(facts.get("hotfixes")):
        if isinstance(h, dict):
            d = h.get("date") or h.get("installed")
            if d:
                try:
                    dates.append(datetime.fromisoformat(str(d)[:19]))
                except ValueError:
                    pass
    return max(dates) if dates else None


def antivirus(facts: Dict):
    """(text, tone, problem) where problem is None, 'off' or 'outdated'."""
    products = [p for p in as_list(facts.get("av_products")) if isinstance(p, dict)]
    on = [p for p in products if int(p.get("state") or 0) & 0x1000]
    if on:
        stale = all(int(p.get("state") or 0) & 0x10 for p in on)
        name = on[0].get("name") or "Antivirus"
        if stale:
            return f"{name}, out of date", "warn", "outdated"
        return ("On" if "defender" in name.lower() else f"On ({name})"), "good", None
    d = facts.get("defender") or {}
    if d:
        if _on(d.get("realtime")):
            age = d.get("sig_age")
            if isinstance(age, int) and age > 7:
                return f"On, {age} days out of date", "warn", "outdated"
            return "On", "good", None
        return "Off", "bad", "off"
    if products:
        return "Off", "bad", "off"
    return "Can't check", "muted", None


def firewall(facts: Dict):
    profiles = [p for p in as_list(facts.get("firewall")) if isinstance(p, dict)]
    third = [p for p in as_list(facts.get("third_party_fw")) if isinstance(p, dict)
             and int(p.get("state") or 0) & 0x1000 and "windows" not in (p.get("name") or "").lower()]
    if third:
        return f"On ({third[0].get('name')})", "good", []
    if not profiles:
        return "Can't check", "muted", []
    off = [p.get("name") for p in profiles if not _on(p.get("enabled"))]
    if not off:
        return "On", "good", []
    if len(off) == len(profiles):
        return "Off", "bad", off
    return f"Off for {', '.join(off)}", "bad", off


def is_laptop(facts: Dict) -> bool:
    hw = facts.get("hardware") or {}
    chassis = {int(c) for c in as_list(hw.get("chassis")) if str(c).isdigit()}
    return int(hw.get("pc_type") or 0) == 2 or bool(chassis & LAPTOP_CHASSIS)


def encryption(facts: Dict):
    b = facts.get("bitlocker") or {}
    v = b.get("protection")
    try:
        v = int(v)
    except (TypeError, ValueError):
        return "Can't check", "muted", None
    if v in (1, 3, 6):
        return "On", "good", None
    if v == 5:
        return "Paused", "warn", "paused"
    if v in (2, 4):
        return "Off", "bad", "off"
    return "Not available", "muted", None


def screen_lock(facts: Dict):
    s = facts.get("screensaver") or {}
    u = facts.get("uac") or {}

    def num(x):
        try:
            return int(x)
        except (TypeError, ValueError):
            return None
    inactivity = num(u.get("inactivity"))
    if inactivity and inactivity <= 900:
        return f"On, after {inactivity // 60} min", "good", False
    secure = _on(s.get("pol_secure")) or _on(s.get("secure"))
    timeout = num(s.get("pol_timeout")) or num(s.get("timeout"))
    if secure and timeout and timeout <= 900:
        return f"On, after {timeout // 60} min", "good", False
    if secure and timeout:
        return f"After {timeout // 60} min", "warn", True
    return "Not set", "warn", True


def threat_checks(facts: Dict, pc: str):
    rows, alerts = [], []
    snapshot = facts.get("activity")
    extra = facts.get("threats") or {}

    def row(label, value, kind="", title="", detail="", severity="medium"):
        alert_id = ""
        if title:
            alert = _f(kind, severity, title, f"Threat Detection \u00b7 {pc}", key=pc, device=pc,
                       why=f"{detail}. {FIXES[kind]['why']}")
            alerts.append(alert)
            alert_id = alert["id"]
        rows.append({"label": label, "value": value, "finding": alert_id,
                     "tone": "warn" if title else "muted"})

    def brief(items):
        return ", ".join(items[:3]) + (f" and {len(items) - 3} more" if len(items) > 3 else "")

    if "activity" in facts:
        for kind, label, title in (
            ("mining", "Cryptomining", "Possible cryptocurrency miner running"),
            ("harvesting", "Database collection", "Review possible database collection"),
            ("stealer", "Information stealers", "Review copying of browser sign-in files"),
            ("ransomware", "Ransomware indicators", "Check removal of Windows recovery copies"),
        ):
            if not snapshot or (kind in ("stealer", "ransomware") and "threats" not in facts):
                row(label, "Can't check" if not snapshot else "Rescan to check")
                continue
            evidence = []
            for hit in snapshot["hits"]:
                category, reason = SIGNALS.get(hit.get("code"), (None, None))
                if category == kind:
                    evidence.append(f"{reason} (PID {hit['process_id']})")
            value = "Review matches" if evidence else "No matches seen"
            if snapshot["hidden"]:
                value += f" ({snapshot['hidden']} command lines unavailable)"
            row(label, value, kind, title if evidence else "", "At scan time Windows showed " + brief(evidence),
                "high" if kind == "ransomware" else "medium")

    if "threats" in facts:
        for kind, label in (("startup", "Startup programs"), ("tasks", "Scheduled tasks"),
                            ("connections", "Possible outbound connections"),
                            ("cpu", "High CPU use (80% or more)"), ("gpu", "High GPU engine use (90% or more)")):
            hits = extra.get(kind)
            if hits is None:
                row(label, "Can't check")
            elif not hits:
                row(label, "No matches seen")
            elif kind in ("cpu", "gpu"):
                row(label, "Busy at scan time \u00b7 " + brief([f"PID {x}" for x in sorted(set(hits))]))
            else:
                names = [f"PID {x}" if kind == "connections" else str(x)[:100] for x in sorted(set(hits))]
                row(label, "Review " + brief(names), kind, "Review " + label.lower(),
                    "Observed at scan time - " + brief(names))

        history = extra.get("defender")
        label = "Microsoft Defender history"
        if history is None:
            row(label, "Can't check")
        else:
            active = [x for x in history if x.startswith("active_")]
            value = f"{len(active)} active, {len(history) - len(active)} inactive"
            for family, name in (("ransom", "ransomware"), ("stealer", "information theft")):
                if "active_" + family in active:
                    value += f" (active {name})"
                elif "past_" + family in history:
                    value += f" (past {name})"
            row(label, value, "defender", "Microsoft Defender reports active threats" if active else "",
                value, "high")
    return rows, alerts


def analyse_pc(facts: Dict, today: Optional[date] = None) -> Dict[str, Any]:
    """This PC's device row, its local accounts, and its findings."""
    today = today or date.today()
    os = facts.get("os") or {}
    pc = os.get("computer") or "This PC"
    findings: List[Dict] = []
    checks: List[Dict] = []

    lu = last_update(facts)
    lu_days = days_ago(lu, today) if lu else None
    os_name, os_note, os_tone, os_kind, os_sev = os_status(os, today, lu_days)
    if os_kind:
        title = {"os_unsupported": f"{os_name} no longer gets security updates",
                 "os_extended": f"{os_name} is only safe while on paid extended updates",
                 "os_version_old": f"{os_name} is past its end of support"}[os_kind]
        findings.append(_f(os_kind, os_sev, title, f"Devices · {pc}", key=pc, device=pc))
    checks.append({"label": "Windows version", "value": os_note if os_kind or os_tone != "good" else os_name,
                   "tone": os_tone})

    upd_text, upd_tone = "Can't check", "muted"
    if lu_days is not None:
        upd_text = f"Last installed {ago_text(lu_days).lower()}" if lu_days > 1 else f"Installed {ago_text(lu_days).lower()}"
        upd_tone = "good" if lu_days <= 35 else "warn" if lu_days <= 60 else "bad"
        if lu_days > 35 and os_kind != "os_unsupported":
            sev = "medium" if lu_days <= 60 else "high"
            findings.append(_f("updates_stale", sev, f"Windows updates last installed {lu_days} days ago",
                               f"Patching · {pc}", key=pc, device=pc))
    pend = facts.get("pending_updates")
    waiting = len(as_list(pend.get("updates"))) if isinstance(pend, dict) and pend.get("ok") else None
    if waiting:
        sec = sum(1 for u in as_list(pend.get("updates")) if isinstance(u, dict) and u.get("security"))
        upd_text = f"{waiting} update{'s' if waiting != 1 else ''} waiting"
        upd_tone = "warn"
        if os_kind != "os_unsupported":
            findings.append(_f("updates_waiting", "medium" if sec else "low",
                               f"{waiting} Windows update{'s are' if waiting != 1 else ' is'} waiting to install",
                               f"Patching · {pc}", key=pc, device=pc))
    elif waiting == 0 and lu_days is not None and lu_days <= 35:
        upd_text, upd_tone = "Up to date", "good"
    checks.append({"label": "Windows updates", "value": upd_text, "tone": upd_tone})

    av_text, av_tone, av_problem = antivirus(facts)
    if av_problem == "off":
        findings.append(_f("av_off", "critical", "Antivirus is switched off", f"Devices · {pc}", key=pc, device=pc))
    elif av_problem == "outdated":
        findings.append(_f("av_outdated", "medium", "Antivirus threat list is out of date", f"Devices · {pc}", key=pc, device=pc))
    checks.append({"label": "Antivirus", "value": av_text, "tone": av_tone})

    threat_rows, alerts = threat_checks(facts, pc)
    findings.extend(alerts)
    checks.extend(threat_rows)

    fw_text, fw_tone, fw_off = firewall(facts)
    if fw_off:
        findings.append(_f("firewall_off", "high", f"Firewall is off ({', '.join(fw_off)} networks)",
                           f"Devices · {pc}", key=pc, device=pc))
    checks.append({"label": "Firewall", "value": fw_text, "tone": fw_tone})

    enc_text, enc_tone, enc_problem = encryption(facts)
    laptop = is_laptop(facts)
    if enc_problem == "off":
        why = None
        if "core" in (os.get("edition") or "").lower():
            why = FIXES["disk_unencrypted"]["why"] + " This is Windows Home, which only offers Device encryption on some PCs."
        findings.append(_f("disk_unencrypted", "high" if laptop else "medium",
                           f"{'Laptop' if laptop else 'PC'} disk is not encrypted", f"Devices · {pc}",
                           key=pc, device=pc, why=why or ""))
    elif enc_problem == "paused":
        findings.append(_f("disk_paused", "medium", "Disk encryption is paused", f"Devices · {pc}", key=pc, device=pc))
    checks.append({"label": "Disk encryption", "value": enc_text, "tone": enc_tone})

    lock_text, lock_tone, lock_problem = screen_lock(facts)
    if lock_problem:
        findings.append(_f("screen_lock", "low", "Screen doesn't lock by itself when left", f"Devices · {pc}", key=pc, device=pc))
    checks.append({"label": "Screen lock", "value": lock_text, "tone": lock_tone})

    uac = facts.get("uac") or {}
    if str(uac.get("enable_lua")) == "0":
        findings.append(_f("uac_off", "high", "User Account Control is switched off", f"Devices · {pc}", key=pc, device=pc))
        checks.append({"label": "Admin prompts (UAC)", "value": "Off", "tone": "bad"})
    elif uac:
        checks.append({"label": "Admin prompts (UAC)", "value": "On", "tone": "good"})

    rdp = facts.get("rdp") or {}
    if rdp and str(rdp.get("deny")) == "0":
        if str(rdp.get("nla")) != "1":
            findings.append(_f("rdp_no_nla", "high", "Remote desktop is on without network sign-in check",
                               f"Devices · {pc} · port {rdp.get('port') or 3389}", key=pc, device=pc))
            checks.append({"label": "Remote desktop", "value": "On, weak", "tone": "bad"})
        else:
            findings.append(_f("rdp_on", "low", "Remote desktop is switched on", f"Devices · {pc}", key=pc, device=pc))
            checks.append({"label": "Remote desktop", "value": "On", "tone": "warn"})
    elif rdp:
        checks.append({"label": "Remote desktop", "value": "Off", "tone": "good"})

    smb = facts.get("smb1") or {}
    smb_server = str(smb.get("server_value")) == "1"
    smb_client = smb.get("client_start") not in (None, "", 4, "4")
    if smb_server or smb_client:
        findings.append(_f("smb1", "high" if smb_server else "medium", "Old SMB1 file sharing is switched on",
                           f"Devices · {pc}", key=pc, device=pc))
        checks.append({"label": "Old file sharing (SMB1)", "value": "On", "tone": "bad"})
    elif smb:
        checks.append({"label": "Old file sharing (SMB1)", "value": "Off", "tone": "good"})

    nl = facts.get("name_lookup") or {}
    if nl:
        llmnr_on = str(nl.get("llmnr_policy")) != "0"
        nb_on = any(isinstance(a, dict) and str(a.get("option")) != "2" for a in as_list(nl.get("netbios")))
        if llmnr_on or nb_on:
            findings.append(_f("old_name_lookup", "medium", "This PC asks the whole network for names it can't find",
                               f"Devices · {pc}", key=pc, device=pc))
            which = " and ".join(x for x, on in (("LLMNR", llmnr_on), ("NetBIOS", nb_on)) if on)
            checks.append({"label": "Old name lookups", "value": f"On ({which})", "tone": "warn"})
        else:
            checks.append({"label": "Old name lookups", "value": "Off", "tone": "good"})

    sb = facts.get("secure_boot")
    if sb is not None and str(sb) == "0":
        findings.append(_f("secure_boot_off", "low", "Secure Boot is off", f"Devices · {pc}", key=pc, device=pc))
        checks.append({"label": "Secure Boot", "value": "Off", "tone": "warn"})
    elif sb is not None:
        checks.append({"label": "Secure Boot", "value": "On", "tone": "good"})

    # Programs listening for network connections
    listening = []
    seen = set()
    for c in as_list(facts.get("listening")):
        if not isinstance(c, dict):
            continue
        addr, port = str(c.get("address")), int(c.get("port") or 0)
        if addr.startswith("127.") or addr == "::1" or (port, c.get("process")) in seen:
            continue
        seen.add((port, c.get("process")))
        listening.append({"port": port, "process": c.get("process") or "", "address": addr})
        if port in RISKY_LISTEN:
            findings.append(_f("risky_listen", "medium",
                               f"{RISKY_LISTEN[port]} is open to the network on this PC",
                               f"Devices · {pc} · port {port}", key=f"{pc}-{port}", device=pc))
    listening.sort(key=lambda x: x["port"])

    accounts, acc_findings = local_accounts(facts, today)
    findings += acc_findings

    net = next((n for n in as_list(facts.get("net")) if isinstance(n, dict) and n.get("gateway")),
               (as_list(facts.get("net")) or [{}])[0])
    net = net if isinstance(net, dict) else {}
    hw = facts.get("hardware") or {}
    sev = worst([f["sev"] for f in findings if f["area"] in ("Devices", "Patching")])
    device = {
        "id": pc.lower(), "name": pc, "kind": "Windows laptop" if laptop else "Windows PC", "this_pc": True,
        "ip": net.get("ipv4") or "", "mac": (net.get("mac") or "").replace("-", ":"),
        "os": os_name, "os_note": os_note if os_note != "Supported" else upd_text, "os_tone": os_tone if os_tone != "good" else upd_tone,
        "av": av_text, "av_tone": av_tone, "enc": enc_text, "enc_tone": enc_tone, "fw": fw_text, "fw_tone": fw_tone,
        "status": sev or "good", "checks": checks, "threats": threat_rows, "listening": listening,
        "used_by": (hw.get("user") or "").split("\\")[-1], "model": " ".join(x for x in (hw.get("maker"), hw.get("model")) if x),
        "last_seen": "Scanned here", "deep": True,
    }
    return {"device": device, "accounts": accounts, "findings": findings}


def local_accounts(facts: Dict, today: date):
    users = [u for u in as_list(facts.get("local_users")) if isinstance(u, dict)]
    admins_raw = [str(a) for a in as_list(facts.get("admins"))]
    admin_names = {a.split("\\")[-1].lower() for a in admins_raw}
    me = facts.get("me") or {}
    my_name = (me.get("name") or "").split("\\")[-1].lower()
    pc = (facts.get("os") or {}).get("computer") or "This PC"
    accounts, findings = [], []
    for u in users:
        name = u.get("name") or ""
        sid = u.get("sid") or ""
        enabled = bool(u.get("enabled"))
        admin = name.lower() in admin_names
        last = u.get("last_logon")
        last_days = days_ago(last, today) if last else None
        problems = []
        if enabled and sid.endswith("-501"):
            findings.append(_f("guest_on", "high", "Guest account is switched on", f"Accounts · {pc} · {name}", key=pc, device=pc))
            problems.append("high")
        if enabled and sid.endswith("-500"):
            findings.append(_f("builtin_admin_on", "medium", "Built-in Administrator account is switched on",
                               f"Accounts · {pc} · {name}", key=pc, device=pc))
            problems.append("medium")
        if enabled and not u.get("password_required") and not sid.endswith("-501"):
            findings.append(_f("no_password", "high", f"Account '{name}' can sign in without a password",
                               f"Accounts · {pc} · {name}", key=f"{pc}-{name}", device=pc))
            problems.append("high")
        if enabled and last_days is not None and last_days > 90 and name.lower() != my_name:
            findings.append(_f("stale_account", "low", f"Account '{name}' unused for {last_days} days",
                               f"Accounts · {pc} · {name}", key=f"{pc}-{name}", device=pc))
            problems.append("low")
        if not enabled and not admin and not problems:
            continue  # disabled built-ins (DefaultAccount, WDAGUtility...) add nothing
        accounts.append({
            "id": f"local:{pc}:{name}".lower(), "name": name, "sub": f"Windows account · {pc}",
            "kind": "local", "admin": admin, "enabled": enabled,
            "c1": "Yes" if admin else "No", "c1_tone": "warn" if admin else "",
            "c2": "On" if enabled else "Off", "c2_tone": "" if enabled else "muted",
            "c3": "Required" if u.get("password_required") else "Not required",
            "c3_tone": "good" if u.get("password_required") else "bad",
            "c4": ago_text(last_days) if last else "Never", "c4_tone": "warn" if (last_days or 0) > 90 else "",
            "status": worst(problems) or "good",
            "checks": [{"label": "Admin rights", "value": "Yes" if admin else "No", "tone": "warn" if admin else "good"},
                       {"label": "Switched on", "value": "Yes" if enabled else "No", "tone": ""},
                       {"label": "Password", "value": "Required" if u.get("password_required") else "Not required",
                        "tone": "good" if u.get("password_required") else "bad"},
                       {"label": "Password last changed", "value": nice_date(u.get("password_last_set")) or "Never", "tone": ""},
                       {"label": "Last sign-in", "value": nice_date(last) or "Never", "tone": ""}],
            "belongs": pc, "last": nice_date(last) or "Never",
        })
    enabled_admins = [a for a in accounts if a["admin"] and a["enabled"]]
    if me.get("is_admin_group") and my_name and len(users) > 0:
        findings.append(_f("daily_admin", "medium", "The everyday account has admin rights",
                           f"Accounts · {pc} · {my_name}", key=pc, device=pc))
        for a in accounts:
            if a["name"].lower() == my_name:
                a["status"] = worst([a["status"], "medium"])
    if len(enabled_admins) > 2:
        findings.append(_f("many_admins", "low", f"{len(enabled_admins)} accounts have admin rights",
                           f"Accounts · {pc}", key=pc, device=pc))
    return accounts, findings


# ---------------------------------------------------------------- network ---
def wifi_from_netsh(text: str) -> List[Dict[str, str]]:
    """Reads `netsh wlan show interfaces` (English Windows)."""
    nets, cur = [], {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "name" and cur:
            nets.append(cur)
            cur = {}
        cur[k] = v
    if cur:
        nets.append(cur)
    out = []
    for n in nets:
        if n.get("state", "").lower() != "connected" or not n.get("ssid"):
            continue
        out.append({"ssid": n.get("ssid"), "auth": n.get("authentication", ""), "cipher": n.get("cipher", ""),
                    "radio": n.get("radio type", ""), "band": n.get("band", ""), "channel": n.get("channel", ""),
                    "signal": n.get("signal", "")})
    return out


def wifi_rating(auth: str):
    a = (auth or "").lower()
    if not a:
        return "Unknown", "muted", None
    if "open" in a:
        return "Open, no password", "bad", ("wifi_open", "high")
    if "wep" in a or (a.startswith("wpa-") or a == "wpa-personal" or a == "wpa-enterprise"):
        return auth, "bad", ("wifi_weak", "high")
    if "wpa3" in a or "wpa2" in a:
        return auth.replace("-Personal", "").replace("-Enterprise", " business"), "good", None
    return auth, "warn", None


PHONE_MAKERS = ("apple", "samsung", "google", "xiaomi", "oppo", "oneplus", "motorola", "huawei", "vivo", "realme", "nokia", "sony mobile")


def hotspot(router: Optional[Dict], lan_range: str, ssid: str = "") -> str:
    """Tells a phone or PC sharing its internet apart from a real router. '' if it looks like a router."""
    if not router:
        return ""
    ports, name = router.get("ports") or [], f"{ssid} {router.get('name') or ''}".lower()
    maker = (router.get("vendor") or "").lower()
    if 62078 in ports or lan_range.startswith("172.20.10.") or "iphone" in name or "ipad" in name:
        return "iPhone hotspot"
    if lan_range.startswith("192.168.137."):
        return "Windows PC hotspot"
    if lan_range.startswith("192.168.43.") or any(w in name for w in ("android", "galaxy", "pixel", "redmi", "oneplus", "moto")) \
            or any(maker.startswith(m) for m in PHONE_MAKERS if m != "apple"):
        return "Android phone hotspot"
    if router.get("private_mac") or _private(router.get("mac") or ""):
        return "Phone hotspot"  # real routers don't hide their hardware address; phones do
    return ""


def _private(mac: str) -> bool:
    from .collect.identify import is_private_mac
    return is_private_mac(mac)


def analyse_network(facts: Dict, lan: Optional[Dict], internet: Optional[Dict], email: Optional[Dict]) -> Dict[str, Any]:
    findings: List[Dict] = []
    net = next((n for n in as_list(facts.get("net")) if isinstance(n, dict) and n.get("gateway")), None) or {}
    gateway = net.get("gateway")
    lan = lan or {}
    internet = internet or {}
    devices = lan.get("devices") or []

    # Wi-Fi
    wifi = []
    for w in wifi_from_netsh(facts.get("wifi") or ""):
        text, tone, problem = wifi_rating(w["auth"])
        sev = problem[1] if problem else "good"
        if problem:
            findings.append(_f(problem[0], problem[1],
                               "Wi-Fi has no password" if problem[0] == "wifi_open" else "Wi-Fi uses old, crackable security",
                               f"Network · {w['ssid']}", key=w["ssid"]))
        wifi.append({**w, "security": text, "tone": tone, "status": sev})

    # Router (or a phone sharing its internet)
    router = next((d for d in devices if d.get("router")), None)
    shared = hotspot(router, lan.get("range") or "", next((w["ssid"] for w in wifi), ""))
    router_ports = router.get("ports", []) if router else []
    upnp = lan.get("upnp")
    maps = lan.get("port_maps") or []
    rows = [{"label": "Address", "value": gateway or "Not found", "tone": "link" if gateway else "muted"}]
    if router:
        rows.append({"label": "Connection", "value": shared or "Router", "tone": ""})
    if upnp is not None:
        rows.append({"label": "UPnP (auto port opening)", "value": "On" if upnp else "Off", "tone": "warn" if upnp else "good"})
        if upnp:
            findings.append(_f("upnp_on", "medium", "Router lets devices open ports by themselves (UPnP)",
                               f"Network · Router · {gateway or ''}".strip(" ·"), key="router"))
    if router:
        admin_page = "Secure (https)" if 443 in router_ports else "Plain http" if 80 in router_ports else "Not reachable"
        rows.append({"label": "Admin page", "value": admin_page, "tone": "good" if 443 in router_ports else "warn" if 80 in router_ports else ""})
        rows.append({"label": "Telnet login", "value": "Open" if 23 in router_ports else "Closed",
                     "tone": "bad" if 23 in router_ports else "good"})
    if not shared:
        rows.append({"label": "Admin password", "value": "Check by hand", "tone": "muted"})
        rows.append({"label": "Firmware", "value": "Check by hand", "tone": "muted"})

    # Devices on the LAN
    for d in devices:
        label = d.get("name") or ("the " + (d.get("kind") or "device").lower()) if not d.get("name") else d["name"]
        where = f"Network · {'Router' if d.get('router') else label} · {d['ip']}"
        if 23 in d.get("ports", []):
            findings.append(_f("telnet_open", "high", f"Telnet login open on {'the router' if d.get('router') else label}",
                               where + " · port 23", key=d["ip"]))
        if not d.get("this_pc"):
            if 5900 in d.get("ports", []):
                findings.append(_f("vnc_open", "medium", f"Screen sharing (VNC) open on {label}", where + " · port 5900", key=d["ip"]))
            if 21 in d.get("ports", []):
                findings.append(_f("ftp_open", "low", f"FTP file transfer open on {label}", where + " · port 21", key=d["ip"]))
    holes = lan.get("holes") or {}
    for d in devices:
        label = d.get("name") or ("the " + (d.get("kind") or "device").lower())
        where = f"Network · {'Router' if d.get('router') else label} · {d['ip']}"
        for sw, r in device_holes(d, holes):
            if not r or not r.get("count"):
                continue
            n = r["count"]
            why = FIXES["known_holes"]["why"] + f" The worst is rated {r['worst']:.1f} out of 10"
            why += f", and {r['exploited']} {'has' if r['exploited'] == 1 else 'have'} been used in real attacks." if r.get("exploited") else "."
            if sw.get("maybe_patched"):
                why += (" It reports a Linux maker's build, and those makers often fix holes without changing the "
                        "version number, so check it has its latest updates before treating this as urgent.")
            findings.append(_f("known_holes", hole_sev(r, sw),
                               f"{sw['name']} {sw['version']} on {'the router' if d.get('router') else label} has "
                               f"{n} known security hole{'s' if n != 1 else ''}",
                               where, key=f"{d['ip']}-{sw['key']}", why=why))
        h = d.get("heard") or {}
        if not d.get("this_pc") and (h.get("llmnr") or h.get("nbns")):
            findings.append(_f("old_name_lookup", "medium", f"{label[0].upper() + label[1:]} asks the whole network for names it can't find",
                               where, key=d["ip"]))
    unknown = [d for d in devices if d.get("kind") == "Unknown device" and not d.get("name") and not d.get("vendor")]
    if len(unknown) >= 1:
        findings.append(_f("unknown_devices", "low",
                           f"{len(unknown)} device{'s' if len(unknown) != 1 else ''} on the network couldn't be identified",
                           f"Network · {lan.get('range') or ''}".strip(" ·"), key="lan"))

    # From the internet: the router's own forwarding list first, then what Shodan saw
    open_from_internet = []
    known = set()
    for m in maps:
        try:
            ext, inner = int(m.get("external_port") or 0), int(m.get("internal_port") or 0)
        except ValueError:
            continue
        if str(m.get("enabled")) == "0":
            continue
        what = CRITICAL_INTERNET.get(inner) or CRITICAL_INTERNET.get(ext)
        target = m.get("internal_client") or ""
        tname = next((d.get("name") or d.get("kind") for d in devices if d["ip"] == target), target)
        open_from_internet.append({"port": ext, "what": what or (m.get("description") or _port_name(inner)),
                                   "source": f"Router forwards to {tname}:{inner}", "sev": "critical" if what else "low"})
        if ext not in known:
            known.add(ext)
            if what:
                findings.append(_f("internet_port_critical", "critical", f"{what} open to the internet",
                                   f"Network · {tname} · port {inner}", key=str(ext)))
            else:
                findings.append(_f("internet_port", "low", f"Router forwards port {ext} to {tname}",
                                   f"Network · {tname} · port {inner}", key=str(ext)))

    # From the internet
    ip_ports = internet.get("ports") if isinstance(internet.get("ports"), dict) else None
    for p in (ip_ports or {}).get("ports", []):
        if p in known:
            continue
        known.add(p)
        what = CRITICAL_INTERNET.get(p)
        open_from_internet.append({"port": p, "what": what or _port_name(p), "source": "Seen by Shodan",
                                   "sev": "critical" if what else "medium"})
        if what:
            findings.append(_f("internet_port_critical", "critical", f"{what} open to the internet",
                               f"Network · {internet.get('public_ip')} · port {p}", key=str(p)))
        else:
            findings.append(_f("internet_port", "medium", f"Port {p} ({_port_name(p)}) is reachable from the internet",
                               f"Network · {internet.get('public_ip')} · port {p}", key=str(p)))
    if (ip_ports or {}).get("vulns"):
        n = len(ip_ports["vulns"])
        findings.append(_f("internet_vulns", "high", f"Public scanners list {n} known weakness{'es' if n != 1 else ''} at your address",
                           f"Network · {internet.get('public_ip')}", key="vulns"))
    # Email domain
    dns_rows = []
    if email and email.get("lookup_ok"):
        dom = email["domain"]
        spf, dmarc, dkim = email.get("spf") or [], email.get("dmarc") or [], email.get("dkim") or []
        dns_rows.append({"label": "Mail servers (MX)", "value": ", ".join(email.get("mx")[:2]) or "None", "tone": "" if email.get("mx") else "warn"})
        dns_rows.append({"label": "SPF (who may send)", "value": "Set" if spf else "Missing", "tone": "good" if spf else "bad"})
        policy = ""
        if dmarc:
            policy = next((p.split("=", 1)[1].strip() for p in dmarc[0].split(";") if p.strip().lower().startswith("p=")), "")
        dns_rows.append({"label": "DMARC (reject fakes)", "value": f"Set, p={policy}" if dmarc else "Missing",
                         "tone": "bad" if not dmarc else "warn" if policy == "none" else "good"})
        dns_rows.append({"label": "DKIM (signed email)", "value": f"Found ({', '.join(dkim)})" if dkim else "Not found",
                         "tone": "good" if dkim else "warn"})
        if email.get("mx"):
            if not spf:
                findings.append(_f("no_spf", "medium", "No SPF record for your email domain", f"Network · {dom}", key=dom))
            if not dmarc:
                findings.append(_f("no_dmarc", "medium", "No DMARC record for your email domain", f"Network · {dom}", key=dom))
            elif policy == "none":
                findings.append(_f("dmarc_none", "low", "DMARC only watches, it doesn't block fake emails", f"Network · {dom}", key=dom))
            if not dkim:
                findings.append(_f("no_dkim", "low", "No DKIM signing found for your email domain", f"Network · {dom}", key=dom))

    return {
        "hotspot": shared, "range": lan.get("range") or "", "gateway": gateway or "", "ip": net.get("ipv4") or "",
        "public_ip": internet.get("public_ip") or "", "network_name": net.get("network_name") or "",
        "profile": net.get("profile") or "", "dns": as_list(net.get("dns")),
        "router_rows": rows, "wifi": wifi, "open_from_internet": open_from_internet,
        "internet_checked": ip_ports is not None, "devices_found": len(devices), "unknown": len(unknown),
        "email": email or None, "dns_rows": dns_rows, "findings": findings,
        "holes": {"looked_up": holes.get("looked_up", 0), "failed": holes.get("failed", 0),
                  "checked": bool(holes) and holes.get("failed", 0) != -1},
        "listen": listen_summary(lan.get("listen"), devices),
    }


def device_holes(d: Dict, holes: Dict):
    """Each piece of software a device reports, with what the known-holes list said (None: not checked)."""
    results = (holes or {}).get("software") or {}
    return [(sw, results.get(sw["key"])) for sw in d.get("software") or []]


def hole_sev(r: Dict, sw: Dict) -> str:
    sev = "high" if r.get("exploited") or r.get("worst", 0) >= 9 else "medium" if r.get("worst", 0) >= 7 else "low"
    return "low" if sw.get("maybe_patched") else sev


def listen_summary(listen: Optional[Dict], devices: List[Dict]) -> Optional[Dict]:
    if not listen:
        return None
    heard = [d for d in devices if d.get("heard")]
    return {"seconds": listen.get("seconds", 0), "how": listen.get("how", ""), "ports": listen.get("ports") or [],
            "heard": len(heard), "new_devices": listen.get("new_devices", 0),
            "askers": sum(1 for d in heard if not d.get("this_pc") and ((d["heard"].get("llmnr")) or d["heard"].get("nbns")))}


HEARD = [  # what a device was heard doing -> (row label, warn?)
    ("llmnr", "Asks everyone for names (LLMNR)", True),
    ("nbns", "Asks everyone for names (NetBIOS)", True),
    ("nbns_names", "Tells everyone its Windows name", False),
    ("mdns_name", "Announces itself on Bonjour as", False),
    ("ssdp", "Announces itself over UPnP as", False),
    ("ssdp_search", "Looks for other devices (UPnP)", False),
    ("wsd_types", "Windows device discovery", False),
]


def heard_rows(h: Dict) -> List[Dict[str, str]]:
    rows = []
    for key, label, warn in HEARD:
        values = [v for v in h.get(key) or [] if v]
        if values:
            shown = ", ".join(values[:4]) + (f" and {len(values) - 4} more" if len(values) > 4 else "")
            rows.append({"label": label, "value": shown if key != "ssdp_search" else "Yes", "tone": "warn" if warn else ""})
    return rows


def _port_name(p: int) -> str:
    from .collect.lan import PORTS
    return PORTS.get(p) or {8443: "Secure web (alt)", 1723: "VPN (PPTP)", 1194: "OpenVPN", 500: "VPN (IPsec)",
                            4500: "VPN (IPsec)", 51820: "WireGuard VPN", 7547: "ISP router management"}.get(p, "Service")


def _cert_date(text: str) -> Optional[datetime]:
    try:
        return datetime.strptime(" ".join(text.split()), "%b %d %H:%M:%S %Y %Z")
    except (ValueError, TypeError):
        return None


def _service_row(port: int, info: Dict) -> Dict[str, Any]:
    """One open port on a device, with what it said about itself, in plain words."""
    bits, tone = [], ""
    if info.get("title"):
        bits.append(f'Page title "{info["title"]}"')
    if info.get("server"):
        bits.append(f"runs {info['server']}")
    if info.get("login"):
        secure = port in (443, 8443, 5001)
        bits.append("has a sign-in page" + ("" if secure else " that isn't encrypted"))
        tone = tone or ("" if secure else "warn")
    if info.get("greeting"):
        bits.append(f'says "{info["greeting"]}"')
    if info.get("cert_name") or info.get("cert_by"):
        end = _cert_date(info.get("cert_until", ""))
        until = nice_date(end) if end else ""
        expired = bool(end) and end.date() < date.today()
        bits.append(("Self-signed certificate" if info.get("self_signed") else f"Certificate from {info.get('cert_by') or 'unknown'}")
                    + (f" for {info['cert_name']}" if info.get("cert_name") else "")
                    + (f", {'expired' if expired else 'valid until'} {until}" if until else ""))
        if expired:
            tone = "warn"
    if port == 23:
        tone = "bad"
    elif port in (21, 5900) and not tone:
        tone = "warn"
    return {"port": port, "what": _port_name(port), "detail": "; ".join(bits), "tone": tone}


def lan_devices(lan: Optional[Dict], shared: str = "") -> List[Dict[str, Any]]:
    from .collect.identify import service_names, system_from_ttl
    out = []
    for d in (lan or {}).get("devices") or []:
        if d.get("this_pc"):
            continue
        ports = d.get("ports", [])
        sev = "high" if 23 in ports else "medium" if 5900 in ports else (
            "low" if d.get("kind") == "Unknown device" and not d.get("vendor") and not d.get("name") else "info")
        nb, md, up = d.get("netbios") or {}, d.get("mdns") or {}, d.get("upnp") or {}
        h = d.get("heard") or {}
        holes = []
        for sw, r in device_holes(d, (lan or {}).get("holes")):
            if r is None:
                holes.append({"name": f"{sw['name']} {sw['version']}", "value": "Couldn't check", "tone": "muted", "top": []})
                continue
            hs = hole_sev(r, sw) if r["count"] else "info"
            sev = worst([sev, hs]) or sev
            value = ("None known" if not r["count"] else
                     f"{r['count']} known, worst {r['worst']:.1f} of 10" + (f", {r['exploited']} used in attacks" if r.get("exploited") else ""))
            holes.append({"name": f"{sw['name']} {sw['version']}", "value": value,
                          "tone": "good" if not r["count"] else "bad" if hs == "high" else "warn",
                          "note": "A Linux maker's build: it may already be fixed without a new version number." if sw.get("maybe_patched") and r["count"] else "",
                          "top": [{"id": t["id"], "score": t["score"], "exploited": t["exploited"], "about": t["about"]} for t in r["top"][:3]]})
        if h.get("llmnr") or h.get("nbns"):
            sev = worst([sev, "medium"]) or sev
        services = [_service_row(p, (d.get("services") or {}).get(str(p)) or {}) for p in ports]
        vendor = d.get("vendor") or up.get("maker") or ""
        kind = shared if d.get("router") and shared else d.get("kind")
        name = d.get("name") or up.get("name") or (kind if d.get("router") else f"{vendor} device" if vendor else kind)
        ping = d.get("ping") or {}
        system = system_from_ttl(ping.get("ttl"))
        net = [
            {"label": "Maker", "value": vendor or ("Hidden (private address)" if d.get("private_mac") else "Unknown"),
             "tone": "" if vendor else "muted"},
            {"label": "Model", "value": " ".join(x for x in (up.get("model"), up.get("model_number")) if x)
                or md.get("model_code") or "Not shared", "tone": "" if up.get("model") or md.get("model_code") else "muted"},
            {"label": "Bonjour name", "value": md.get("name") or next(iter(h.get("mdns_name") or []), "Not shared"),
             "tone": "" if md.get("name") or h.get("mdns_name") else "muted"},
            {"label": "Windows name", "value": nb.get("name") or next(iter(h.get("nbns_names") or []), "Not shared"),
             "tone": "" if nb.get("name") or h.get("nbns_names") else "muted"},
            {"label": "DNS name", "value": d.get("rdns") or "None", "tone": "" if d.get("rdns") else "muted"},
        ]
        if nb.get("workgroup"):
            net.append({"label": "Workgroup or domain", "value": nb["workgroup"], "tone": ""})
        if up.get("name") and up.get("name") != name:
            net.append({"label": "Calls itself", "value": up["name"], "tone": ""})
        if up.get("description") or up.get("device_type"):
            net.append({"label": "Describes itself as", "value": up.get("description") or up.get("device_type"), "tone": ""})
        if up.get("server"):
            net.append({"label": "UPnP software", "value": up["server"], "tone": ""})
        if system:
            net.append({"label": "Likely system", "value": system, "tone": ""})
        if ping:
            net.append({"label": "Reply time", "value": "under 1 ms" if ping.get("ms", 0) < 1 else f"{ping['ms']:.0f} ms", "tone": ""})
        elif d.get("heard_only"):
            net.append({"label": "Found by", "value": "Listening only: it didn't answer the scan", "tone": ""})
        else:
            net.append({"label": "Answers pings", "value": "No (found from the address table)", "tone": "muted"})
        if d.get("private_mac"):
            net.append({"label": "Private address", "value": "Yes, it hides its real hardware address", "tone": ""})
        announces = service_names(list(dict.fromkeys((md.get("services") or []) + (h.get("mdns_services") or []))))
        names = [f"{p} ({_port_name(p)})" for p in ports]
        out.append({
            "id": d["ip"], "name": name,
            "kind": kind, "this_pc": False, "ip": d["ip"], "mac": d.get("mac", ""), "vendor": vendor,
            "private_mac": bool(d.get("private_mac")), "os": "Not checked", "os_note": "Run the app on it" if d.get("kind") in ("Windows PC",) else "Seen on network",
            "os_tone": "muted", "av": "Not checked", "av_tone": "muted", "enc": "Not checked", "enc_tone": "muted",
            "fw": "Not checked", "fw_tone": "muted", "status": sev, "deep": False,
            "checks": [{"label": "Answers on", "value": ", ".join(names) if names else "No common ports", "tone": "warn" if sev in ("high", "medium") else ""}],
            "net": net, "services": services, "announces": announces, "router": bool(d.get("router")),
            "holes": holes, "heard": heard_rows(h),
            "used_by": "", "model": "", "last_seen": "Heard on the network" if d.get("heard_only") else "Online now", "listening": [],
        })
    return out


def email_accounts(results: List[Dict]) -> (List[Dict], List[Dict]):
    accounts, findings = [], []
    for r in results:
        email = r.get("email")
        n = len(r.get("breaches") or [])
        checked = r.get("checked")
        if checked and n:
            findings.append(_f("breached", "high", f"{email} found in {n} data breach{'es' if n != 1 else ''}",
                               f"Accounts · {email}", key=email,
                               why=FIXES["breached"]["why"] + f" Breaches: {', '.join(r['breaches'][:6])}."))
        accounts.append({
            "id": f"email:{email}".lower(), "name": email, "sub": "Email address", "kind": "email", "admin": False,
            "enabled": True,
            "c1": "", "c1_tone": "", "c2": "", "c2_tone": "",
            "c3": "", "c3_tone": "",
            "c4": "", "c4_tone": "",
            "breach_text": (f"{n} breach{'es' if n != 1 else ''}" if n else "None found") if checked else "Not checked",
            "breach_tone": ("bad" if n else "good") if checked else "muted",
            "status": "high" if n else "good" if checked else "info",
            "checks": [{"label": "Data breaches", "value": (f"{n} found" if n else "None found") if checked else "Couldn't check",
                        "tone": ("bad" if n else "good") if checked else "muted"}] +
                      ([{"label": "Breached sites", "value": ", ".join(r["breaches"][:5]), "tone": ""}] if n else []),
            "belongs": "", "last": "",
        })
    return accounts, findings


# ------------------------------------------------------------------ score ---
def pentest_findings(pentest: Optional[Dict], names: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
    """Findings from the Pentest Pack's active checks. One list, tied to each device by its IP."""
    names = names or {}
    out: List[Dict[str, Any]] = []
    for r in (pentest or {}).get("devices") or []:
        ip = r.get("ip") or ""
        dev = names.get(ip) or ip
        where = f"Pentest · {dev} · {ip}"
        plaintext = {23, 512, 513, 514}
        for item in r.get("risky") or []:
            port, label = item.get("port"), item.get("label") or ""
            kind = "plaintext_service" if port in plaintext else "exposed_database"
            out.append(_f(kind, "high", f"{label} is open to the network on {dev}", where,
                          key=f"{ip}:{port}", device=dev, why=item.get("why") or ""))
        for a in r.get("admin_open") or []:
            out.append(_f("exposed_admin", "medium",
                          f"A sign-in page on {dev} is open to the network", where,
                          key=f"{ip}:admin:{a.get('port')}", device=dev))
        if r.get("anon_ftp"):
            out.append(_f("anon_ftp", "high", f"{dev} allows anonymous file access (FTP)", where,
                          key=f"{ip}:anonftp", device=dev))
        for port, tls in (r.get("tls") or {}).items():
            bad = []
            if tls.get("cert_expired"):
                bad.append("an expired certificate")
            if tls.get("self_signed"):
                bad.append("a self-signed certificate")
            if tls.get("old_tls"):
                bad.append("outdated " + " and ".join(tls["old_tls"]))
            if bad:
                sev = "high" if tls.get("cert_expired") else "medium"
                out.append(_f("weak_tls", sev, f"{dev}'s secure pages use {_join(bad)}", where,
                              key=f"{ip}:tls:{port}", device=dev))
        holes = r.get("reachable_holes") or []
        if holes:
            soft = _join([f"{h.get('name','')} {h.get('version','')}".strip() for h in holes[:3]])
            out.append(_f("reachable_hole", "high",
                          f"A known hole in {soft} on {dev} is reachable now", where,
                          key=f"{ip}:reachable", device=dev))
    return out


def _join(parts: List[str]) -> str:
    parts = [p for p in parts if p]
    if len(parts) <= 1:
        return parts[0] if parts else ""
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def worst(sevs: List[Optional[str]]) -> Optional[str]:
    sevs = [s for s in sevs if s in SEV_ORDER]
    return min(sevs, key=SEV_ORDER.get) if sevs else None


def _points(findings: List[Dict], k: float) -> int:
    total = sum(WEIGHT[f["sev"]] for f in findings)
    pts = round(100 * math.exp(-total / k))
    for sev, cap in CAP.items():
        if any(f["sev"] == sev for f in findings):
            pts = min(pts, cap)
    return max(0, pts)


def score(findings: List[Dict]) -> Dict[str, Any]:
    open_f = [f for f in findings if not f.get("fixed")]
    total = _points(open_f, 160)
    areas = {a: _points([f for f in open_f if f["area"] == a], 70) for a in AREAS}
    for f in findings:  # how many points fixing each one would add
        f["gain"] = 0 if f.get("fixed") else max(1, _points([g for g in open_f if g is not f], 160) - total)
    grade = "Good" if total >= 80 else "Fair" if total >= 60 else "Poor" if total >= 40 else "At risk"
    counts = {s: sum(1 for f in open_f if f["sev"] == s) for s in SEV_ORDER}
    return {"score": total, "grade": grade, "areas": areas, "counts": counts, "open": len(open_f)}


def sort_findings(findings: List[Dict]) -> List[Dict]:
    return sorted(findings, key=lambda f: (SEV_ORDER[f["sev"]], f["area"], f["title"]))
