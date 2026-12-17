"""Runs a full scan, step by step, reporting progress. Everything it does only reads."""

import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from . import __version__
from .collect import internet, lan, local, updates
from .ps import as_list

Progress = Callable[[str, float], None]


def _primary_net(facts: Dict) -> Dict:
    nets = [n for n in as_list(facts.get("net")) if isinstance(n, dict)]
    return next((n for n in nets if n.get("gateway")), nets[0] if nets else {})


def local_ip_fallback() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # no packet is sent; this just picks the outgoing address
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def internet_check(lan_result: Optional[Dict] = None) -> Dict[str, Any]:
    ip = internet.public_ip()
    return {"public_ip": ip, "ports": internet.internet_ports(ip) if ip else None,
            "checked_at": datetime.now().isoformat(timespec="seconds")}


def run(client: Dict[str, Any], progress: Progress = lambda *_: None,
        do_updates: bool = True, do_lan: bool = True) -> Dict[str, Any]:
    started = datetime.now()
    progress("Reading this PC's security settings", 0.02)
    pool = ThreadPoolExecutor(max_workers=2)
    pending = pool.submit(updates.collect) if do_updates else None
    facts = local.collect()
    progress("Reading this PC's security settings", 0.25)

    net = _primary_net(facts)
    ip = net.get("ipv4") or local_ip_fallback()
    prefix = int(net.get("prefix") or 24)
    lan_result: Dict[str, Any] = {"devices": [], "range": ""}
    if do_lan and ip:
        def lp(text, frac):
            progress(text, 0.25 + 0.45 * frac)
        lan_result = lan.scan(ip, prefix, net.get("gateway"), (net.get("mac") or "").replace("-", ":"), lp)
        progress("Asking the router about auto port opening", 0.71)
        gw = lan.upnp_gateway()
        lan_result["upnp"] = bool(gw and (not net.get("gateway") or gw["ip"] == net.get("gateway")))
        lan_result["upnp_server"] = (gw or {}).get("server", "")
        lan_result["port_maps"] = lan.upnp_port_maps(gw["location"]) if gw and gw.get("location") else []

    progress("Checking what the internet can see", 0.76)
    inet = internet_check()

    email = None
    breaches: List[Dict] = client.get("breaches") or []
    if client.get("email_domain"):
        progress(f"Checking email records for {client['email_domain']}", 0.82)
        email = internet.email_domain(client["email_domain"])
    if client.get("emails"):
        progress("Checking email addresses against known data breaches", 0.86)
        breaches = check_breaches(client["emails"])

    if pending:
        progress("Asking Windows Update what's waiting to install", 0.9)
        try:
            facts["pending_updates"] = pending.result(timeout=240)
        except Exception:  # noqa: BLE001 - slow or unavailable: just leave it out
            facts["pending_updates"] = None
    pool.shutdown(wait=False)
    progress("Working out the score", 0.98)
    return {
        "app_version": __version__, "scanned_at": started.isoformat(timespec="seconds"),
        "finished_at": datetime.now().isoformat(timespec="seconds"),
        "computer": (facts.get("os") or {}).get("computer") or socket.gethostname(),
        "client": client.get("name") or "", "facts": facts, "lan": lan_result, "internet": inet,
        "email": email, "breaches": breaches,
    }


def check_breaches(emails: List[str]) -> List[Dict]:
    out = []
    for e in emails:
        e = e.strip()
        if not e or "@" not in e:
            continue
        r = internet.breaches(e)
        out.append(r or {"email": e, "breaches": [], "checked": False})
    return out
