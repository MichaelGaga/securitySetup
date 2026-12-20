"""Runs a full scan, step by step, reporting progress. Everything it does only reads."""

import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from . import __version__
from .collect import activity, internet, lan, listen, local, threats, updates, vulns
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


LISTEN_SECONDS = 60


def merge_heard(lan_result: Dict[str, Any], heard: Dict[str, Dict], own_ip: str) -> int:
    """Adds what devices announced to the scan's devices. Returns how many were new."""
    devices = lan_result.setdefault("devices", [])
    by_ip = {d["ip"]: d for d in devices}
    try:
        net = ipaddress.ip_network(lan_result.get("range") or "", strict=False)
    except ValueError:
        net = None
    new = 0
    for ip, h in heard.items():
        d = by_ip.get(ip)
        if d is None:
            try:
                if not net or ipaddress.ip_address(ip) not in net or ip == own_ip:
                    continue
            except ValueError:
                continue
            name = next(iter((h.get("mdns_name") or []) + (h.get("nbns_names") or [])), "")
            clues = " ".join(h.get("ssdp", []) + h.get("ssdp_types", []) + h.get("wsd_types", []) + h.get("mdns_services", []))
            d = {"ip": ip, "mac": "", "name": name, "ports": [], "this_pc": False, "router": False,
                 "kind": lan.guess_kind([], name, False, clues), "vendor": "", "private_mac": False,
                 "ping": None, "rdns": "", "netbios": {}, "mdns": {}, "upnp": {}, "services": {}, "heard_only": True}
            devices.append(d)
            by_ip[ip] = d
            new += 1
        d["heard"] = h
    return new


def run(client: Dict[str, Any], progress: Progress = lambda *_: None,
        do_updates: bool = True, do_lan: bool = True) -> Dict[str, Any]:
    started = datetime.now()
    progress("Reading this PC's security settings", 0.02)
    pool = ThreadPoolExecutor(max_workers=2)
    pending = pool.submit(updates.collect) if do_updates else None
    background_checks = pool.submit(threats.collect)
    facts = local.collect()
    progress("Checking running programs for mining and database collection", 0.21)
    facts["activity"] = activity.collect()
    progress("Reading this PC's security settings", 0.25)

    net = _primary_net(facts)
    ip = net.get("ipv4") or local_ip_fallback()
    prefix = int(net.get("prefix") or 24)
    lan_result: Dict[str, Any] = {"devices": [], "range": ""}
    if do_lan and ip:
        def lp(text, frac):
            progress(text, 0.25 + 0.45 * frac)
        heard: Dict[str, Any] = {}
        stop = threading.Event()
        ear = threading.Thread(target=lambda: heard.update(listen.listen(LISTEN_SECONDS, ip, stop=stop)), daemon=True)
        ear.start()
        listen_started = time.time()
        lan_result = lan.scan(ip, prefix, net.get("gateway"), (net.get("mac") or "").replace("-", ":"), lp)
        progress("Looking up known security holes in device software", 0.7)
        try:
            lan_result["holes"] = vulns.check(lan_result["devices"], lambda t, f: progress(t, 0.7 + 0.04 * f))
        except Exception as e:  # noqa: BLE001 - no internet or NIST down: report it as not checked
            lan_result["holes"] = {"software": {}, "looked_up": 0, "failed": -1, "error": str(e)[:200]}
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

    if do_lan and ip:
        left = LISTEN_SECONDS - (time.time() - listen_started)
        if left > 1:
            progress(f"Listening to what devices announce ({int(left)} seconds left)", 0.88)
        ear.join(timeout=LISTEN_SECONDS + 10)
        stop.set()
        lan_result["listen"] = {k: v for k, v in heard.items() if k != "heard"}
        lan_result["listen"]["new_devices"] = merge_heard(lan_result, heard.get("heard") or {}, ip)

    if pending:
        progress("Asking Windows Update what's waiting to install", 0.9)
        try:
            facts["pending_updates"] = pending.result(timeout=240)
        except Exception:  # noqa: BLE001 - slow or unavailable: just leave it out
            facts["pending_updates"] = None
    progress("Finishing Threat Detection checks", 0.96)
    try:
        facts["threats"] = background_checks.result()
    except Exception:
        facts["threats"] = {}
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
