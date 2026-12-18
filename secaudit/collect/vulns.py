"""Known security holes in the software that devices on the network report.

Devices say which software and version they run when you ask them for a web page or
connect to a service (for example "Server: lighttpd/1.4.35" or "SSH-2.0-OpenSSH_7.4").
This looks those versions up in NIST's National Vulnerability Database, the public list
of known holes. It only matches version numbers: it never tries a hole on a device.

Results are kept for a week so rescans don't ask again. NIST allows a few questions a
minute without a key, so the app waits between them.
"""

import json
import re
import time
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Optional

from ..paths import data_dir

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GAP = 6.5  # seconds between questions, NIST's limit without a key
KEEP_DAYS = 7

# What the device says -> (name to show, CPE part:vendor:product in NIST's list; | for more than one)
SOFTWARE = [
    (r"OpenSSH[_ -]?v?(\d+\.\d+(?:\.\d+)?)", "OpenSSH", "a:openbsd:openssh"),
    (r"dropbear[_ -]?(\d{4}\.\d+)", "Dropbear SSH", "a:dropbear_ssh_project:dropbear_ssh"),
    (r"vsFTPd (\d+\.\d+\.\d+)", "vsftpd", "a:beasts:vsftpd"),
    (r"ProFTPD (\d+\.\d+\.\d+[a-z]?)", "ProFTPD", "a:proftpd:proftpd"),
    (r"Pure-FTPd(?:[ -]v?(\d+\.\d+\.\d+))", "Pure-FTPd", "a:pureftpd:pure-ftpd"),
    (r"FileZilla Server (?:version )?(\d+\.\d+\.\d+)", "FileZilla Server", "a:filezilla-project:filezilla_server"),
    (r"Apache/(\d+\.\d+\.\d+)", "Apache web server", "a:apache:http_server"),
    (r"nginx/(\d+\.\d+\.\d+)", "nginx web server", "a:f5:nginx|a:nginx:nginx"),
    (r"lighttpd/(\d+\.\d+\.\d+)", "lighttpd web server", "a:lighttpd:lighttpd"),
    (r"Microsoft-IIS/(\d+\.\d+)", "Microsoft IIS web server", "a:microsoft:internet_information_services"),
    (r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)", "OpenSSL", "a:openssl:openssl"),
    (r"PHP/(\d+\.\d+\.\d+)", "PHP", "a:php:php"),
    (r"miniupnpd/(\d+\.\d+(?:\.\d+)?)", "MiniUPnP (router port opening)", "a:miniupnp_project:miniupnpd"),
    (r"dnsmasq-(\d+\.\d+)", "dnsmasq (router name lookups)", "a:thekelleys:dnsmasq"),
    (r"Exim (\d+\.\d+(?:\.\d+)?)", "Exim mail server", "a:exim:exim"),
    (r"Jetty\((\d+\.\d+\.\d+)", "Jetty web server", "a:eclipse:jetty"),
    (r"MikroTik (\d+\.\d+(?:\.\d+)?)", "MikroTik RouterOS", "o:mikrotik:routeros"),
    (r"mini_httpd/(\d+\.\d+)", "mini_httpd web server", "a:acme:mini_httpd"),
    (r"thttpd/(\d+\.\d+)", "thttpd web server", "a:acme:thttpd"),
    (r"GoAhead-Webs/(\d+\.\d+\.\d+)", "GoAhead web server", "a:embedthis:goahead"),
    (r"Boa/(\d+\.\d+\.\d+)", "Boa web server", "a:boa:boa"),
]
_COMPILED = [(re.compile(rx, re.I), label, cpe) for rx, label, cpe in SOFTWARE]
# Linux makers who fix holes without changing the version number
_PATCHED_BY = re.compile(r"debian|ubuntu|raspbian|\bel\d|red ?hat|centos|rocky|alma|\bdeb\d", re.I)


def device_texts(d: Dict) -> List[str]:
    """Everything a device said about its software."""
    texts = []
    for info in (d.get("services") or {}).values():
        texts += [info.get("server") or "", info.get("greeting") or ""]
    up = d.get("upnp") or {}
    texts += [up.get("server") or "", d.get("dns_version") or ""]
    return [t for t in texts if t]


def find_software(d: Dict) -> List[Dict[str, str]]:
    """The software and versions a device reports, each once."""
    found: Dict[str, Dict[str, str]] = {}
    for text in device_texts(d):
        for rx, label, cpe in _COMPILED:
            m = rx.search(text)
            if m and m.group(1):
                version = m.group(1)
                key = f"{cpe}:{version}".lower()
                found.setdefault(key, {"key": key, "name": label, "version": version,
                                       "cpe": "|".join(f"cpe:2.3:{c}:{version}" for c in cpe.split("|")),
                                       "maybe_patched": bool(_PATCHED_BY.search(text))})
    return list(found.values())


def _score(cve: Dict) -> float:
    m = cve.get("metrics") or {}
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = m.get(k) or []
        primary = next((r for r in rows if r.get("type") == "Primary"), rows[0] if rows else None)
        if primary:
            try:
                return float(primary["cvssData"]["baseScore"])
            except (KeyError, TypeError, ValueError):
                pass
    return 0.0


def _vkey(v: str):
    """A version as something that sorts properly: 7.4p1 -> (7, 4, 'p', 1)."""
    return tuple(int(x) if x.isdigit() else x for x in re.findall(r"\d+|[a-z]+", (v or "").lower()))


def _less(a, b) -> bool:
    for x, y in zip(a, b):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return x < y
        if isinstance(x, int) != isinstance(y, int):
            return isinstance(x, str)  # 1.0rc1 comes before 1.0.1
        return str(x) < str(y)
    return len(a) < len(b)


def affects(cve: Dict, product: str, version: str) -> bool:
    """True when the CVE's own list of affected versions includes this one.

    NIST's search also returns entries that name the product with no version at all,
    which are mostly very old or badly filled in. Those are left out."""
    v = _vkey(version)
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = (m.get("criteria") or "").split(":")
                if not m.get("vulnerable") or len(parts) < 6 or ":".join(parts[3:5]) != product:
                    continue
                exact = parts[5]
                lo_in, lo_ex = m.get("versionStartIncluding"), m.get("versionStartExcluding")
                hi_in, hi_ex = m.get("versionEndIncluding"), m.get("versionEndExcluding")
                if exact not in ("*", "-", ""):
                    if _vkey(exact) == v[:len(_vkey(exact))] and not (lo_in or lo_ex or hi_in or hi_ex):
                        return True
                    continue
                if not (lo_in or lo_ex or hi_in or hi_ex):
                    continue
                if lo_in and _less(v, _vkey(lo_in)) or lo_ex and not _less(_vkey(lo_ex), v):
                    continue
                if hi_in and _less(_vkey(hi_in), v) or hi_ex and not _less(v, _vkey(hi_ex)):
                    continue
                return True
    return False


def summarise(nvd_json: Dict, cpe: str = "") -> Dict:
    """NIST's answer, boiled down: how many holes, the worst, and any used in real attacks."""
    parts = cpe.split(":")
    product, version = (":".join(parts[3:5]), parts[5]) if len(parts) >= 6 else ("", "")
    holes = []
    for v in nvd_json.get("vulnerabilities") or []:
        c = v.get("cve") or {}
        if (c.get("vulnStatus") or "").lower() == "rejected":
            continue
        if product and not affects(c, product, version):
            continue
        text = next((x.get("value") for x in c.get("descriptions") or [] if x.get("lang") == "en"), "")
        holes.append({"id": c.get("id", ""), "score": _score(c), "exploited": bool(c.get("cisaExploitAdd")),
                      "about": " ".join(text.split())[:220], "published": (c.get("published") or "")[:10]})
    holes.sort(key=lambda h: (not h["exploited"], -h["score"], h["id"]))
    return {"count": len(holes), "worst": max((h["score"] for h in holes), default=0.0),
            "exploited": sum(1 for h in holes if h["exploited"]), "top": holes[:5]}


class _Cache:
    def __init__(self):
        self.path = data_dir() / "known-holes-cache.json"
        try:
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.data = {}

    def get(self, key: str) -> Optional[Dict]:
        hit = self.data.get(key)
        if hit and datetime.fromisoformat(hit["at"]) > datetime.now() - timedelta(days=KEEP_DAYS):
            return hit["result"]
        return None

    def put(self, key: str, result: Dict) -> None:
        self.data[key] = {"at": datetime.now().isoformat(timespec="seconds"), "result": result}
        try:
            self.path.write_text(json.dumps(self.data), encoding="utf-8")
        except OSError:
            pass


def _ask(cpe: str, session=None) -> Optional[Dict]:
    """Every NIST entry for the product, all versions. The app then keeps the ones that cover
    the device's version, because NIST's own version matching misses entries listed as ranges."""
    import requests
    s = session or requests
    every = ":".join((cpe.split(":")[:5] + ["*"] * 13)[:13])
    found: List[Dict] = []
    for page in range(3):
        for attempt in range(3):
            if page or attempt:
                time.sleep(GAP * (attempt + 1))  # busy or limited: wait and try again
            try:
                r = s.get(NVD, params={"virtualMatchString": every, "resultsPerPage": 2000,
                                       "startIndex": len(found)}, timeout=60,
                          headers={"User-Agent": "SecurityAudit/1.0"})
            except requests.RequestException:
                r = None
            if r is not None and r.status_code in (200, 404):
                break
        else:
            return None
        answer = r.json() if r.status_code == 200 else {}
        got = answer.get("vulnerabilities") or []
        found += got
        if not got or len(found) >= (answer.get("totalResults") or 0):
            break
    return {"vulnerabilities": found}


def lookup(cpes: str, session=None) -> Optional[Dict]:
    """Asks NIST about one piece of software (| separates other names it's listed under).

    None means it couldn't be asked."""
    merged: Dict[str, Dict] = {}
    for n, cpe in enumerate(cpes.split("|")):
        if n:
            time.sleep(GAP)
        answer = _ask(cpe, session)
        if answer is None:
            return None
        for v in answer.get("vulnerabilities") or []:
            if affects(v.get("cve") or {}, ":".join(cpe.split(":")[3:5]), cpe.split(":")[5]):
                merged.setdefault((v.get("cve") or {}).get("id", ""), v)
    return summarise({"vulnerabilities": list(merged.values())})


def check(devices: List[Dict], progress: Callable[[str, float], None] = lambda *_: None) -> Dict:
    """Finds each device's software and looks every version up once.

    Adds "software" to each device (what it runs) and returns what NIST said per version.
    """
    wanted: Dict[str, Dict] = {}
    for d in devices:
        d["software"] = find_software(d)
        for sw in d["software"]:
            wanted[sw["key"]] = sw
    cache = _Cache()
    results: Dict[str, Dict] = {}
    failed = 0
    asked = 0
    for i, (key, sw) in enumerate(wanted.items()):
        progress(f"Looking up known holes in {sw['name']} {sw['version']}", i / max(1, len(wanted)))
        hit = cache.get(key)
        if hit is None:
            if asked:
                time.sleep(GAP)
            asked += 1
            hit = lookup(sw["cpe"])
            if hit is None:
                failed += 1
                continue
            cache.put(key, hit)
        results[key] = hit
    return {"checked_at": datetime.now().isoformat(timespec="seconds"), "software": results,
            "looked_up": len(wanted), "failed": failed}
