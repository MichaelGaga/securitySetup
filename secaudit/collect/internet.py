"""Checks that look at you from the internet's side. All read-only, no keys needed.

- Public address: api.ipify.org
- Ports seen open from the internet: Shodan InternetDB (free, last time Shodan looked)
- Email domain records (SPF, DMARC, DKIM, MX): Google's public DNS
- Data breaches by email address: XposedOrNot (free public API)
"""

from typing import Dict, List, Optional

import requests

UA = {"User-Agent": "SecurityAudit/1.0"}


def public_ip() -> Optional[str]:
    try:
        r = requests.get("https://api.ipify.org?format=json", timeout=6, headers=UA)
        return r.json().get("ip")
    except Exception:  # noqa: BLE001
        return None


def internet_ports(ip: str) -> Optional[Dict]:
    """What Shodan's scanners last saw open on this address. None if the lookup failed."""
    try:
        r = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=8, headers=UA)
    except Exception:  # noqa: BLE001
        return None
    if r.status_code == 404:
        return {"ports": [], "vulns": [], "hostnames": [], "seen": False}
    if r.status_code != 200:
        return None
    d = r.json()
    return {"ports": d.get("ports") or [], "vulns": d.get("vulns") or [], "hostnames": d.get("hostnames") or [], "seen": True}


def dns(name: str, rtype: str) -> Optional[List[str]]:
    try:
        r = requests.get("https://dns.google/resolve", params={"name": name, "type": rtype}, timeout=6, headers=UA)
        d = r.json()
    except Exception:  # noqa: BLE001
        return None
    if d.get("Status") not in (0, 3):
        return None
    want = {"TXT": 16, "MX": 15, "CNAME": 5}.get(rtype)
    return [a.get("data", "").strip('"').replace('" "', "") for a in d.get("Answer", []) if a.get("type") == want]


DKIM_SELECTORS = ["selector1", "selector2", "google", "default", "k1", "s1", "s2", "dkim", "mail"]


def email_domain(domain: str) -> Dict:
    domain = domain.strip().lower().lstrip("@")
    mx = dns(domain, "MX")
    txt = dns(domain, "TXT") or []
    dmarc = dns(f"_dmarc.{domain}", "TXT") or []
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    dmarc = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
    dkim = []
    for sel in DKIM_SELECTORS:
        found = (dns(f"{sel}._domainkey.{domain}", "TXT") or []) + (dns(f"{sel}._domainkey.{domain}", "CNAME") or [])
        if found:
            dkim.append(sel)
    return {"domain": domain, "lookup_ok": mx is not None, "mx": mx or [], "spf": spf, "dmarc": dmarc, "dkim": dkim}


def breaches(email: str) -> Optional[Dict]:
    """Breaches an email address shows up in. None if the check couldn't run."""
    email = email.strip()
    try:
        r = requests.get(f"https://api.xposedornot.com/v1/check-email/{requests.utils.quote(email)}", timeout=10, headers=UA)
    except Exception:  # noqa: BLE001
        return None
    if r.status_code == 404:
        return {"email": email, "breaches": [], "checked": True}
    if r.status_code != 200:
        return None
    try:
        d = r.json()
    except ValueError:
        return None
    if "Error" in d and "not found" in str(d.get("Error", "")).lower():
        return {"email": email, "breaches": [], "checked": True}
    names = []
    for group in d.get("breaches") or []:
        names += group if isinstance(group, list) else [group]
    return {"email": email, "breaches": [n for n in names if n], "checked": True}
