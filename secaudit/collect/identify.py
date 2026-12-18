"""Works out what a device on the network is, using only what it tells anyone who asks.

Everything here is read-only: the questions are the same ones phones, printers and
Windows ask each other all day (names, services, the home page). Nothing logs in,
guesses passwords or changes anything on the device.
"""

import gzip
import json
import re
import socket
import ssl
import struct
import tempfile
import time
from functools import lru_cache
from typing import Dict, List, Optional
from urllib.parse import urlparse

from ..paths import resource


# ------------------------------------------------------------ maker (OUI) ---
@lru_cache(maxsize=1)
def _oui() -> Dict[str, str]:
    try:
        with gzip.open(resource("oui.json.gz"), "rt", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def is_private_mac(mac: str) -> bool:
    """Phones and laptops make up a random hardware address per Wi-Fi network by default."""
    hexes = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    return len(hexes) >= 2 and int(hexes[1], 16) & 0x2 == 0x2


def maker(mac: str) -> str:
    hexes = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(hexes) < 6 or is_private_mac(mac):
        return ""
    table = _oui()
    for n in (9, 7, 6):
        if hexes[:n] in table:
            return table[hexes[:n]]
    return ""


# ------------------------------------------------------- NetBIOS (Windows) ---
def netbios(ip: str, timeout: float = 1.2) -> Dict[str, str]:
    """Asks a device for its Windows network name and workgroup (the 'nbtstat -A' question)."""
    name = b"*" + b"\0" * 15
    encoded = bytes([0x20]) + bytes(c for b in name for c in (0x41 + (b >> 4), 0x41 + (b & 0xF))) + b"\0"
    packet = struct.pack(">HHHHHH", 0x5A5A, 0, 1, 0, 0, 0) + encoded + struct.pack(">HH", 0x21, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(packet, (ip, 137))
        data = s.recv(2048)
    except OSError:
        return {}
    finally:
        s.close()
    try:
        count = data[56]
        out: Dict[str, str] = {}
        for i in range(count):
            row = data[57 + i * 18: 57 + (i + 1) * 18]
            nm = row[:15].decode("ascii", "ignore").strip()
            suffix, flags = row[15], struct.unpack(">H", row[16:18])[0]
            group = bool(flags & 0x8000)
            if suffix == 0x00 and not group and "name" not in out:
                out["name"] = nm
            elif suffix == 0x00 and group and "workgroup" not in out:
                out["workgroup"] = nm
            elif suffix == 0x03 and not group and nm and nm != out.get("name") and "user" not in out:
                out["user"] = nm
        return out
    except (IndexError, struct.error):
        return {}


# ------------------------------------------------------------ mDNS (Bonjour) ---
def _qname(name: str) -> bytes:
    return b"".join(bytes([len(p.encode())]) + p.encode() for p in name.split(".") if p) + b"\0"


def _read_name(data: bytes, pos: int, depth: int = 0) -> (str, int):
    parts = []
    while pos < len(data) and depth < 20:
        n = data[pos]
        if n == 0:
            return ".".join(parts), pos + 1
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack(">H", data[pos:pos + 2])[0] & 0x3FFF
            rest, _ = _read_name(data, ptr, depth + 1)
            return ".".join(parts + ([rest] if rest else [])), pos + 2
        parts.append(data[pos + 1:pos + 1 + n].decode("utf-8", "ignore"))
        pos += 1 + n
    return ".".join(parts), pos


def _mdns_ask(ip: str, name: str, qtype: int, timeout: float) -> List[Dict]:
    """One question sent straight to the device's Bonjour port; returns its answer records."""
    packet = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + _qname(name) + struct.pack(">HH", qtype, 0x8001)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(packet, (ip, 5353))
        data, addr = s.recvfrom(9000)
    except OSError:
        return []
    finally:
        s.close()
    records = []
    try:
        qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
        pos = 12
        for _ in range(qd):
            _, pos = _read_name(data, pos)
            pos += 4
        for _ in range(an + ns + ar):
            rname, pos = _read_name(data, pos)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            rdata = data[pos:pos + rdlen]
            rec = {"name": rname, "type": rtype}
            if rtype == 12:  # PTR
                rec["value"] = _read_name(data, pos)[0]
            elif rtype == 16:  # TXT
                txt, i = [], 0
                while i < len(rdata):
                    n = rdata[i]
                    txt.append(rdata[i + 1:i + 1 + n].decode("utf-8", "ignore"))
                    i += 1 + n
                rec["value"] = txt
            records.append(rec)
            pos += rdlen
    except (struct.error, IndexError):
        pass
    return records


SERVICES = {  # what a Bonjour service type means, in plain words
    "_airplay": "AirPlay (screen or music casting)", "_raop": "AirPlay audio", "_googlecast": "Chromecast casting",
    "_spotify-connect": "Spotify Connect", "_ipp": "Printer", "_ipps": "Printer (secure)", "_printer": "Printer",
    "_pdl-datastream": "Printer", "_scanner": "Scanner", "_uscan": "Scanner", "_smb": "Windows file sharing",
    "_afpovertcp": "Mac file sharing", "_ssh": "Remote login (SSH)", "_sftp-ssh": "File transfer (SFTP)",
    "_rfb": "Screen sharing", "_http": "Web page", "_https": "Secure web page", "_homekit": "Apple Home",
    "_hap": "Apple Home accessory", "_companion-link": "Apple device link", "_device-info": "Device info",
    "_sonos": "Sonos speaker", "_hue": "Philips Hue", "_matter": "Matter smart home", "_matterc": "Matter smart home",
    "_amzn-wplay": "Amazon Fire TV", "_nvstream": "Game streaming", "_daap": "Music sharing", "_touch-able": "Apple TV remote",
    "_workstation": "Computer", "_adisk": "Time Machine backup disk", "_meshcop": "Thread smart home",
}


def mdns(ip: str, timeout: float = 1.0) -> Dict:
    """Asks a device for its Bonjour name and the services it offers."""
    out: Dict = {}
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    for r in _mdns_ask(ip, rev, 12, timeout):
        if r["type"] == 12 and r.get("value", "").endswith(".local"):
            out["name"] = r["value"][:-6]
            break
    types = []
    for r in _mdns_ask(ip, "_services._dns-sd._udp.local", 12, timeout):
        if r["type"] == 12 and r.get("value"):
            t = r["value"].split(".")[0]
            if t not in types:
                types.append(t)
    if types:
        out["services"] = types
    if "_device-info" in types or any(t in types for t in ("_airplay", "_companion-link", "_raop")):
        model = _apple_model(ip, [t for t in ("_device-info", "_companion-link", "_airplay", "_raop") if t in types] or ["_device-info"], timeout)
        if model:
            out["model_code"] = model
    return out


def _model_in(records: List[Dict]) -> str:
    """Apple's model code (like iMac21,1 or AudioAccessory5,1) from any TXT record."""
    for r in records:
        for kv in r.get("value") or [] if r["type"] == 16 else []:
            key, _, val = kv.partition("=")
            if key.lower() in ("model", "am", "rpmd") and val:
                return val
    return ""


def _apple_model(ip: str, types: List[str], timeout: float) -> str:
    """Apple devices put their model in the details of the services they offer."""
    for t in types:
        answers = _mdns_ask(ip, f"{t}._tcp.local", 12, timeout)
        found = _model_in(answers)
        for r in answers:
            if found:
                break
            if r["type"] == 12 and r.get("value", "").endswith(f"{t}._tcp.local"):
                found = _model_in(_mdns_ask(ip, r["value"], 16, timeout))
        if found:
            return found
    return ""


def apple_kind(model: str) -> str:
    """What an Apple model code means: iMac21,1 is a Mac, AudioAccessory5,1 a HomePod."""
    m = (model or "").lower()
    if re.match(r"(imac|macbook|macmini|macpro|mac\d)", m):
        return "Mac"
    if m.startswith("audioaccessory"):
        return "Speaker"
    if m.startswith("appletv"):
        return "TV or media player"
    if m.startswith(("iphone", "ipad", "ipod")):
        return "Phone or tablet"
    return ""


def service_names(types: List[str]) -> List[str]:
    names = []
    for t in types:
        n = SERVICES.get(t)
        if n and n not in names:
            names.append(n)
    return names


def lan_session():
    """Web requests to devices on the local network go direct, never through a proxy."""
    import requests
    session = requests.Session()
    session.trust_env = False
    return session


# ------------------------------------------------------------- UPnP (SSDP) ---
def ssdp_all(timeout: float = 3.0) -> Dict[str, Dict[str, str]]:
    """Asks every UPnP device on the network to say hello. IP -> where its description is."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
           "ST: ssdp:all\r\n\r\n").encode()
    found: Dict[str, Dict[str, str]] = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, struct.pack("b", 2))
    s.settimeout(0.5)
    try:
        s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            text = data.decode(errors="ignore")
            loc = re.search(r"(?im)^location:\s*(\S+)", text)
            server = re.search(r"(?im)^server:\s*(.+)$", text)
            entry = found.setdefault(addr[0], {"location": "", "server": ""})
            if loc and not entry["location"] and urlparse(loc.group(1)).hostname == addr[0]:
                entry["location"] = loc.group(1)
            if server and not entry["server"]:
                entry["server"] = server.group(1).strip()
    except OSError:
        pass
    finally:
        s.close()
    return found


def upnp_description(location: str) -> Dict[str, str]:
    """Reads the device's own description page (name, maker, model)."""
    try:
        xml = lan_session().get(location, timeout=3).text[:200000]
    except Exception:  # noqa: BLE001
        return {}
    out = {}
    for tag, key in (("friendlyName", "name"), ("manufacturer", "maker"), ("modelName", "model"),
                     ("modelNumber", "model_number"), ("modelDescription", "description"), ("deviceType", "device_type")):
        m = re.search(f"<{tag}>([^<]{{1,120}})</{tag}>", xml)
        if m:
            out[key] = m.group(1).strip()
    if out.get("device_type"):
        out["device_type"] = out["device_type"].split(":")[-2] if out["device_type"].count(":") >= 2 else out["device_type"]
    return out


# ------------------------------------------------------- what's on its ports ---
def _clean(text: str, limit: int = 90) -> str:
    text = re.sub(r"[^\x20-\x7E]", " ", text)
    return re.sub(r"\s+", " ", text).strip()[:limit]


def greeting(ip: str, port: int, timeout: float = 1.5) -> str:
    """Some services (SSH, FTP, email) say who they are as soon as you connect. Just listen."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            return _clean(s.recv(256).decode("latin-1"))
    except OSError:
        return ""


def _cert(ip: str, port: int, timeout: float) -> Dict[str, str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw, ctx.wrap_socket(raw) as s:
            der = s.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError, ValueError):
        return {}
    if not der:
        return {}
    try:  # Python can decode a certificate from a file; that's the only stdlib way.
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        info = ssl._ssl._test_decode_cert(f.name)  # noqa: SLF001
    except Exception:  # noqa: BLE001
        return {}
    finally:
        try:
            import os
            os.unlink(f.name)
        except Exception:  # noqa: BLE001
            pass
    flat = lambda part: {k: v for rdn in info.get(part, ()) for k, v in rdn}  # noqa: E731
    subj, iss = flat("subject"), flat("issuer")
    return {"cert_name": subj.get("commonName", ""), "cert_by": iss.get("organizationName") or iss.get("commonName", ""),
            "cert_until": info.get("notAfter", ""), "self_signed": subj == iss}


def web(ip: str, port: int, secure: bool, timeout: float = 2.5) -> Dict[str, str]:
    """Opens the device's home page the way a browser would, and notes its title and server."""
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    url = f"{'https' if secure else 'http'}://{ip}:{port}/"
    out: Dict[str, str] = {}
    try:
        r = lan_session().get(url, timeout=timeout, verify=False, allow_redirects=True, stream=True,
                         headers={"User-Agent": "Mozilla/5.0 (security audit)"})
        body = r.raw.read(65536, decode_content=True).decode(r.encoding or "utf-8", "ignore")
        r.close()
        out["server"] = _clean(r.headers.get("Server", ""), 60)
        m = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
        if m:
            out["title"] = _clean(m.group(1), 70)
        out["status"] = str(r.status_code)
        if r.status_code in (401, 407) or re.search(r'(?i)type=["\']?password', body):
            out["login"] = "yes"
    except Exception:  # noqa: BLE001
        pass
    if secure:
        out.update(_cert(ip, port, timeout))
    return out


WEB = {80: False, 8000: False, 8008: False, 8080: False, 8888: False, 5000: False, 7000: False,
       443: True, 8443: True, 5001: True}
TALKERS = (21, 22, 23, 25, 110, 143, 1883)


def service_detail(ip: str, port: int) -> Dict[str, str]:
    if port in WEB:
        return web(ip, port, WEB[port])
    if port in TALKERS:
        g = greeting(ip, port)
        return {"greeting": g} if g else {}
    return {}


# ------------------------------------------------------------- name server ---
def dns_version(ip: str, timeout: float = 1.0) -> str:
    """Asks a name server which software it runs (the standard "version.bind" question).

    Routers often answer with something like "dnsmasq-2.80". Many refuse, which is fine."""
    packet = struct.pack(">HHHHHH", 0x5341, 0x0100, 1, 0, 0, 0) + _qname("version.bind") + struct.pack(">HH", 16, 3)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(packet, (ip, 53))
        data, _ = s.recvfrom(2048)
    except OSError:
        return ""
    finally:
        s.close()
    try:
        an = struct.unpack(">H", data[6:8])[0]
        pos = 12
        _, pos = _read_name(data, pos)
        pos += 4
        for _ in range(an):
            _, pos = _read_name(data, pos)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            if rtype == 16 and rdlen:
                n = data[pos]
                return data[pos + 1:pos + 1 + n].decode("utf-8", "ignore").strip()[:80]
            pos += rdlen
    except (struct.error, IndexError):
        pass
    return ""


# ------------------------------------------------------------- likely system ---
def system_from_ttl(ttl: Optional[int]) -> str:
    if not ttl:
        return ""
    if ttl <= 64:
        return "Linux, Mac, phone or smart device"
    if ttl <= 128:
        return "Windows"
    return "Network equipment (router, switch or printer)"
