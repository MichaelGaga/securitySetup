"""Finds the devices on the network this PC is connected to, what they are, and which
common services they answer on.

How: ping every address in the local range, read the PC's address table (ARP) for
hardware addresses, look up names, and knock on a list of ports. A knock just opens
and closes a connection. Then each device is asked the everyday questions devices ask
each other (its name, its maker, its services, its home page): see identify.py.
Nothing logs in or changes anything.
"""

import ipaddress
import re
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional

from ..ps import IS_WINDOWS, as_list, run_cmd, run_ps
from . import identify

# Ports worth knowing about on a small-office network, and what each one is.
PORTS = {
    21: "FTP file transfer", 22: "SSH remote login", 23: "Telnet remote login", 25: "Email server",
    53: "Name lookups (DNS)", 80: "Web page", 110: "Email (POP3)", 135: "Windows remote services",
    139: "Windows file sharing (old)", 143: "Email (IMAP)", 443: "Secure web page", 445: "Windows file sharing",
    515: "Printer", 548: "Mac file sharing", 554: "Camera video stream", 631: "Printer", 1883: "Smart home messages (MQTT)",
    1900: "UPnP", 3389: "Remote desktop", 5000: "Web page (alt)", 5001: "Secure web page (alt)",
    5357: "Windows device discovery", 5900: "VNC screen sharing", 7000: "AirPlay", 8000: "Web page (alt)",
    8008: "Chromecast", 8009: "Chromecast", 8080: "Web page (alt)", 8443: "Secure web page (alt)",
    8888: "Web page (alt)", 9100: "Printer", 32400: "Plex media server", 49152: "UPnP device", 62078: "iPhone or iPad sync",
}
MAX_HOSTS = 1024


def network_range(ip: str, prefix: int) -> Optional[ipaddress.IPv4Network]:
    try:
        net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    except ValueError:
        return None
    if net.num_addresses > MAX_HOSTS:  # too big to sweep: just look at our own /24
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
    return net


def ping(ip: str) -> Optional[Dict[str, float]]:
    """None if no answer, else the answer's TTL (hints at the system) and reply time in ms."""
    if IS_WINDOWS:
        out = run_cmd(["ping", "-n", "1", "-w", "500", ip], timeout=4)
    else:
        out = run_cmd(["ping", "-c", "1", "-W", "1", ip], timeout=4)
    ttl = re.search(r"(?i)ttl=(\d+)", out)
    if not ttl:
        return None
    ms = re.search(r"(?i)time[=<]\s*([\d.]+)", out)
    return {"ttl": int(ttl.group(1)), "ms": float(ms.group(1)) if ms else 0.0}


def knock(ip: str, port: int, timeout: float = 0.6) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def name_of(ip: str) -> str:
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""
    return name.split(".")[0] if not re.match(r"^\d+\.\d+\.\d+\.\d+$", name) else ""


def neighbours() -> Dict[str, str]:
    """IP -> hardware address, from the PC's own address table."""
    found: Dict[str, str] = {}
    if IS_WINDOWS:
        rows = run_ps("@(Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -ne 'Unreachable' -and "
                      "$_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and $_.LinkLayerAddress -ne 'FF-FF-FF-FF-FF-FF' } | "
                      "ForEach-Object { @{ ip = $_.IPAddress; mac = $_.LinkLayerAddress } }) | ConvertTo-Json -Compress", timeout=30)
        for r in as_list(rows):
            if isinstance(r, dict) and r.get("ip"):
                found[r["ip"]] = (r.get("mac") or "").replace("-", ":").upper()
    else:
        for line in run_cmd(["ip", "neigh"]).splitlines():
            m = re.match(r"(\d+\.\d+\.\d+\.\d+) .* lladdr ([0-9a-f:]+)", line)
            if m:
                found[m.group(1)] = m.group(2).upper()
    return found


def guess_kind(ports: List[int], name: str, is_router: bool, clues: str = "", private_mac: bool = False) -> str:
    """Best guess at what a device is, from its name, maker, services and open ports."""
    n = f"{name} {clues}".lower()
    has = lambda *words: any(re.search(rf"\b{re.escape(w)}\b", n) if len(w) <= 3 else w in n for w in words)  # noqa: E731
    if is_router or has("internetgatewaydevice"):
        return "Router"
    apple = identify.apple_kind(next((w for w in n.split() if re.match(r"(imac|macbook|macmini|macpro|mac\d|audioaccessory|appletv)", w)), ""))
    if apple:
        return apple
    # Macs offer AirPlay audio too, so check for a computer before calling it a speaker.
    if 548 in ports or has("macbook", "imac", "mac mini", "mac pro", "mac studio", "mac-", "_afpovertcp") or (
            has("_raop", "_airplay", "_companion-link") and has("_rfb", "_smb", "_ssh", "_sftp-ssh", "_workstation")):
        return "Mac"
    if has("nintendo", "playstation", "xbox", "sony interactive"):
        return "Games console"
    if 62078 in ports or has("iphone", "ipad", "android", "galaxy", "pixel", "phone", "oneplus", "xiaomi", "oppo"):
        return "Phone or tablet"
    if 9100 in ports or 631 in ports or 515 in ports or has("printer", "epson", "brother", "canon", "laserjet",
                                                             "officejet", "kyocera", "ricoh", "lexmark", "xerox", "_ipp"):
        return "Printer"
    if 554 in ports or has("camera", "cam ", "nvr", "dvr", "hikvision", "dahua", "reolink", "axis comm", "ezviz", "wyze", "arlo", "ring "):
        return "Camera"
    if has("synology", "qnap", "nas", "western digital", "_adisk", "netgear readynas", "drobo") or 32400 in ports:
        return "Network storage"
    if has("sonos", "speaker", "_raop", "_spotify", "bose", "echo", "homepod", "google home", "nest audio", "nest mini"):
        return "Speaker"
    if has("tv", "chromecast", "_googlecast", "roku", "fire tv", "_amzn", "apple tv", "mediarenderer", "bravia",
           "webos", "tizen", "hisense", "tcl", "shield") or 8008 in ports or 8009 in ports:
        return "TV or media player"
    if has("ubiquiti", "unifi", "access point", "switch", "mikrotik", "aruba", "ruckus", "meraki", "extender", "mesh",
           "eero", "deco", "orbi", "velop"):
        return "Network equipment"
    if has("_companion-link"):
        return "Mac"
    if 3389 in ports or 445 in ports or 139 in ports or 135 in ports or 5357 in ports or has("desktop-", "laptop-", "_smb"):
        return "Windows PC"
    if has("raspberry"):
        return "Small computer (Raspberry Pi)"
    if has("hue", "tuya", "shelly", "espressif", "tp-link", "kasa", "lifx", "nanoleaf", "nest", "ecobee", "smart",
           "_hap", "_homekit", "_matter", "_hue", "amazon", "google") or 1883 in ports:
        return "Smart device"
    if private_mac:
        return "Phone, tablet or laptop"
    if 22 in ports or 80 in ports or 443 in ports or 8080 in ports:
        return "Smart device"
    return "Unknown device"


def upnp_gateway(timeout: float = 2.5) -> Optional[Dict[str, str]]:
    """Asks the network who offers UPnP (auto port opening). Routers that answer have it on."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
           "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, struct.pack("b", 2))
    s.settimeout(timeout)
    try:
        s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            data, addr = s.recvfrom(4096)
            text = data.decode(errors="ignore")
            loc = re.search(r"(?im)^location:\s*(\S+)", text)
            server = re.search(r"(?im)^server:\s*(.+)$", text)
            return {"ip": addr[0], "location": loc.group(1) if loc else "", "server": server.group(1).strip() if server else ""}
    except OSError:
        return None
    finally:
        s.close()
    return None


def upnp_port_maps(location: str, limit: int = 40) -> List[Dict[str, str]]:
    """Reads the router's list of ports it has opened to the internet (read-only UPnP query)."""
    from urllib.parse import urljoin
    session = identify.lan_session()
    try:
        desc = session.get(location, timeout=4).text
    except Exception:  # noqa: BLE001
        return []
    m = re.search(r"<serviceType>(urn:schemas-upnp-org:service:WAN(?:IP|PPP)Connection:\d)</serviceType>.*?<controlURL>([^<]+)</controlURL>", desc, re.S)
    if not m:
        return []
    service, control = m.group(1), urljoin(location, m.group(2).strip())
    maps = []
    for i in range(limit):
        body = (f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                f's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                f'<u:GetGenericPortMappingEntry xmlns:u="{service}"><NewPortMappingIndex>{i}</NewPortMappingIndex>'
                f'</u:GetGenericPortMappingEntry></s:Body></s:Envelope>')
        try:
            r = session.post(control, data=body, timeout=3, headers={
                "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{service}#GetGenericPortMappingEntry"'})
        except Exception:  # noqa: BLE001
            break
        if r.status_code != 200:
            break
        get = lambda tag: (re.search(f"<{tag}>([^<]*)</{tag}>", r.text) or [None, ""])[1]  # noqa: E731
        maps.append({"external_port": get("NewExternalPort"), "protocol": get("NewProtocol"),
                     "internal_client": get("NewInternalClient"), "internal_port": get("NewInternalPort"),
                     "description": get("NewPortMappingDescription"), "enabled": get("NewEnabled")})
    return maps


def scan(ip: str, prefix: int, gateway: Optional[str], my_mac: str = "",
         progress: Callable[[str, float], None] = lambda *_: None) -> Dict:
    net = network_range(ip, prefix)
    if not net:
        return {"devices": [], "range": ""}
    hosts = [str(h) for h in net.hosts()]
    progress(f"Looking for devices on {net}", 0.0)
    pings: Dict[str, Dict[str, float]] = {}
    with ThreadPoolExecutor(max_workers=64) as pool:
        for n, (h, answer) in enumerate(zip(hosts, pool.map(ping, hosts))):
            if answer:
                pings[h] = answer
            if n % 16 == 0:
                progress(f"Looking for devices on {net}", n / max(1, len(hosts)) * 0.45)
    alive = set(pings)
    macs = neighbours()
    # Some networks (cloud and some mesh systems) answer for every address with one shared
    # hardware address. Those entries aren't real devices unless they also answered a ping.
    counts: Dict[str, int] = {}
    for m in macs.values():
        counts[m] = counts.get(m, 0) + 1
    in_range = set(hosts)
    alive |= {h for h, m in macs.items() if h in in_range and counts[m] <= 3}
    alive.add(ip)
    if gateway:
        alive.add(gateway)
    found = sorted(alive, key=lambda a: tuple(int(x) for x in a.split(".")))

    progress(f"Asking {len(found)} devices what they are", 0.45)
    ssdp = identify.ssdp_all()
    pairs = [(h, p) for h in found if h != ip for p in PORTS]
    open_ports: Dict[str, List[int]] = {h: [] for h in found}
    with ThreadPoolExecutor(max_workers=128) as pool:
        for (h, p), ok in zip(pairs, pool.map(lambda hp: knock(*hp), pairs)):
            if ok:
                open_ports[h].append(p)
    progress(f"Asking {len(found)} devices what they are", 0.6)

    def look(h):
        info = {"rdns": name_of(h)}
        if h == ip:
            return h, info
        info["netbios"] = identify.netbios(h)
        info["mdns"] = identify.mdns(h)
        if h in ssdp:
            info["upnp"] = {"server": ssdp[h].get("server", "")}
            if ssdp[h].get("location"):
                info["upnp"].update(identify.upnp_description(ssdp[h]["location"]))
        info["services"] = {str(p): d for p in open_ports[h] for d in [identify.service_detail(h, p)] if d}
        if 53 in open_ports[h]:
            info["dns_version"] = identify.dns_version(h)
        return h, info

    devices = []
    with ThreadPoolExecutor(max_workers=24) as pool:
        for n, (h, info) in enumerate(pool.map(look, found)):
            mac = my_mac if h == ip else macs.get(h, "")
            nb, md, up = info.get("netbios") or {}, info.get("mdns") or {}, info.get("upnp") or {}
            vendor = identify.maker(mac)
            name = md.get("name") or up.get("name") or nb.get("name") or info["rdns"]
            clues = " ".join([vendor, up.get("maker", ""), up.get("model", ""), up.get("device_type", ""),
                              up.get("description", ""), md.get("model_code", ""), " ".join(md.get("services") or []),
                              " ".join(v.get("title", "") + " " + v.get("server", "") for v in info.get("services", {}).values())])
            ports = sorted(open_ports[h])
            devices.append({
                "ip": h, "mac": mac, "name": name, "ports": ports, "this_pc": h == ip, "router": h == gateway,
                "kind": "This PC" if h == ip else guess_kind(ports, name, h == gateway, clues, identify.is_private_mac(mac)),
                "vendor": vendor, "private_mac": identify.is_private_mac(mac), "ping": pings.get(h),
                "rdns": info["rdns"], "netbios": nb, "mdns": md, "upnp": up, "services": info.get("services", {}),
                "dns_version": info.get("dns_version", ""),
            })
            progress(f"Asking {len(found)} devices what they are", 0.6 + 0.35 * (n + 1) / max(1, len(found)))
    return {"devices": devices, "range": str(net)}
