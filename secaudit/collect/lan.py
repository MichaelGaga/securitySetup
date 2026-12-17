"""Finds the devices on the network this PC is connected to, and which common
services they answer on.

How: ping every address in the local range, read the PC's address table (ARP) for
hardware addresses, look up names, and knock on a short list of ports. A knock just
opens and closes a connection: nothing logs in or sends data.
"""

import ipaddress
import re
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional

from ..ps import IS_WINDOWS, as_list, run_cmd, run_ps

# Ports worth knowing about on a small-office network, and what each one is.
PORTS = {
    21: "FTP file transfer", 22: "SSH remote login", 23: "Telnet remote login", 80: "Web page",
    139: "Windows file sharing (old)", 443: "Secure web page", 445: "Windows file sharing",
    515: "Printer", 548: "Mac file sharing", 554: "Camera video stream", 631: "Printer",
    1900: "UPnP", 3389: "Remote desktop", 5900: "VNC screen sharing", 8080: "Web page (alt)",
    9100: "Printer", 62078: "iPhone or iPad sync",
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


def ping(ip: str) -> bool:
    if IS_WINDOWS:
        out = run_cmd(["ping", "-n", "1", "-w", "500", ip], timeout=4)
        return "TTL=" in out.upper()
    out = run_cmd(["ping", "-c", "1", "-W", "1", ip], timeout=4)
    return "ttl=" in out.lower()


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


def guess_kind(ports: List[int], name: str, is_router: bool) -> str:
    n = name.lower()
    if is_router:
        return "Router"
    if 62078 in ports or "iphone" in n or "ipad" in n:
        return "Phone or tablet"
    if any(k in n for k in ("android", "galaxy", "pixel", "phone")):
        return "Phone or tablet"
    if 9100 in ports or 631 in ports or 515 in ports or any(k in n for k in ("printer", "epson", "brother", "hp", "canon")):
        return "Printer"
    if 554 in ports or any(k in n for k in ("cam", "nvr", "dvr", "hikvision", "dahua")):
        return "Camera"
    if 548 in ports or "mac" in n:
        return "Mac"
    if 3389 in ports or 445 in ports or 139 in ports:
        return "Windows PC"
    if any(k in n for k in ("tv", "chromecast", "roku", "sonos", "echo", "nest", "hue")):
        return "Smart device"
    if 22 in ports or 80 in ports or 443 in ports:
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
    import requests
    from urllib.parse import urljoin
    try:
        desc = requests.get(location, timeout=4).text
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
            r = requests.post(control, data=body, timeout=3, headers={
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
    alive = set()
    with ThreadPoolExecutor(max_workers=64) as pool:
        for n, (h, ok) in enumerate(zip(hosts, pool.map(ping, hosts))):
            if ok:
                alive.add(h)
            if n % 16 == 0:
                progress(f"Looking for devices on {net}", n / max(1, len(hosts)) * 0.6)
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
    progress(f"Checking {len(found)} devices", 0.6)

    def look(h):
        open_ports = [p for p in PORTS if knock(h, p)]
        return h, open_ports, name_of(h)

    devices = []
    with ThreadPoolExecutor(max_workers=24) as pool:
        for n, (h, open_ports, name) in enumerate(pool.map(look, found)):
            devices.append({"ip": h, "mac": my_mac if h == ip else macs.get(h, ""), "name": name,
                            "ports": open_ports, "this_pc": h == ip, "router": h == gateway,
                            "kind": "This PC" if h == ip else guess_kind(open_ports, name, h == gateway)})
            progress(f"Checking {len(found)} devices", 0.6 + 0.35 * (n + 1) / max(1, len(found)))
    return {"devices": devices, "range": str(net)}
