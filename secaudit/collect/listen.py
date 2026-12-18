"""Listens to what devices announce to the whole network. Sends nothing.

Devices keep calling out to everyone on the network: "I'm a printer", "who is
SERVER01?", "here's my web page". Listening for a minute finds devices the normal
scan missed, and catches PCs that still ask everyone for names (LLMNR and NetBIOS),
which an attacker on the same network can answer to collect their sign-in details.

Two ways to listen, both read-only:
- Ordinary sockets on each announcement's port. Works without admin rights.
- On Windows with admin rights, a raw socket that sees every packet arriving at this PC,
  which also hears ports Windows keeps for itself (it can't change anything either).
"""

import select
import socket
import struct
import sys
import time
from typing import Dict, List, Optional

from .identify import _read_name

# port -> (what it is, multicast group or "" for broadcast)
CHANNELS = {
    5355: ("LLMNR", "224.0.0.252"),
    5353: ("mDNS", "224.0.0.251"),
    1900: ("SSDP", "239.255.255.250"),
    3702: ("WSD", "239.255.255.250"),
    137: ("NBNS", ""),
}


def _dns_names(data: bytes):
    """(is_answer, question names, answer records) from a DNS-style packet."""
    flags, qd, an, ns, ar = struct.unpack(">HHHHH", data[2:12])
    pos, questions, records = 12, [], []
    for _ in range(qd):
        name, pos = _read_name(data, pos)
        questions.append(name)
        pos += 4
    for _ in range(an + ns + ar):
        name, pos = _read_name(data, pos)
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
        pos += 10
        value = _read_name(data, pos)[0] if rtype in (12, 33) else ""
        if rtype == 33:  # SRV: the target name sits after priority, weight and port
            value = _read_name(data, pos + 6)[0]
        records.append((name, rtype, value))
        pos += rdlen
    return bool(flags & 0x8000), questions, records


def _netbios_name(data: bytes, pos: int) -> str:
    if data[pos] != 32:
        return ""
    enc = data[pos + 1:pos + 33]
    raw = bytes(((enc[i] - 65) << 4) | (enc[i + 1] - 65) for i in range(0, 32, 2))
    return raw[:15].decode("ascii", "ignore").strip()


def _header(text: str, name: str) -> str:
    for line in text.split("\r\n"):
        if line.lower().startswith(name.lower() + ":"):
            return line.split(":", 1)[1].strip()
    return ""


def parse(port: int, data: bytes) -> Dict[str, List[str]]:
    """What one announcement says, sorted into kinds. Unreadable packets give nothing."""
    out: Dict[str, List[str]] = {}
    add = lambda k, v: v and v not in out.setdefault(k, []) and out[k].append(v)  # noqa: E731
    try:
        if port == 5355:
            is_answer, questions, _ = _dns_names(data)
            if not is_answer:
                for q in questions:
                    add("llmnr", q)
        elif port == 137:
            flags = struct.unpack(">H", data[2:4])[0]
            opcode = (flags >> 11) & 0xF
            if not flags & 0x8000:
                name = _netbios_name(data, 12)
                if opcode == 0:
                    add("nbns", name)          # asks everyone for a name
                elif opcode in (5, 8):
                    add("nbns_names", name)    # tells everyone its own name
        elif port == 5353:
            is_answer, questions, records = _dns_names(data)
            for name, rtype, value in records:
                if rtype == 1 and name.endswith(".local"):
                    add("mdns_name", name[:-6])
                if rtype == 12 and name == "_services._dns-sd._udp.local":
                    add("mdns_services", value.split(".")[0])
                elif rtype in (12, 33) and (name.endswith("._tcp.local") or name.endswith("._udp.local")):
                    add("mdns_services", name.split(".")[-3])
        elif port == 1900:
            text = data.decode("utf-8", "ignore")
            if text.startswith("NOTIFY"):
                add("ssdp", _header(text, "SERVER"))
                add("ssdp_types", _header(text, "NT"))
            elif text.startswith("M-SEARCH"):
                add("ssdp_search", _header(text, "ST") or "devices")
        elif port == 3702:
            text = data.decode("utf-8", "ignore")
            for action in ("Hello", "Probe", "Bye"):
                if f"/discovery/{action}<" in text:
                    add("wsd", action)
            start = text.find("Types>")
            if start >= 0:
                add("wsd_types", text[start + 6:text.find("<", start)].strip()[:120])
    except (struct.error, IndexError, ValueError):
        pass
    return out


def _merge(heard: Dict, ip: str, bits: Dict[str, List[str]]) -> None:
    if not bits:
        return
    d = heard.setdefault(ip, {})
    for k, values in bits.items():
        have = d.setdefault(k, [])
        for v in values:
            if v not in have and len(have) < 20:
                have.append(v)


def _open_sockets(own_ip: str) -> Dict[socket.socket, int]:
    socks: Dict[socket.socket, int] = {}
    for port, (_, group) in CHANNELS.items():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            s.bind(("", port))
            if group:
                mreq = socket.inet_aton(group) + socket.inet_aton(own_ip or "0.0.0.0")
                s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            s.setblocking(False)
            socks[s] = port
        except OSError:
            s.close()
    return socks


def _open_raw(own_ip: str) -> Optional[socket.socket]:
    """Windows only, needs admin: sees every packet that arrives at this PC."""
    if sys.platform != "win32" or not own_ip:
        return None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        s.bind((own_ip, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        s.setblocking(False)
        return s
    except (OSError, AttributeError):
        return None


def listen(seconds: float, own_ip: str, include_self: bool = False, stop=None) -> Dict:
    """Listens for up to `seconds` (less if `stop` is set). Returns who said what."""
    own = {own_ip, "127.0.0.1"} if not include_self else set()
    raw = _open_raw(own_ip)
    socks = {} if raw else _open_sockets(own_ip)
    heard: Dict[str, Dict[str, List[str]]] = {}
    packets = 0
    end = time.time() + seconds
    try:
        while time.time() < end and (raw or socks) and not (stop and stop.is_set()):
            ready, _, _ = select.select([raw] if raw else list(socks), [], [], 0.5)
            for s in ready:
                try:
                    data, addr = s.recvfrom(65535)
                except OSError:
                    continue
                if raw:
                    if len(data) < 28 or data[9] != 17:  # UDP only
                        continue
                    hl = (data[0] & 0x0F) * 4
                    src = socket.inet_ntoa(data[12:16])
                    port = struct.unpack(">H", data[hl + 2:hl + 4])[0]
                    payload = data[hl + 8:]
                    if port not in CHANNELS:
                        continue
                else:
                    src, port, payload = addr[0], socks[s], data
                if src in own:
                    continue
                packets += 1
                _merge(heard, src, parse(port, payload))
    finally:
        if raw:
            try:
                raw.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
            raw.close()
        for s in socks:
            s.close()
    return {"seconds": round(seconds - max(0.0, end - time.time())), "how": "all packets" if raw else "announcement ports",
            "ports": sorted(CHANNELS) if raw else sorted(socks.values()), "packets": packets, "heard": heard}
