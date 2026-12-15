"""Ask devices what they are. mDNS, SSDP/UPnP, NetBIOS and an HTTP title peek, all stdlib, all with short timeouts.

Everything a device answers is untrusted text from the LAN: parsers cap lengths, strip control characters and never
raise. Packet building/parsing functions are pure so they can be unit-tested without a network."""
import http.client
import re
import socket
import ssl
import struct
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlparse


def clean(text, limit=80):
    """Printable, single-line, length-capped version of a string a device sent us."""
    if text is None:
        return None
    text = "".join(ch for ch in str(text) if ch.isprintable()).strip()
    return text[:limit] or None


# ---------------------------------------------------------------------------------------------------------------
# DNS wire format (mDNS)
# ---------------------------------------------------------------------------------------------------------------
def dns_query(name, qtype=12, qid=0):
    """A one-question DNS query packet (qtype 12 = PTR)."""
    labels = b"".join(bytes([len(p)]) + p.encode("idna" if not p.isascii() else "ascii") for p in name.strip(".").split("."))
    return struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(">HH", qtype, 1)


def _read_name(data, pos, depth=0):
    """Read a possibly-compressed DNS name. Returns (name, position after the name in the original stream)."""
    labels, jumped_end = [], None
    while True:
        if pos >= len(data) or depth > 20:
            raise ValueError("bad name")
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise ValueError("bad pointer")
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            if jumped_end is None:
                jumped_end = pos + 2
            pos, depth = ptr, depth + 1
            continue
        labels.append(data[pos + 1:pos + 1 + length].decode("utf-8", "replace"))
        pos += 1 + length
    return ".".join(labels), (jumped_end if jumped_end is not None else pos)


def parse_dns(data):
    """Return a list of (name, type, rdata) for every answer/authority/additional record. PTR rdata is a name string,
    A is a dotted quad, others are raw bytes. Malformed packets yield what was readable so far."""
    records = []
    try:
        _, _, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
        pos = 12
        for _ in range(qd):
            _, pos = _read_name(data, pos)
            pos += 4
        for _ in range(an + ns + ar):
            name, pos = _read_name(data, pos)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            rdata = data[pos:pos + rdlen]
            if rtype in (12, 5):  # PTR, CNAME
                value = _read_name(data, pos)[0]
            elif rtype == 1 and rdlen == 4:
                value = socket.inet_ntoa(rdata)
            elif rtype == 33 and rdlen >= 7:  # SRV: priority, weight, port, target
                value = _read_name(data, pos + 6)[0]
            else:
                value = rdata
            records.append((name, rtype, value))
            pos += rdlen
    except (struct.error, ValueError, IndexError):
        pass
    return records


MDNS_SERVICE_TYPES = ["_services._dns-sd._udp", "_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_hap._tcp", "_ipp._tcp",
                      "_printer._tcp", "_companion-link._tcp", "_spotify-connect._tcp", "_smb._tcp", "_workstation._tcp",
                      "_device-info._tcp", "_http._tcp", "_androidtvremote2._tcp", "_matter._tcp"]


def collect_mdns(records_by_ip, packets_from):
    """Fold parsed mDNS packets into {ip: {'services': set, 'instance': str|None, 'hostname': str|None}}.
    `packets_from` is an iterable of (source_ip, records). Pure, so it can be tested with synthetic packets."""
    for ip, records in packets_from:
        entry = records_by_ip.setdefault(ip, {"services": set(), "instance": None, "hostname": None})
        for name, rtype, value in records:
            lname = name.lower()
            if rtype == 12 and isinstance(value, str):
                if lname == "_services._dns-sd._udp.local" and value.lower().endswith(".local"):
                    entry["services"].add(clean(value[:-len(".local")], 40))
                elif lname.startswith("_") and lname.endswith(".local") and "._" in value:
                    entry["services"].add(clean(lname[:-len(".local")], 40))
                    entry["instance"] = entry["instance"] or clean(value.split("._")[0])
            elif rtype == 33 and isinstance(value, str) and value.lower().endswith(".local"):
                entry["hostname"] = entry["hostname"] or clean(value[:-len(".local")])
            elif rtype == 1:
                entry["hostname"] = entry["hostname"] or (clean(name[:-len(".local")]) if lname.endswith(".local") else None)
    return records_by_ip


def mdns_discover(local_ip=None, wait=2.0):
    """One multicast mDNS question set for the whole LAN, sent from an ephemeral port so devices answer us by unicast
    (RFC 6762 §6.7). Returns {ip: {'services': [...], 'instance': str|None, 'hostname': str|None}}."""
    packets = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
        s.settimeout(0.2)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        if local_ip:
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            except OSError:
                pass
        try:
            for service in MDNS_SERVICE_TYPES:
                s.sendto(dns_query(service + ".local"), ("224.0.0.251", 5353))
        except OSError:
            return {}
        end = time.monotonic() + wait
        while time.monotonic() < end:
            try:
                data, addr = s.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            packets.append((addr[0], parse_dns(data)))
    out = collect_mdns({}, packets)
    return {ip: {**v, "services": sorted(x for x in v["services"] if x)[:12]} for ip, v in out.items()}


# ---------------------------------------------------------------------------------------------------------------
# NetBIOS node-status (Windows machines, Samba, some NAS)
# ---------------------------------------------------------------------------------------------------------------
NBSTAT_QUERY = (b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                b"\x20" + b"CK" + b"A" * 30 + b"\x00" + b"\x00\x21\x00\x01")


def parse_nbstat(data):
    """Workstation name from a NetBIOS node-status reply, or None."""
    try:
        pos = 12
        pos = data.index(b"\x00", pos) + 1  # end of the encoded name
        pos += 10                           # type, class, ttl, rdlength
        count = data[pos]
        pos += 1
        for _ in range(count):
            raw = data[pos:pos + 18]
            if len(raw) < 18:
                break
            name, suffix, flags = raw[:15].decode("ascii", "replace").strip(), raw[15], struct.unpack(">H", raw[16:18])[0]
            if suffix == 0x00 and not flags & 0x8000 and name:
                return clean(name, 15)
            pos += 18
    except (ValueError, IndexError, struct.error):
        pass
    return None


def netbios_name(ip, timeout=0.8):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(NBSTAT_QUERY, (ip, 137))
            data, addr = s.recvfrom(1024)
        except OSError:
            return None
    return parse_nbstat(data) if addr[0] == ip else None


# ---------------------------------------------------------------------------------------------------------------
# SSDP / UPnP
# ---------------------------------------------------------------------------------------------------------------
def parse_ssdp_response(text):
    headers = {}
    for line in text.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def ssdp_discover(local_ip=None, wait=2.2):
    """One multicast M-SEARCH for the whole LAN. Returns {ip: {'server', 'location', 'st'}}."""
    found = {}
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
        s.settimeout(0.2)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        if local_ip:
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            except OSError:
                pass
        try:
            for _ in range(2):
                s.sendto(msg, ("239.255.255.250", 1900))
        except OSError:
            return found
        end = time.monotonic() + wait
        while time.monotonic() < end:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            h = parse_ssdp_response(data.decode("utf-8", "replace"))
            entry = found.setdefault(addr[0], {"server": None, "location": None, "st": set()})
            entry["server"] = entry["server"] or clean(h.get("server"), 100)
            entry["location"] = entry["location"] or h.get("location")
            if h.get("st"):
                entry["st"].add(clean(h["st"], 100))
    return found


def fetch_upnp_description(location, ip, timeout=1.0, max_bytes=65536):
    """friendlyName / manufacturer / modelName from a UPnP description. Only fetched from the device's own address
    (the URL is chosen by the device, so a foreign host there could point us at anything)."""
    try:
        u = urlparse(location)
        if u.scheme != "http" or u.hostname != ip:
            return {}
        conn = http.client.HTTPConnection(ip, u.port or 80, timeout=timeout)
        conn.request("GET", u.path or "/" + (("?" + u.query) if u.query else ""), headers={"User-Agent": "network-scanner"})
        body = conn.getresponse().read(max_bytes)
        conn.close()
        root = ET.fromstring(body)  # size-capped above; stdlib ElementTree does not fetch external entities
    except Exception:
        return {}
    def text(tag):
        el = next((e for e in root.iter() if e.tag.split("}")[-1] == tag), None)
        return clean(el.text) if el is not None and el.text else None
    return {k: v for k, v in {"friendly_name": text("friendlyName"), "manufacturer": text("manufacturer"),
                              "model": text("modelName"), "device_type": text("deviceType")}.items() if v}


# ---------------------------------------------------------------------------------------------------------------
# HTTP title
# ---------------------------------------------------------------------------------------------------------------
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_insecure = ssl.create_default_context()
_insecure.check_hostname = False
_insecure.verify_mode = ssl.CERT_NONE  # we only read a page title from a LAN device; there is no secret to protect


def http_probe(ip, port, timeout=1.2):
    """{'title', 'server'} from GET / on the device, or {}."""
    try:
        if port in (443, 8443):
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=_insecure)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/", headers={"User-Agent": "network-scanner", "Accept": "text/html"})
        resp = conn.getresponse()
        body = resp.read(16384).decode("utf-8", "replace")
        server = clean(resp.getheader("Server"), 60)
        conn.close()
    except Exception:
        return {}
    m = _TITLE.search(body)
    title = clean(re.sub(r"\s+", " ", m.group(1))) if m else None
    return {k: v for k, v in {"title": title, "server": server}.items() if v}
