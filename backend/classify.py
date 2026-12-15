"""Turn raw signals about a host into a device type, OS guess and confidence, with the evidence that decided it.
Pure functions, no network: every input is a plain value, so this is easy to unit-test and to extend."""
import re

TYPES = ["Router", "Phone", "Computer", "TV / Streaming", "Smart speaker", "Printer", "Game console",
         "Smart home / IoT", "Server / NAS", "Network device"]

# (regex on lower-cased vendor, type, points)
VENDOR_HINTS = [
    (r"synology|qnap|western digital|buffalo", "Server / NAS", 70),
    (r"raspberry", "Server / NAS", 35),
    (r"espressif|tuya|shelly|sonoff|hangzhou|wiz|yeelight|philips lighting|signify|ring |wyze|ezviz|hikvision|dahua", "Smart home / IoT", 60),
    (r"roku|vizio|hisense|tcl|lg electronics|sharp|panasonic|bravia", "TV / Streaming", 45),
    (r"sonos|bose|harman|jbl", "Smart speaker", 55),
    (r"hewlett|hp inc|canon|epson|brother|xerox|lexmark|kyocera|ricoh|konica", "Printer", 45),
    (r"nintendo|sony interactive|valve", "Game console", 55),
    (r"amazon", "Smart speaker", 40),
    (r"google", "Smart speaker", 25),
    (r"tp-link|tplink|netgear|d-link|zyxel|ubiquiti|mikrotik|arcadyan|sagemcom|technicolor|asustek|linksys|tenda|huawei tech|jio|reliance|cisco|aruba|ruckus|netcore|belkin", "Network device", 35),
    (r"xiaomi|oppo|vivo|oneplus|realme|motorola|nothing|honor|zte|tecno|infinix|itel|lava|micromax|samsung", "Phone", 30),
    (r"intel|liteon|lite-on|realtek|dell|lenovo|acer|msi|azurewave|hon hai|foxconn|microsoft|giga-byte|gigabyte|asrock|killer|qualcomm|mediatek|ralink|broadcom|cloud network", "Computer", 30),
]

HOSTNAME_HINTS = [
    (r"iphone|ipad|ipod", "Phone", 70, "Hostname says iPhone/iPad"),
    (r"android|galaxy|pixel|redmi|poco|oneplus|oppo|vivo|realme|moto|sm-[a-z]\d", "Phone", 65, "Hostname looks like an Android phone"),
    (r"^[a-z]\d{4}[a-z]?(\.|$)", "Phone", 30, "Hostname looks like a phone model number"),
    (r"macbook|imac|mac-?mini|mac-?studio|desktop|laptop|notebook|workstation|^pc-|-pc(\.|$)|^win", "Computer", 65, "Hostname looks like a computer"),
    (r"bravia|roku|firetv|fire-tv|chromecast|appletv|apple-tv|android-tv|smarttv|\btv\b|-tv(\.|$)", "TV / Streaming", 65, "Hostname looks like a TV or streamer"),
    (r"echo|alexa|homepod|nest-?(mini|hub|audio)|sonos|google-home", "Smart speaker", 65, "Hostname looks like a smart speaker"),
    (r"printer|laserjet|officejet|deskjet|envy|epson|canon|brother|mfc-", "Printer", 60, "Hostname looks like a printer"),
    (r"router|gateway|modem|\bap\b|^ap-|fiber|jiofi|extender|repeater", "Router", 50, "Hostname looks like a router or access point"),
    (r"nas|synology|qnap|diskstation", "Server / NAS", 55, "Hostname looks like a NAS"),
    (r"playstation|ps4|ps5|xbox|switch|nintendo", "Game console", 65, "Hostname looks like a game console"),
]

# open port -> (type, points, label)
PORT_HINTS = {
    62078: ("Phone", 60, "iPhone sync port 62078 open"),
    9100: ("Printer", 55, "Print port 9100 open"),
    515: ("Printer", 55, "LPD print port 515 open"),
    631: ("Printer", 55, "IPP print port 631 open"),
    8008: ("TV / Streaming", 55, "Chromecast port 8008 open"),
    8009: ("TV / Streaming", 55, "Chromecast port 8009 open"),
    7000: ("TV / Streaming", 25, "AirPlay port 7000 open"),
    554: ("Smart home / IoT", 35, "RTSP video port 554 open (camera?)"),
    1883: ("Smart home / IoT", 40, "MQTT port 1883 open"),
    3389: ("Computer", 45, "Remote Desktop port 3389 open"),
    445: ("Computer", 20, "File sharing port 445 open"),
    139: ("Computer", 15, "NetBIOS port 139 open"),
    135: ("Computer", 15, "Windows RPC port 135 open"),
    548: ("Computer", 40, "Apple file sharing port 548 open"),
    5900: ("Computer", 25, "VNC port 5900 open"),
    5000: ("Server / NAS", 20, "Port 5000 open (NAS/UPnP web UI)"),
    5001: ("Server / NAS", 25, "Port 5001 open (NAS web UI)"),
    22: ("Server / NAS", 12, "SSH port 22 open"),
}

# mDNS service type fragment -> (type, points)
MDNS_HINTS = [
    ("_googlecast", "TV / Streaming", 60), ("_androidtvremote", "TV / Streaming", 60), ("_airplay", "TV / Streaming", 35),
    ("_raop", "Smart speaker", 30), ("_spotify-connect", "Smart speaker", 40),
    ("_ipp", "Printer", 70), ("_printer", "Printer", 70), ("_pdl-datastream", "Printer", 70), ("_scanner", "Printer", 40),
    ("_hap", "Smart home / IoT", 50), ("_homekit", "Smart home / IoT", 50), ("_matter", "Smart home / IoT", 50),
    ("_companion-link", "Phone", 35), ("_apple-mobdev", "Phone", 60), ("_rdlink", "Phone", 30),
    ("_workstation", "Computer", 30), ("_smb", "Computer", 20), ("_device-info", "Computer", 10),
    ("_nfs", "Server / NAS", 40), ("_afpovertcp", "Server / NAS", 35), ("_adisk", "Server / NAS", 55),
]

SSDP_HINTS = [
    (r"internetgatewaydevice|wanconnection|wandevice", "Router", 85, "UPnP says it is an internet gateway"),
    (r"mediarenderer|dial|roku|chromecast|smarttv|samsung.*tv|webos|bravia", "TV / Streaming", 55, "UPnP media renderer / TV"),
    (r"printer", "Printer", 60, "UPnP printer"),
    (r"sonos|echo|speaker", "Smart speaker", 55, "UPnP speaker"),
    (r"nas|diskstation|qnap", "Server / NAS", 55, "UPnP NAS"),
]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 135: "Windows RPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB file sharing", 515: "LPD printing", 548: "Apple file sharing",
    554: "RTSP video", 631: "IPP printing", 993: "IMAPS", 1883: "MQTT", 1900: "UPnP", 3306: "MySQL",
    3389: "Remote Desktop", 5000: "UPnP / NAS web", 5001: "NAS web (HTTPS)", 5353: "mDNS", 5900: "VNC", 7000: "AirPlay",
    8000: "HTTP (alt)", 8008: "Chromecast", 8009: "Chromecast", 8080: "HTTP (alt)", 8443: "HTTPS (alt)", 8883: "MQTT (TLS)",
    9100: "Raw printing", 49152: "UPnP", 62078: "iPhone sync",
}

SERVICE_NAMES.update({
    7: "Echo (legacy)", 9: "Discard (legacy)", 13: "Daytime (legacy)", 17: "Quote of the day (legacy)", 19: "Chargen (legacy)",
    20: "FTP data", 69: "TFTP", 79: "Finger", 88: "Kerberos", 111: "RPC portmapper", 123: "NTP time", 161: "SNMP", 389: "LDAP",
    465: "SMTPS", 514: "Syslog", 587: "Mail submission", 636: "LDAPS", 873: "rsync", 1080: "SOCKS proxy", 1194: "OpenVPN",
    1433: "SQL Server", 1521: "Oracle DB", 1723: "PPTP VPN", 2049: "NFS", 2375: "Docker API", 2376: "Docker API (TLS)",
    3000: "Web app", 3128: "Proxy", 3478: "STUN/TURN", 3689: "iTunes sharing", 5060: "SIP", 5222: "XMPP chat", 5432: "PostgreSQL",
    5555: "Android Debug Bridge", 5985: "Windows remote mgmt", 6379: "Redis", 6667: "IRC", 8888: "Web app", 9090: "Web app",
    9200: "Elasticsearch", 10000: "Webmin", 27017: "MongoDB", 32400: "Plex",
})

RISKY_PORTS = {
    23: "Telnet is unencrypted", 21: "FTP is unencrypted", 3389: "Remote Desktop exposed to the LAN",
    5900: "VNC exposed to the LAN", 445: "SMB file sharing exposed", 69: "TFTP has no login", 79: "Finger leaks user names",
    161: "SNMP often keeps default passwords", 2375: "Docker API without encryption gives full control", 5555: "Android debug port allows remote control",
    6379: "Redis often has no password", 27017: "MongoDB reachable from the whole LAN", 9200: "Elasticsearch reachable from the whole LAN",
    7: "Legacy test service, safe to switch off", 9: "Legacy test service, safe to switch off", 13: "Legacy test service, safe to switch off",
    17: "Legacy test service, safe to switch off", 19: "Legacy test service, safe to switch off",
}


def is_randomized_mac(mac):
    """Phones/tablets (and some laptops) use random 'private' Wi-Fi addresses: the locally-administered bit is set."""
    try:
        return bool(int(mac.replace("-", ":").split(":")[0], 16) & 0x02)
    except (ValueError, AttributeError, IndexError):
        return False


def os_from_ttl(ttl):
    if not ttl:
        return None
    if ttl <= 64:
        return "Linux / Android / iOS / macOS"
    if ttl <= 128:
        return "Windows"
    return "Network equipment"


def guess_os(sig, device_type):
    hostname = (sig.get("hostname") or "").lower()
    vendor = (sig.get("vendor") or "").lower()
    if sig.get("netbios_name") or 445 in sig.get("ports", []) and 135 in sig.get("ports", []):
        return "Windows"
    if re.search(r"iphone|ipad|ipod", hostname):
        return "iOS"
    if re.search(r"android|galaxy|pixel|redmi|poco|oneplus|oppo|vivo|realme", hostname):
        return "Android"
    if "apple" in vendor:
        return "iOS / macOS"
    if device_type == "Phone":
        return "Android / iOS"
    return os_from_ttl(sig.get("ttl")) or "Unknown"


def classify(sig):
    """sig keys (all optional): vendor, hostname, ttl, ports[list[int]], is_gateway, is_self, randomized_mac,
    mdns_services[list[str]], ssdp{server,friendly_name,model,manufacturer,device_type}, netbios_name, http_title.
    Returns {type, confidence ('high'|'medium'|'low'), score, evidence[list[str]], os}."""
    scores, why = {}, {}

    def add(kind, pts, reason):
        scores[kind] = scores.get(kind, 0) + pts
        why.setdefault(kind, []).append(reason)

    vendor = (sig.get("vendor") or "").lower()
    hostname = (sig.get("hostname") or "").lower()
    ports = sig.get("ports") or []

    if sig.get("is_gateway"):
        add("Router", 100, "It is this network's default gateway")

    for pattern, kind, pts in VENDOR_HINTS:
        if vendor and re.search(pattern, vendor):
            add(kind, pts, f"Vendor is {sig.get('vendor')}")
            break

    if "apple" in vendor:
        if 62078 in ports or sig.get("randomized_mac"):
            add("Phone", 25, "Apple device with a private Wi-Fi address" if sig.get("randomized_mac") else "Apple device")
        add("Computer", 20, "Apple device")

    for pattern, kind, pts, reason in HOSTNAME_HINTS:
        if hostname and re.search(pattern, hostname):
            add(kind, pts, reason)
            break

    for port in ports:
        hint = PORT_HINTS.get(port)
        if hint:
            add(hint[0], hint[1], hint[2])

    for service in sig.get("mdns_services") or []:
        for fragment, kind, pts in MDNS_HINTS:
            if fragment in service:
                add(kind, pts, f"Announces {service} over mDNS")
                break

    ssdp = sig.get("ssdp") or {}
    blob = " ".join(str(ssdp.get(k, "")) for k in ("server", "friendly_name", "model", "manufacturer", "device_type")).lower()
    if blob.strip():
        for pattern, kind, pts, reason in SSDP_HINTS:
            if re.search(pattern, blob):
                add(kind, pts, reason)
                break

    title = (sig.get("http_title") or "").lower()
    if title and re.search(r"router|gateway|modem|wi-?fi|fiber|broadband|access point|admin", title):
        add("Router", 30, f"Web page titled '{sig.get('http_title')}'")
    if title and re.search(r"printer|laserjet|officejet", title):
        add("Printer", 40, f"Web page titled '{sig.get('http_title')}'")

    if sig.get("netbios_name"):
        add("Computer", 40, "Answers Windows (NetBIOS) name queries")

    if sig.get("randomized_mac"):
        add("Phone", 20, "Uses a private (randomized) Wi-Fi address, typical of phones and tablets")
    ttl = sig.get("ttl") or 0
    if 0 < ttl <= 64 and not ports and sig.get("randomized_mac"):
        add("Phone", 10, "Linux-family TTL and no open ports")
    elif 64 < ttl <= 128:
        add("Computer", 15, "Windows-style TTL (128)")
    elif ttl > 128:
        add("Network device", 20, "Network-equipment TTL (255)")

    if not scores:
        return {"type": "Unknown", "confidence": "low", "score": 0, "evidence": [], "os": guess_os(sig, "Unknown")}
    best = max(scores, key=lambda k: (scores[k], k == "Router"))
    score = scores[best]
    if score < 25:
        return {"type": "Unknown", "confidence": "low", "score": score, "evidence": why[best], "os": guess_os(sig, "Unknown")}
    confidence = "high" if score >= 70 else "medium" if score >= 40 else "low"
    return {"type": best, "confidence": confidence, "score": min(score, 100), "evidence": why[best], "os": guess_os(sig, best)}


def port_service(port):
    return SERVICE_NAMES.get(port, "")


SERVICE_LABELS = {
    "_googlecast._tcp": "Chromecast", "_androidtvremote2._tcp": "Android TV remote", "_airplay._tcp": "AirPlay",
    "_raop._tcp": "AirPlay audio", "_hap._tcp": "HomeKit", "_homekit._tcp": "HomeKit", "_matter._tcp": "Matter",
    "_ipp._tcp": "Printing (IPP)", "_printer._tcp": "Printing", "_pdl-datastream._tcp": "Printing",
    "_companion-link._tcp": "Apple companion", "_apple-mobdev2._tcp": "iPhone sync", "_spotify-connect._tcp": "Spotify Connect",
    "_smb._tcp": "File sharing (SMB)", "_afpovertcp._tcp": "File sharing (AFP)", "_nfs._tcp": "File sharing (NFS)",
    "_workstation._tcp": "Workstation", "_device-info._tcp": "Device info", "_http._tcp": "Web interface", "_ssh._tcp": "SSH",
}


def label_services(services):
    """Readable names for mDNS service types, unknown ones kept as-is (without the leading underscore noise)."""
    out = []
    for s in services or []:
        label = SERVICE_LABELS.get(s) or s.lstrip("_").replace("._tcp", "").replace("._udp", "")
        if label not in out:
            out.append(label)
    return out
