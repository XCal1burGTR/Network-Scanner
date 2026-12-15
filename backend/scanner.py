"""Network discovery and per-device enrichment. `scan_stream()` is a generator of progress events so the UI can
show devices the moment they are found; `scan()` is the blocking convenience wrapper around it."""
import ipaddress
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from mac_vendor_lookup import MacLookup

from . import classify, fingerprint, netinfo, probes

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_probe_pool = ThreadPoolExecutor(max_workers=48, thread_name_prefix="probe")
WEB_PORTS = (80, 8080, 443, 8443)
_ARP_LINE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\D+?((?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2})", re.I)


def read_arp_table(network):
    """Parse `arp -a` into {ip: mac} for hosts inside `network`, skipping broadcast/multicast entries."""
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10, creationflags=_NO_WINDOW).stdout
    except Exception:
        return {}
    table = {}
    for ip, mac in _ARP_LINE.findall(out):
        mac = mac.lower().replace("-", ":")
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if addr not in network or addr in (network.broadcast_address, network.network_address):
            continue
        if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("01:00:5e"):
            continue
        table[ip] = mac
    return table


class NetworkScanner:
    def __init__(self):
        try:
            self._vendors = MacLookup()
        except Exception as e:  # missing/corrupt vendor file must not stop scanning
            print(f"Warning: vendor lookup unavailable: {e}")
            self._vendors = None
        self._vendor_cache = {}

    # ---- helpers -------------------------------------------------------------------------------------------
    def vendor(self, mac):
        if mac in self._vendor_cache:
            return self._vendor_cache[mac]
        name = None
        if self._vendors and not classify.is_randomized_mac(mac):  # private addresses have no vendor by design
            try:
                name = self._vendors.lookup(mac)
            except Exception:
                name = None
        self._vendor_cache[mac] = name
        return name

    # ---- phase 1: find hosts -------------------------------------------------------------------------------
    def discover(self, ip_range, known_ips=()):
        """Return {ip: mac}. Real ARP when Npcap/libpcap works, otherwise ping sweep + the OS ARP table."""
        network = ipaddress.IPv4Network(ip_range, strict=False)
        found = None
        if netinfo.pcap_usable():
            try:
                from scapy.all import ARP, Ether, srp
                answered = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network)), timeout=1.2, retry=0, inter=0.002, verbose=0)[0]
                found = {rcv.psrc: rcv.hwsrc.lower() for _, rcv in answered}
            except (RuntimeError, OSError) as e:
                # e.g. no Npcap on Windows, or no root on Linux
                print(f"Scapy ARP scan unavailable ({e}); using ping sweep + ARP table instead.")
        if found is None:
            hosts = [str(h) for h in network.hosts()]
            with ThreadPoolExecutor(max_workers=64) as pool:
                list(pool.map(fingerprint.ping, hosts))  # replies are not needed, only the ARP cache they fill
            found = read_arp_table(network)

        # Sleeping phones often miss the first probe. Re-ping devices we have seen before and re-read the ARP cache.
        missing = [ip for ip in known_ips if ip not in found and ipaddress.IPv4Address(ip) in network]
        if missing:
            with ThreadPoolExecutor(max_workers=16) as pool:
                list(pool.map(lambda ip: (fingerprint.ping(ip, 1200), fingerprint.ping(ip, 1200)), missing))
            table = read_arp_table(network)
            for ip in missing:
                if ip in table:
                    found[ip] = table[ip]

        # Neither method lists the machine we are running on, so add it.
        me, my_mac = netinfo.local_ip(), netinfo.own_mac()
        if me and my_mac and ipaddress.IPv4Address(me) in network and me not in found:
            found[me] = my_mac
        return found

    # ---- phase 2: learn about each host --------------------------------------------------------------------
    def basic_device(self, ip, mac, ctx):
        return {
            "ip": ip, "mac": mac, "vendor": self.vendor(mac),
            "randomized_mac": classify.is_randomized_mac(mac),
            "is_gateway": ip == ctx["gateway"], "is_self": ip == ctx["local_ip"],
            "status": "online", "identified": False,
        }

    def enrich(self, device, ctx):
        ip = device["ip"]
        ping_f = _probe_pool.submit(fingerprint.ping, ip)
        dns_f = _probe_pool.submit(fingerprint.reverse_dns, ip)
        nb_f = _probe_pool.submit(probes.netbios_name, ip)
        ports = fingerprint.scan_ports(ip)
        ttl, latency = ping_f.result()
        hostname = dns_f.result()
        netbios = nb_f.result()

        mdns = ctx["mdns"].get(ip) or {}
        ssdp = dict(ctx["ssdp"].get(ip) or {})
        if ssdp.get("location"):
            ssdp.update(probes.fetch_upnp_description(ssdp["location"], ip))
        ssdp.pop("st", None)

        web = {}
        for port in WEB_PORTS:
            if port in ports:
                web = probes.http_probe(ip, port)
                if web:
                    break

        services = mdns.get("services") or []
        sig = {
            "vendor": device["vendor"], "hostname": hostname or mdns.get("hostname"), "ttl": ttl, "ports": ports,
            "is_gateway": device["is_gateway"], "randomized_mac": device["randomized_mac"],
            "mdns_services": services, "ssdp": ssdp, "netbios_name": netbios, "http_title": web.get("title"),
        }
        verdict = classify.classify(sig)
        friendly = ssdp.get("friendly_name") or mdns.get("instance")
        return {**device,
                "hostname": hostname or mdns.get("hostname"), "friendly_name": friendly, "netbios_name": netbios,
                "ttl": ttl, "latency_ms": latency,
                "ports": [{"port": p, "service": classify.port_service(p), "risk": classify.RISKY_PORTS.get(p)} for p in ports],
                "services": classify.label_services(services),
                "model": ssdp.get("model"), "manufacturer": ssdp.get("manufacturer"),
                "http_title": web.get("title"), "http_server": web.get("server"),
                "type": verdict["type"], "confidence": verdict["confidence"], "evidence": verdict["evidence"],
                "os": verdict["os"], "identified": True}

    # ---- the scan ------------------------------------------------------------------------------------------
    def scan_stream(self, ip_range=None, cancel=None, known_ips=()):
        """Yield event dicts: start, device (found, still being identified), update (fully identified), done."""
        cancel = cancel or threading.Event()
        started = time.monotonic()
        ip_range = ip_range or netinfo.local_range()
        ctx = {"gateway": netinfo.gateway(), "local_ip": netinfo.local_ip()}
        yield {"event": "start", "range": ip_range, "gateway": ctx["gateway"], "local_ip": ctx["local_ip"]}

        # mDNS and SSDP are one multicast question for the whole LAN: run them while ARP/ping discovery is busy.
        mdns_f = _probe_pool.submit(probes.mdns_discover, ctx["local_ip"])
        ssdp_f = _probe_pool.submit(probes.ssdp_discover, ctx["local_ip"])
        found = self.discover(ip_range, known_ips)
        ctx["mdns"], ctx["ssdp"] = mdns_f.result(), ssdp_f.result()
        ordered = sorted(found, key=lambda i: ipaddress.IPv4Address(i))
        devices = {ip: self.basic_device(ip, found[ip], ctx) for ip in ordered}
        for device in devices.values():
            yield {"event": "device", "device": device}
        yield {"event": "discovered", "count": len(devices), "seconds": round(time.monotonic() - started, 1)}

        final = []
        with ThreadPoolExecutor(max_workers=16, thread_name_prefix="enrich") as pool:
            futures = {pool.submit(self.enrich, d, ctx): d for d in devices.values()}
            done = 0
            try:
                for future in as_completed(futures):
                    if cancel.is_set():
                        break
                    try:
                        device = future.result()
                    except Exception as e:  # one bad host must not sink the scan
                        device = {**futures[future], "identified": True, "type": "Unknown", "confidence": "low",
                                  "evidence": [], "os": "Unknown", "ports": [], "error": str(e)}
                    final.append(device)
                    done += 1
                    yield {"event": "update", "device": device, "done": done, "total": len(devices)}
            finally:
                if cancel.is_set():
                    for f in futures:
                        f.cancel()
        yield {"event": "done", "count": len(final), "seconds": round(time.monotonic() - started, 1),
               "cancelled": cancel.is_set(), "devices": final,
               "probes": {"mdns": len(ctx["mdns"]), "ssdp": len(ctx["ssdp"]),
                          "netbios": sum(1 for d in final if d.get("netbios_name")),
                          "web": sum(1 for d in final if d.get("http_title") or d.get("http_server"))}}

    def scan(self, ip_range=None):
        """Blocking scan: returns the list of fully identified devices."""
        devices = []
        for event in self.scan_stream(ip_range):
            if event["event"] == "done":
                devices = event["devices"]
        return sorted(devices, key=lambda d: ipaddress.IPv4Address(d["ip"]))
