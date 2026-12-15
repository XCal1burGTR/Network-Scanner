"""Active probes against one host: ping, reverse DNS, TCP ports. Every probe has a short timeout and never raises."""
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

IS_WINDOWS = platform.system() == "Windows"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

COMMON_PORTS = [21, 22, 23, 53, 80, 135, 139, 443, 445, 515, 548, 554, 631, 1883, 3389, 5000, 5900,
                7000, 8008, 8009, 8080, 8443, 9100, 62078]

# Shared pools so many devices can be probed at once without each one spawning its own threads.
_port_pool = ThreadPoolExecutor(max_workers=128, thread_name_prefix="ports")
_dns_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="dns")


def ping(ip, timeout_ms=800):
    """One ICMP echo through the OS ping command (no admin needed). Returns (ttl, latency_ms), either may be None."""
    cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip] if IS_WINDOWS else ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5, creationflags=_NO_WINDOW).stdout
    except Exception:
        return None, None
    ttl = re.search(r"ttl[=:](\d+)", out, re.I)
    ms = re.search(r"time\s*([=<])\s*([\d.]+)", out, re.I)
    latency = None
    if ms:
        latency = 0.5 if ms.group(1) == "<" else float(ms.group(2))
    return (int(ttl.group(1)) if ttl else None), latency


def reverse_dns(ip, timeout=1.5):
    """Hostname from the router/DHCP DNS, or None. gethostbyaddr can hang for seconds, so it gets a hard timeout."""
    future = _dns_pool.submit(socket.gethostbyaddr, ip)
    try:
        return future.result(timeout=timeout)[0]
    except Exception:
        return None


def _open(ip, port, timeout):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return port
    except OSError:
        return None


def scan_ports(ip, ports=COMMON_PORTS, timeout=0.4, parallel=None):
    """Open TCP ports among `ports`, ascending, probed in parallel. Large scans pass `parallel` to cap the connection
    rate: small routers drop SYNs under a flood and would look as if their ports were closed."""
    if parallel:
        with ThreadPoolExecutor(max_workers=parallel) as pool:
            return sorted(p for p in pool.map(lambda port: _open(ip, port, timeout), ports) if p)
    futures = [_port_pool.submit(_open, ip, p, timeout) for p in ports]
    return sorted(p for p in (f.result() for f in futures) if p)
