"""Input validation and request guards. The API has no login, so it must only ever do safe things for
localhost callers: scan private ranges of sane size, one scan at a time, same-origin writes only."""
import ipaddress
import re
import threading
from contextlib import contextmanager
from urllib.parse import urlparse

from fastapi import HTTPException, Request

MAX_PREFIX_BITS = 22  # /22 = 1024 addresses; anything larger is refused


def validate_range(value):
    """Return a normalised private IPv4 network string, or raise ValueError with a message fit to show users."""
    text = (value or "").strip()
    try:
        net = ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        raise ValueError(f"'{text}' is not a valid IPv4 range. Try something like 192.168.1.0/24.") from None
    if not net.is_private or net.is_loopback or net.is_link_local or net.is_multicast:
        raise ValueError("Only private network ranges can be scanned (for example 192.168.x.x, 10.x.x.x or 172.16-31.x.x).")
    if net.prefixlen < MAX_PREFIX_BITS:
        raise ValueError(f"That range has {net.num_addresses:,} addresses. The largest range allowed is /{MAX_PREFIX_BITS} (1,024 addresses).")
    return str(net)


def validate_host(value):
    """A single private LAN address (used by the per-device tools), or ValueError."""
    try:
        ip = ipaddress.IPv4Address((value or "").strip())
    except ValueError:
        raise ValueError("Not a valid IPv4 address.") from None
    if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise ValueError("Only devices on a private network can be probed.")
    return str(ip)


class ScanBusy(Exception):
    pass


_scan_lock = threading.Lock()


def acquire_scan():
    """Only one scan may run at a time; a second caller gets ScanBusy instead of piling on network load."""
    if not _scan_lock.acquire(blocking=False):
        raise ScanBusy()


def release_scan():
    _scan_lock.release()


@contextmanager
def single_scan():
    acquire_scan()
    try:
        yield
    finally:
        release_scan()


MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")


def validate_mac(value):
    mac = (value or "").strip().lower().replace("-", ":")
    if not MAC_RE.match(mac):
        raise ValueError("Not a valid MAC address.")
    return mac


def clean_name(value):
    """A user-given device name: single line, no control characters, at most 40 characters."""
    return "".join(ch for ch in (value or "") if ch.isprintable()).strip()[:40]


def require_same_origin(request: Request):
    """Dependency for write endpoints. Browsers send plain form POSTs without a CORS preflight, so insist on a
    JSON content type and, when an Origin header is present, that it matches the Host we were reached at."""
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "application/json":
        raise HTTPException(status_code=415, detail="Send JSON (Content-Type: application/json).")
    origin = request.headers.get("origin")
    if origin and urlparse(origin).netloc != request.headers.get("host", ""):
        raise HTTPException(status_code=403, detail="Cross-origin requests are not allowed.")
