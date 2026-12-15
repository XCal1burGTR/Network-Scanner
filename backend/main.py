import csv
import io
import ipaddress
import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import classify, db, fingerprint, netinfo, security
from .scanner import NetworkScanner

app = FastAPI(title="Network Scanner", docs_url=None, redoc_url=None)

# No CORS middleware on purpose: the frontend is served by this same app, so browsers never need cross-origin access.
# The Host check blocks DNS-rebinding (a hostile web page resolving its own name to 127.0.0.1 to reach this API).
_hosts = ["localhost", "127.0.0.1", "[::1]", "testserver"] + [h for h in os.environ.get("SCANNER_ALLOWED_HOSTS", "").split(",") if h]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_hosts)
app.add_middleware(GZipMiddleware, minimum_size=1024)

scanner = NetworkScanner()
store = db.Store()
_probe_slots = threading.BoundedSemaphore(3)  # at most 3 per-device probes (port scan / ping) at once


@app.middleware("http")
async def no_cache_for_frontend(request, call_next):
    # Frontend files change while developing; make browsers revalidate instead of serving stale copies.
    response = await call_next(request)
    if not request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


def _range_or_422(ip_range):
    try:
        return security.validate_range(ip_range) if ip_range else netinfo.local_range()
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


def _host_or_422(ip):
    try:
        return security.validate_host(ip)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


def _mac_or_422(mac):
    try:
        return security.validate_mac(mac)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


def with_history(device, record, baseline):
    """Overlay what the database knows (name, trust, first/last seen, presence) on a live device."""
    out = {**device}
    out["name"] = record["name"] if record else None
    out["trusted"] = record["trusted"] if record else False
    out["first_seen"] = record["first_seen"] if record else time.time()
    out["last_seen"] = time.time() if device.get("status") == "online" else (record["last_seen"] if record else None)
    out["presence"] = record["presence"] if record else []
    out["is_new"] = (record is None) and not baseline
    return out


def offline_device(record):
    info = record["last_info"] or {"mac": record["mac"], "ip": record["last_ip"]}
    base = {**info, "mac": record["mac"], "ip": record["last_ip"] or info.get("ip"), "status": "offline", "identified": True}
    return with_history(base, record, baseline=True)


@app.get("/api/info")
def info():
    return {"local_ip": netinfo.local_ip(), "gateway": netinfo.gateway(), "default_range": netinfo.local_range(),
            "scans": store.scan_count()}


@app.get("/api/devices")
def devices():
    """Everything seen so far, shown as offline until a scan says otherwise."""
    return {"devices": [offline_device(r) for r in store.known().values()]}


def _sse(payload):
    return f"data: {json.dumps(payload, separators=(',', ':'))}\n\n"


@app.get("/api/scan/stream")
def scan_stream(ip_range: str = Query(None)):
    """Server-Sent Events: start, device (found), update (identified), summary, done."""
    target = _range_or_422(ip_range)
    try:
        security.acquire_scan()
    except security.ScanBusy:
        raise HTTPException(status_code=409, detail="A scan is already running. Wait for it to finish.")

    def events():
        cancel = threading.Event()
        try:
            known = store.known()
            baseline = store.scan_count() == 0
            known_ips = [r["last_ip"] for r in known.values() if r["last_ip"]]
            final = []
            cancelled = False
            for ev in scanner.scan_stream(target, cancel, known_ips):
                if ev["event"] in ("device", "update"):
                    ev["device"] = with_history(ev["device"], known.get(ev["device"]["mac"]), baseline)
                elif ev["event"] == "done":
                    final = ev.pop("devices")
                    cancelled = ev["cancelled"]
                yield _sse(ev)
            if not cancelled and final:
                new = store.record_scan(target, final)
                seen = {d["mac"] for d in final}
                refreshed = store.known()
                yield _sse({
                    "event": "summary", "baseline": baseline,
                    "new": sorted(new) if not baseline else [],
                    "devices": [with_history(d, refreshed.get(d["mac"]), baseline=True) | {"is_new": d["mac"] in new and not baseline} for d in final],
                    "offline": [offline_device(r) for m, r in refreshed.items() if m not in seen],
                })
        except GeneratorExit:  # browser closed the stream (or pressed Stop)
            cancel.set()
            raise
        except Exception as e:
            cancel.set()
            yield _sse({"event": "error", "detail": f"Scan failed: {e}"})
        finally:
            cancel.set()
            security.release_scan()

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/scan")
def scan_network(ip_range: str = Query(None)):
    """Blocking scan (the UI uses /api/scan/stream); handy for scripts and tests. Does not touch the history."""
    target = _range_or_422(ip_range)
    try:
        with security.single_scan():
            found = scanner.scan(target)
    except security.ScanBusy:
        raise HTTPException(status_code=409, detail="A scan is already running. Wait for it to finish.")
    return {"devices": found, "count": len(found), "range": target}


class DevicePatch(BaseModel):
    name: str | None = None
    trusted: bool | None = None


@app.patch("/api/devices/{mac}", dependencies=[Depends(security.require_same_origin)])
def patch_device(mac: str, body: DevicePatch):
    mac = _mac_or_422(mac)
    fields = body.model_fields_set
    if not store.update_device(mac, name=security.clean_name(body.name) if "name" in fields else None,
                               trusted=body.trusted, set_name="name" in fields):
        raise HTTPException(status_code=404, detail="That device is not in the history yet. Run a scan first.")
    return offline_device(store.known()[mac])


@app.delete("/api/devices/{mac}", dependencies=[Depends(security.require_same_origin)])
def forget_device(mac: str):
    if not store.forget(_mac_or_422(mac)):
        raise HTTPException(status_code=404, detail="Unknown device.")
    return {"ok": True}


# Well-known service ports (a curated list, not 1-65535): enough to spot file sharing, remote access, databases, web
# UIs, media and IoT services, but gentle enough that small routers do not drop connections and hide real results.
DEEP_PORTS = sorted(set(fingerprint.COMMON_PORTS) | {
    7, 9, 13, 17, 19, 20, 25, 26, 37, 67, 68, 69, 79, 81, 88, 106, 110, 111, 113, 119, 123, 137, 138, 143, 161, 162, 179, 199, 389,
    427, 444, 465, 500, 514, 520, 523, 543, 544, 587, 636, 873, 902, 989, 990, 993, 995, 1025, 1026, 1080, 1194, 1433, 1434, 1521,
    1701, 1720, 1723, 1755, 1883, 1900, 2000, 2049, 2121, 2222, 2375, 2376, 3000, 3128, 3306, 3478, 3689, 4000, 4443, 4567, 5001,
    5004, 5005, 5060, 5222, 5353, 5432, 5555, 5631, 5800, 5985, 5986, 6000, 6379, 6667, 7001, 7070, 8000, 8081, 8082, 8883, 8888,
    9000, 9090, 9200, 10000, 27017, 32400, 49152,
})


@app.get("/api/ports")
def deep_port_scan(ip: str = Query(...)):
    """On-demand scan of about 125 well-known service ports for one device."""
    ip = _host_or_422(ip)
    if not _probe_slots.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="Too many probes running. Try again in a few seconds.")
    try:
        started = time.monotonic()
        # The common-port set is probed on its own first: small routers drop connections under a flood, and this keeps
        # the ports that matter reliable. The wider sweep after it is best effort.
        open_ports = set(fingerprint.scan_ports(ip))
        rest = [p for p in DEEP_PORTS if p not in fingerprint.COMMON_PORTS]
        open_ports |= set(fingerprint.scan_ports(ip, rest, timeout=0.5, parallel=32))
        open_ports = sorted(open_ports)
    finally:
        _probe_slots.release()
    return {"ip": ip, "scanned": len(DEEP_PORTS), "seconds": round(time.monotonic() - started, 1),
            "ports": [{"port": p, "service": classify.port_service(p), "risk": classify.RISKY_PORTS.get(p)} for p in open_ports]}


@app.get("/api/ping")
def ping_device(ip: str = Query(...), count: int = Query(4, ge=1, le=8)):
    ip = _host_or_422(ip)
    if not _probe_slots.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="Too many probes running. Try again in a few seconds.")
    try:
        with ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(lambda _: fingerprint.ping(ip, 1000), range(count)))
    finally:
        _probe_slots.release()
    times = [ms for _, ms in results if ms is not None]
    return {"ip": ip, "sent": count, "received": len(times), "loss_pct": round(100 * (count - len(times)) / count),
            "min_ms": min(times) if times else None, "avg_ms": round(sum(times) / len(times), 1) if times else None,
            "max_ms": max(times) if times else None}


class Wake(BaseModel):
    mac: str


@app.post("/api/wol", dependencies=[Depends(security.require_same_origin)])
def wake_on_lan(body: Wake):
    """Send a Wake-on-LAN magic packet to a device we already know about (never to an arbitrary MAC)."""
    mac = _mac_or_422(body.mac)
    if mac not in store.known():
        raise HTTPException(status_code=404, detail="Unknown device.")
    packet = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16
    targets = ["255.255.255.255"]
    try:
        targets.append(str(ipaddress.IPv4Network(netinfo.local_range()).broadcast_address))
    except ValueError:
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for target in dict.fromkeys(targets):
            s.sendto(packet, (target, 9))
    return {"ok": True, "mac": mac}


EXPORT_COLUMNS = ["name", "ip", "mac", "status", "type", "confidence", "vendor", "hostname", "os", "trusted",
                  "first_seen", "last_seen", "open_ports"]


def _flat(device):
    row = {k: device.get(k) for k in EXPORT_COLUMNS}
    row["open_ports"] = " ".join(str(p["port"]) for p in device.get("ports") or [])
    for key in ("first_seen", "last_seen"):
        if row[key]:
            row[key] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[key]))
    return row


@app.get("/api/export")
def export(format: str = Query("csv", pattern="^(csv|json)$")):
    rows = [offline_device(r) for r in store.known().values()]
    if format == "json":
        return Response(json.dumps([_flat(d) | {"evidence": d.get("evidence")} for d in rows], indent=2), media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="network-devices.json"'})
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=EXPORT_COLUMNS)
    writer.writeheader()
    for d in rows:
        # Device-supplied text could start with = + - @ and be run as a formula by a spreadsheet; neutralise it.
        writer.writerow({k: ("'" + v if isinstance(v, str) and v and v[0] in "=+-@" else v) for k, v in _flat(d).items()})
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="network-devices.csv"'})


frontend_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")
app.mount("/", StaticFiles(directory=frontend_path, html=True), name="frontend")
