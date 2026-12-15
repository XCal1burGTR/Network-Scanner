# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

No `requirements.txt` is committed. The code imports `fastapi`, `uvicorn`, `scapy` and `mac_vendor_lookup`; install those into a venv yourself.

```powershell
python -m venv venv; .\venv\Scripts\activate
python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload   # run from the repo root, not from backend/
```

Open http://localhost:8000. There are no tests and no linter. Scapy ARP/ICMP scanning needs Administrator/root (and Npcap on Windows).

## Architecture

- `backend/main.py` is the whole HTTP layer: one endpoint `GET /api/scan?ip_range=` returning `{devices, count}`, plus a static mount of `frontend/` at `/`. Because of that mount, the frontend is served by the same FastAPI process (no separate dev server). The module is imported as `backend.main`, so always launch from the repo root.
- `backend/scanner.py` holds `NetworkScanner`. `scan()` does an ARP sweep (`srp`) of the range, then `scan_device_details()` enriches each host (hostname, vendor via `mac_vendor_lookup`, TTL from ICMP, a few TCP port probes). Device type and OS are heuristics derived from TTL, vendor and open ports (`get_os_from_ttl`, `get_device_type`); change those two functions to tune the classification.
- `frontend/` is plain HTML/CSS/JS (Chart.js doughnut of device types); `app.js` calls `/api/scan` with a relative URL.
