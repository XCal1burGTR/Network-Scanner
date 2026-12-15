# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

Runtime deps are in `requirements.txt`; `requirements-dev.txt` adds pytest and httpx. Install into a venv.

```powershell
python -m venv venv; .\venv\Scripts\activate; pip install -r requirements-dev.txt
python -m backend            # serves http://localhost:8000 on 127.0.0.1 (run from the repo root)
python -m pytest -q          # 53 tests, no network needed
node --check frontend/app.js # quick syntax check for each frontend JS file (no bundler, no linter)
```

Env vars: `SCANNER_HOST` (default `127.0.0.1`), `SCANNER_PORT`, `SCANNER_RELOAD=1`, `SCANNER_ALLOWED_HOSTS` (extra Host names; needed if you bind beyond localhost), `SCANNER_DB` (SQLite path, default `data/scanner.db`, gitignored), `SCANNER_USE_PCAP=1|0` (force or forbid Scapy). There is no auto-reload by default: restart the server after backend edits. Frontend files are served `no-cache`, so a normal refresh picks them up.

## Architecture

**Discovery without admin rights.** `netinfo.pcap_usable()` returns false when Npcap is installed in "Administrators only" mode and the process is not elevated (Scapy would then pop a UAC prompt for `NpcapHelper.exe` on every scan). In that case `NetworkScanner.discover()` never imports Scapy and uses a 64-thread ping sweep plus the OS `arp -a` table. With Npcap in normal mode, or when elevated, it uses a Scapy ARP sweep. Do not change Npcap or Windows settings from code.

**Backend (`backend/`)**
- `main.py`: the whole HTTP layer. TrustedHost middleware (DNS-rebinding guard), GZip, no-cache for static files. Endpoints: `GET /api/info`, `/api/devices` (history), `/api/scan/stream` (SSE: start, device, discovered, update, done, summary, error), `/api/scan` (blocking), `PATCH`/`DELETE /api/devices/{mac}`, `GET /api/ports` (about 125 well-known ports, two passes because routers drop SYN floods), `/api/ping`, `POST /api/wol`, `/api/export?format=csv|json`. Static mount of `frontend/` at `/`.
- `security.py`: input rules. Scan ranges must be private, not loopback/link-local/multicast, and at least a /22. Probes only target private IPs. All writes need `Content-Type: application/json` (415) and a same-origin `Origin` (403), **including bodiless DELETEs**. One scan at a time (409). A semaphore caps per-device probes. CSV export neutralises formula cells.
- `scanner.py`: `NetworkScanner.scan_stream()` is a generator; `scan()` wraps it. mDNS and SSDP run concurrently with discovery; per-device enrichment (ping, reverse DNS, NetBIOS, quick ports, UPnP description, HTTP title) runs in a shared pool, then `classify`.
- `classify.py`: evidence-based device type with confidence and the reasons shown in the UI. Tune the `*_HINTS` tables, `SERVICE_NAMES`, `RISKY_PORTS`. Randomised (locally administered) MACs get no vendor lookup.
- `probes.py` (mDNS/SSDP/NetBIOS/HTTP, stdlib only), `fingerprint.py` (ping, rDNS, port scan), `netinfo.py` (own IP/MAC/gateway/range), `db.py` (SQLite history keyed by MAC; the first ever scan is the baseline, so nothing is flagged new).
- Anything coming from a LAN device (names, banners, titles) is untrusted: the frontend only ever uses `textContent`.

**Frontend (`frontend/`)**: plain HTML/CSS/ES modules, no build step, no CDN. `app.js` holds state and rendering (rAF-batched), `js/api.js` (typed `ApiError` kinds, SSE over `fetch` so 409/422 messages survive), `js/util.js` (`h()` DOM builder, icons), `js/donut.js` (SVG donut, stable colour per device type). `ui/` holds Button, Toggle and Switch **copied from `ui_library`**: `xu-tokens.css` and `xu-components.css` are verbatim extracts, `xu-utilities.css` is hand-written plain CSS replacing the Tailwind `xu:` classes and declares the cascade layer order (link it first), `xu.js` reproduces behaviour (`XU.setLoading`, `data-xu-toggle`). Keep app styles out of bare `button`/`input` selectors: unlayered rules beat the layered component CSS. Re-sync the copies from `ui_library` by hand if the originals change.

## Deployment (GitHub Pages demo)

**Live demo: https://xcal1burgtr.github.io/network_scanner/** (sample data only; the real scanner cannot run on Pages).
- Pages is static hosting, and a hosted page cannot scan a visitor's LAN, so `.github/workflows/pages.yml` publishes only `frontend/` and the app runs in **demo mode**: `frontend/js/demo.js` answers `api()`/`streamScan()` from invented in-browser data (scan 1 = baseline; scan 2 = one device leaves, one joins). Demo is on when the host ends in `.github.io`, or locally with `http://localhost:8000/?demo`.
- When you add or change an API endpoint or event shape, mirror it in `demo.js` or the demo breaks. Demo data must stay obviously fake (no real MACs, hostnames or subnets; this repo is **public**).
- Frontend URLs must stay relative (no leading `/` in `<link>`/`<script>`), because Pages serves the site from `/network_scanner/`. API paths like `/api/...` are fine since demo mode never fetches them.
- Deploys happen on push to `master` (the workflow's trigger; `github-pages` environment is limited to the default branch). Develop on `dev`, then fast-forward `master` from `dev` and push, the same convention as `ui_library`.
- The cross-repo status table (which repos are deployed, and where) lives in the workspace `CLAUDE.md` one folder up; update it when deploy status changes.

## Open items

`TODO.md` lists what was never verified in a browser, known limitations and unbuilt ideas. Read it before starting new work and keep it current.

## Tests

`tests/` uses pytest; `conftest.py` points `SCANNER_DB` at a temp file before the app is imported. API tests use `TestClient(base_url="http://localhost:8000")` so the Host allow-list is satisfied. Probe tests spin up a tiny local HTTP server. The browser UI has no automated tests; it was verified by hand.
