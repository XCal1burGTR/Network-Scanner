# Network Scanner

A LAN scanner with a web UI: find every device on your network, see what each one probably is and why, and get told when something new joins. FastAPI backend, plain HTML/CSS/JS frontend, no build step.

**Live demo (sample data only): https://xcal1burgtr.github.io/network_scanner/**
GitHub Pages can only host static files, so the demo runs the real UI against invented sample devices. A web page cannot scan your network, so to scan your own LAN run the app locally (below).

## Features

- **Live results**: devices stream in as they are found, then get identified.
- **Works without admin rights**: uses a ping sweep plus the OS ARP table, and switches to raw ARP when Npcap/root is available.
- **Identification with evidence**: type, confidence and the reasons, from vendor, hostname, open ports, mDNS, SSDP/UPnP, NetBIOS and web-page titles. Detects private (randomized) Wi-Fi addresses.
- **History and alerts**: the first scan is your baseline; anything new afterwards is flagged. Rename devices, mark them trusted, see the last scans at a glance.
- **Per-device tools**: ping, well-known port scan (risky services flagged), Wake-on-LAN, copy buttons, remove from history.
- **Extras**: search, filters, sorting, dark mode, CSV/JSON export, phone-friendly layout.
- **Safe by default**: binds to localhost, private ranges only (at most a /22), same-origin JSON-only writes.

## Run it locally

```powershell
python -m venv venv; .\venv\Scripts\activate
pip install -r requirements.txt
python -m backend
```

Open http://localhost:8000, leave the range empty to auto-detect your network, and press **Scan network**. Developers: `pip install -r requirements-dev.txt`, then `python -m pytest -q`. See `CLAUDE.md` for the architecture and `TODO.md` for open items.

Optional: install [Npcap](https://npcap.com) on Windows (or run as root on Linux/macOS) for raw ARP scanning. If Npcap is set to "Administrators only", the app skips it so you do not get a UAC prompt on every scan; set `SCANNER_USE_PCAP=1` and run elevated to force it.

## License

MIT
