# Open items

Carried over from the last working session. Check items off or delete them as they are done.

## Not yet seen running (written, but never verified in a browser)
- [ ] **Stop button** mid-scan. A scan takes about 3 s, so it is hard to catch; try a /22 range or add a throttle for testing.
- [ ] **Reduced-motion** styles (skeleton shimmer, drawer slide-in, button spinner). Emulate `prefers-reduced-motion: reduce` in DevTools.
- [ ] **Keyboard-only pass**: tab order, focus ring, drawer focus trap and Esc, filter chips, sortable headers.
- [ ] **Skeleton rows / slow-network state**: throttle the network and confirm the "taking longer" message and the 300 ms skeleton delay.
- [ ] **Drawer error states**: failed ping, failed port scan, failed rename (rollback toast).
- [ ] **Screen-reader announcements** (live region for scan progress, results and toasts).
- [ ] No automated browser tests; the UI was verified by hand only.

## Known limitations
- [ ] mDNS, SSDP and NetBIOS name only about one device on the author's network, so most devices are identified by vendor, hostname and ports. Consider more probes (for example DHCP hostnames, reverse mDNS, SNMP sysName) or a larger vendor and OUI hint table.
- [ ] The classifier is heuristic (see `backend/classify.py`); tune the `*_HINTS` tables as real devices show up.
- [ ] Npcap on this machine is in "Administrators only" mode, so the app uses the ping sweep + ARP table fallback. Real ARP scanning needs `SCANNER_USE_PCAP=1` plus an elevated shell.
- [ ] Well-known port scan can still miss a port on routers that drop rapid connection attempts (it runs two passes to limit this).

## Ideas not built
- [ ] Router-side data (per-device bandwidth, signal strength, DHCP leases). Needs router access.
- [ ] Network topology map.
- [ ] The animated button shapes from `ui_library` (cyber, quantum, ...) were not copied.
- [ ] Desktop notifications for new devices while the tab is in the background.
- [ ] Remove the unused `zeroconf` package from the dev venv (it is not in `requirements.txt`).
