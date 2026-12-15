// Demo mode: an in-browser stand-in for the scanner API, used on the static GitHub Pages site where there is no
// backend (and a web page cannot scan a visitor's LAN anyway). Every device below is invented sample data.
//
// Story: scan 1 sets the baseline; scan 2 has one device leave and a new one join; later scans repeat scan 2.
// Enable locally with http://localhost:8000/?demo.

export const DEMO = location.hostname.endsWith('.github.io') || new URLSearchParams(location.search).has('demo');

const RANGE = '192.168.1.0/24';
const PORT_NAMES = { 53: 'DNS', 80: 'HTTP', 135: 'Windows RPC', 139: 'NetBIOS', 443: 'HTTPS', 445: 'SMB file sharing', 631: 'IPP printing', 8009: 'Cast control', 8080: 'HTTP (alt)', 9100: 'Raw printing', 1400: 'Sonos control' };
const RISK = { 445: 'SMB file sharing exposed' };
const ports = (...list) => list.map((p) => ({ port: p, service: PORT_NAMES[p] || '', risk: RISK[p] || null }));

const SCENE = [
    { mac: 'a4:11:62:00:00:01', ip: '192.168.1.1', vendor: 'Example Networks', is_gateway: true, hostname: 'router.lan', type: 'Router', confidence: 'high', os: 'Linux',
      evidence: ["It is this network's default gateway", 'Hostname looks like a router or access point'], ports: ports(53, 80, 443), http_title: 'Router admin', http_server: 'lighttpd', ttl: 64, latency_ms: 3 },
    { mac: 'a4:11:62:00:00:02', ip: '192.168.1.20', vendor: 'Example Computing', is_self: true, hostname: 'desktop.lan', type: 'Computer', confidence: 'high', os: 'Windows',
      evidence: ['Windows file-sharing ports are open', 'TTL 128 is typical of Windows'], ports: ports(135, 139, 445), ttl: 128, latency_ms: 0.4 },
    { mac: 'd6:7a:2c:00:00:03', ip: '192.168.1.34', randomized_mac: true, vendor: null, hostname: 'PX1234.lan', type: 'Phone', confidence: 'medium', os: 'Android / iOS',
      evidence: ['Hostname looks like a phone model number', 'Uses a private (randomized) Wi-Fi address, typical of phones and tablets'], ports: [], ttl: 64, latency_ms: 18 },
    { mac: 'a4:11:62:00:00:04', ip: '192.168.1.41', vendor: 'Example Display Co.', hostname: 'living-room-tv.lan', type: 'TV / Streaming', confidence: 'high', os: 'Linux',
      evidence: ['Announces itself as a Cast-capable display', 'Vendor makes TVs'], services: ['Google Cast', 'AirPlay'], ports: ports(8009, 8080), ttl: 64, latency_ms: 9 },
    { mac: 'a4:11:62:00:00:05', ip: '192.168.1.52', vendor: 'Example Audio', hostname: 'kitchen-speaker.lan', type: 'Smart speaker', confidence: 'high', os: 'Linux',
      evidence: ['Announces a speaker service on the network', 'Vendor makes speakers'], services: ['Sonos', 'AirPlay'], ports: ports(1400), ttl: 64, latency_ms: 11 },
    { mac: 'a4:11:62:00:00:06', ip: '192.168.1.60', vendor: 'Example Print', hostname: 'office-printer.lan', type: 'Printer', confidence: 'high', os: null,
      evidence: ['Printing ports (IPP, raw 9100) are open', 'Vendor makes printers'], services: ['Printer'], ports: ports(80, 631, 9100), http_title: 'Printer status', ttl: 64, latency_ms: 6 },
    // Present in scan 1 only, so it shows up as offline afterwards.
    { mac: 'ee:31:90:00:00:07', ip: '192.168.1.77', randomized_mac: true, vendor: null, hostname: 'guest-phone.lan', type: 'Phone', confidence: 'medium', os: 'Android / iOS', until: 1,
      evidence: ['Uses a private (randomized) Wi-Fi address, typical of phones and tablets'], ports: [], ttl: 64, latency_ms: 25 },
    // Joins at scan 2, so it is flagged as new.
    { mac: '9a:44:0b:00:00:08', ip: '192.168.1.88', randomized_mac: true, vendor: null, hostname: null, type: 'Unknown', confidence: 'low', os: null, since: 2,
      evidence: ['Uses a private (randomized) Wi-Fi address', 'No hostname or open ports to go on'], ports: [], ttl: 64, latency_ms: 31 },
];

const db = new Map();    // mac -> { name, trusted, first_seen, last_seen, last_ip, info }
const log = [];          // one Set of MACs per completed scan
const sleep = (ms, signal) => new Promise((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    if (signal) signal.addEventListener('abort', () => { clearTimeout(t); reject(new DOMException('Aborted', 'AbortError')); }, { once: true });
});
const presence = (mac) => log.slice(-20).map((s) => (s.has(mac) ? 1 : 0));
const now = () => Date.now() / 1000;

function present(scanNo) { return SCENE.filter((d) => (!d.since || scanNo >= d.since) && (!d.until || scanNo <= d.until)); }

function view(tpl, rec, { baseline = true, online = true } = {}) {
    const { since, until, ...info } = tpl;
    return {
        services: [], model: null, manufacturer: null, friendly_name: null, netbios_name: null, http_title: null, http_server: null,
        is_gateway: false, is_self: false, randomized_mac: false, ...info,
        status: online ? 'online' : 'offline', identified: true,
        name: rec ? rec.name : null, trusted: rec ? rec.trusted : false,
        first_seen: rec ? rec.first_seen : now(), last_seen: online ? now() : (rec ? rec.last_seen : null),
        presence: presence(tpl.mac), is_new: !rec && !baseline,
    };
}
const byMac = (mac) => SCENE.find((d) => d.mac === mac);
function offlineViews(exceptMacs = new Set()) {
    return [...db].filter(([mac]) => !exceptMacs.has(mac)).map(([mac, rec]) => view(byMac(mac), rec, { online: false }));
}
const fail = (status, message) => Object.assign(new Error(message), { demoStatus: status });

export async function demoApi(path, { method = 'GET', body } = {}) {
    await sleep(120);
    const url = new URL(path, location.origin);
    const p = url.pathname;
    const mac = decodeURIComponent(p.split('/')[3] || '');
    if (p === '/api/info') return { local_ip: '192.168.1.20', gateway: '192.168.1.1', default_range: RANGE, scans: log.length };
    if (p === '/api/devices' && method === 'GET') return { devices: offlineViews() };
    if (p.startsWith('/api/devices/') && method === 'PATCH') {
        const rec = db.get(mac);
        if (!rec) throw fail(404, 'Unknown device.');
        if ('name' in body) rec.name = String(body.name || '').replace(/[^\x20-\x7E]/g, '').trim().slice(0, 40) || null;
        if ('trusted' in body) rec.trusted = !!body.trusted;
        return { name: rec.name, trusted: rec.trusted };
    }
    if (p.startsWith('/api/devices/') && method === 'DELETE') { db.delete(mac); return { ok: true }; }
    if (p === '/api/ping') {
        const base = (SCENE.find((d) => d.ip === url.searchParams.get('ip')) || {}).latency_ms || 10;
        return { sent: 4, received: 4, loss_pct: 0, min_ms: +(base * 0.9).toFixed(1), avg_ms: +base.toFixed(1), max_ms: +(base * 1.2).toFixed(1) };
    }
    if (p === '/api/ports') {
        await sleep(1200);
        const t = SCENE.find((d) => d.ip === url.searchParams.get('ip'));
        return { ip: t && t.ip, scanned: 125, seconds: 1.2, ports: t ? t.ports : [] };
    }
    if (p === '/api/wol') return { ok: true, mac: body && body.mac };
    throw fail(404, 'Not available in the demo.');
}

export async function demoStream(range, onEvent, signal) {
    if (range && !/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(range)) throw fail(422, 'Enter a range like 192.168.1.0/24. (This demo ignores the range and shows sample devices.)');
    const scanNo = log.length + 1;
    const baseline = scanNo === 1;
    const list = present(scanNo);
    onEvent({ event: 'start', range: range || RANGE, gateway: '192.168.1.1', local_ip: '192.168.1.20' });
    await sleep(500, signal);
    for (const t of list) {
        const basic = { ...view(t, db.get(t.mac), { baseline }), identified: false, type: undefined, confidence: undefined, evidence: [], ports: [], services: [], hostname: null, latency_ms: null, os: null };
        delete basic.type;
        onEvent({ event: 'device', device: basic });
        await sleep(160, signal);
    }
    onEvent({ event: 'discovered', count: list.length, seconds: 1.6 });
    let done = 0;
    for (const t of list) {
        await sleep(260, signal);
        onEvent({ event: 'update', device: view(t, db.get(t.mac), { baseline }), done: ++done, total: list.length });
    }
    onEvent({ event: 'done', count: list.length, seconds: 3.4, cancelled: false, probes: { mdns: 3, ssdp: 2, netbios: 1, web: 2 } });

    // Record the scan, as the real server does after a completed one.
    const newMacs = new Set();
    for (const t of list) {
        const rec = db.get(t.mac);
        if (!rec) { db.set(t.mac, { name: null, trusted: false, first_seen: now(), last_seen: now(), last_ip: t.ip }); newMacs.add(t.mac); }
        else { rec.last_seen = now(); rec.last_ip = t.ip; }
    }
    log.push(new Set(list.map((t) => t.mac)));
    const seen = new Set(list.map((t) => t.mac));
    onEvent({
        event: 'summary', baseline, new: baseline ? [] : [...newMacs],
        devices: list.map((t) => ({ ...view(t, db.get(t.mac)), is_new: !baseline && newMacs.has(t.mac) })),
        offline: offlineViews(seen),
    });
}
