import { h, icon, fmtAgo, fmtDateTime, ipKey, displayName, debounce, copyText } from './js/util.js';
import { renderDonut } from './js/donut.js';
import { api, streamScan, ApiError } from './js/api.js';
import { DEMO } from './js/demo.js';

const $ = (id) => document.getElementById(id);
const AUTO_REFRESH_MS = 30000;

const state = {
    devices: new Map(),          // mac -> device
    info: null,
    scanning: false,
    controller: null,
    filter: 'all',
    query: '',
    sort: { key: 'status', dir: 1 },
    showOffline: true,
    showSkeleton: false,
    scanMeta: null,              // {range, seconds, probes}
    autoTimer: null,
    drawerMac: null,
    historyLoaded: false,
    scans: 0,
};

/* ------------------------------------------------------------------------------------------------ rendering */
let renderQueued = false;
function render() {
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(() => { renderQueued = false; draw(); });
}

function matchesFilter(d) {
    switch (state.filter) {
        case 'online': return d.status === 'online';
        case 'offline': return d.status === 'offline';
        case 'new': return !!d.is_new;
        case 'unknown': return d.identified && d.type === 'Unknown';
        default: return true;
    }
}

function matchesQuery(d) {
    const q = state.query.trim().toLowerCase();
    if (!q) return true;
    return [displayName(d), d.ip, d.mac, d.vendor, d.hostname, d.type, d.model, d.manufacturer, d.netbios_name]
        .some((v) => v && String(v).toLowerCase().includes(q));
}

function visibleDevices() {
    const { key, dir } = state.sort;
    const cmp = {
        name: (a, b) => displayName(a).localeCompare(displayName(b), undefined, { sensitivity: 'base' }),
        ip: (a, b) => ipKey(a.ip) - ipKey(b.ip),
        type: (a, b) => (a.type || '~').localeCompare(b.type || '~'),
        status: (a, b) => (a.status === b.status ? ipKey(a.ip) - ipKey(b.ip) : a.status === 'online' ? -1 : 1),
    }[key];
    return [...state.devices.values()]
        .filter((d) => (state.showOffline || d.status === 'online') && matchesFilter(d) && matchesQuery(d))
        .sort((a, b) => cmp(a, b) * dir);
}

function draw() {
    const all = [...state.devices.values()].filter((d) => state.showOffline || d.status === 'online');
    const hasDevices = state.devices.size > 0;
    const showList = hasDevices || state.showSkeleton;

    $('listSection').classList.toggle('hidden', !showList);
    $('summary').classList.toggle('hidden', !hasDevices);
    $('emptyFirst').classList.toggle('hidden', hasDevices || state.scanning || !state.historyLoaded || state.scans > 0);

    // summary
    if (hasDevices) {
        const counts = {};
        all.forEach((d) => { const t = d.identified ? d.type || 'Unknown' : 'Identifying…'; counts[t] = (counts[t] || 0) + 1; });
        $('statTotal').textContent = all.length;
        $('statOnline').textContent = all.every((d) => d.stale) ? '—' : all.filter((d) => d.status === 'online').length;
        $('statNew').textContent = all.filter((d) => d.is_new).length;
        $('statUnknown').textContent = all.filter((d) => d.identified && d.type === 'Unknown').length;
        renderDonut($('donut'), $('legend'), counts);
        const info = state.info || {};
        $('netFacts').textContent = [info.local_ip && `This computer: ${info.local_ip}`, info.gateway && `Gateway: ${info.gateway}`,
            state.scanMeta && state.scanMeta.range && `Range: ${state.scanMeta.range}`].filter(Boolean).join('  ·  ');
    }
    const newCount = [...state.devices.values()].filter((d) => d.is_new).length;
    document.title = (newCount ? `(${newCount} new) ` : '') + 'Network Scanner';

    // table
    const rows = visibleDevices();
    const tbody = $('deviceList');
    const focusedMac = document.activeElement && document.activeElement.closest && document.activeElement.closest('tr.device')?.dataset.mac;
    const frag = document.createDocumentFragment();
    if (!hasDevices && state.showSkeleton) {
        for (let i = 0; i < 4; i++) frag.append(skeletonRow());
    } else {
        rows.forEach((d) => frag.append(row(d)));
    }
    tbody.replaceChildren(frag);
    if (focusedMac) tbody.querySelector(`tr.device[data-mac="${CSS.escape(focusedMac)}"] button.open`)?.focus();

    updateSortHeaders();
    const filtering = state.query.trim() || state.filter !== 'all';
    $('shownCount').textContent = hasDevices
        ? `Showing ${rows.length} of ${all.length} device${all.length === 1 ? '' : 's'}${state.scanning ? ' (scan in progress)' : ''}`
        : '';
    const empty = hasDevices && rows.length === 0;
    $('emptyFiltered').classList.toggle('hidden', !empty);
    $('deviceTable').parentElement.classList.toggle('hidden', empty);
    if (empty) {
        $('emptyFilteredText').textContent = state.query.trim()
            ? `Nothing matches “${state.query.trim()}”${state.filter !== 'all' ? ` in the ${state.filter} filter` : ''}. Check the spelling or try fewer words.`
            : `There are no ${state.filter === 'unknown' ? 'unidentified' : state.filter} devices right now.`;
        $('clearFilters').classList.toggle('hidden', !filtering);
    }
}

function skeletonRow() {
    const cell = (w) => h('td', {}, h('span', { class: 'skeleton', style: `width:${w}` }));
    return h('tr', { 'aria-hidden': 'true' }, cell('9rem'), cell('6rem'), cell('5rem'), cell('4rem'), cell('5rem'));
}

function tagsFor(d) {
    return [
        d.is_self && h('span', { class: 'tag you' }, 'This PC'),
        d.is_gateway && h('span', { class: 'tag gw' }, 'Gateway'),
        d.is_new && h('span', { class: 'tag new' }, 'New'),
        d.trusted && h('span', { class: 'tag trusted' }, 'Trusted'),
    ];
}

function subline(d) {
    const parts = [d.model || d.manufacturer || d.vendor || (d.randomized_mac ? 'Private Wi-Fi address' : null)];
    const name = displayName(d).toLowerCase();
    if (d.hostname && d.hostname.toLowerCase() !== name && !d.hostname.toLowerCase().startsWith(name)) parts.push(d.hostname);
    return parts.filter(Boolean).join(' · ') || ' ';
}

function row(d) {
    const name = displayName(d);
    const offline = d.status !== 'online';
    const open = () => openDrawer(d.mac);
    const typeCell = !d.identified
        ? h('span', { class: 'skeleton', style: 'width:5rem', 'aria-label': 'Identifying' })
        : [d.type || 'Unknown', d.type && d.type !== 'Unknown' && d.confidence !== 'high' ? h('span', { class: 'conf', title: (d.evidence || []).join('\n') }, 'likely') : null];
    return h('tr', { class: `device${offline ? ' offline' : ''}${d.is_new ? ' is-new' : ''}`, 'data-mac': d.mac, onclick: (e) => { if (!e.target.closest('button, a')) open(); } },
        h('td', { class: 'cell-main' }, h('div', { class: 'cell-device' },
            h('span', { class: 'dev-icon' }, icon(d.identified ? d.type : null)),
            h('button', { type: 'button', class: 'open', 'aria-label': `${name}, details`, onclick: open },
                h('span', { class: 'dev-name' }, h('span', {}, name), tagsFor(d)),
                h('span', { class: 'dev-sub' }, subline(d))))),
        h('td', { class: 'ip', 'data-label': 'IP' }, d.ip || '—'),
        h('td', { class: 'type', 'data-label': 'Type' }, typeCell),
        h('td', { 'data-label': 'Status' }, h('span', { class: `status ${offline ? 'offline' : 'online'}` }, h('span', { class: 'dot' }), d.stale ? 'Last known' : offline ? 'Offline' : 'Online'),
            offline ? h('span', { class: 'lat' }, `Seen ${fmtAgo(d.last_seen)}`) : d.latency_ms != null ? h('span', { class: 'lat' }, `${d.latency_ms} ms`) : null),
        h('td', { class: 'recent' }, strip(d.presence)));
}

function strip(presence) {
    const p = presence || [];
    const seen = p.filter(Boolean).length;
    return h('span', { class: 'strip', role: 'img', 'aria-label': p.length ? `Seen in ${seen} of the last ${p.length} scans` : 'No scan history yet' },
        p.map((on) => h('i', { class: on ? 'on' : '' })));
}

function updateSortHeaders() {
    document.querySelectorAll('thead th').forEach((th) => {
        const b = th.querySelector('button.sort');
        if (!b) return;
        th.setAttribute('aria-sort', b.dataset.sort === state.sort.key ? (state.sort.dir === 1 ? 'ascending' : 'descending') : 'none');
    });
}

/* ------------------------------------------------------------------------------------------------ toasts & banners */
function toast(message, kind = 'info', ms = kind === 'error' ? 8000 : 3500) {
    const t = h('div', { class: `toast ${kind}` }, message);
    $('toasts').append(t);
    setTimeout(() => t.remove(), ms);
}

function banner(id, kind, message, ...actions) {
    removeBanner(id);
    const el = h('div', { class: `banner ${kind}`, 'data-id': id, role: kind === 'error' ? 'alert' : null },
        h('p', {}, message), h('div', { class: 'd-actions' }, actions));
    $('banners').append(el);
}
function removeBanner(id) { const el = $('banners').querySelector(`[data-id="${id}"]`); if (el) el.remove(); }
const btn = (label, onclick, variant = 'outline', size = 'sm') => h('button', { type: 'button', class: 'xu-btn xu-focus', 'data-variant': variant, 'data-size': size, onclick }, label);

/* ------------------------------------------------------------------------------------------------ scanning */
let progressTimer = null;
function setProgress(text, fraction) {
    $('progress').classList.remove('hidden');
    $('progressText').textContent = text;
    const bar = $('progress').querySelector('.bar');
    bar.classList.toggle('indeterminate', fraction == null);
    $('progressBar').style.width = fraction == null ? '' : `${Math.round(fraction * 100)}%`;
}

function upsert(device, { keepIdentity }) {
    const prev = state.devices.get(device.mac);
    if (prev && keepIdentity) {
        // Rescan: keep what we knew (type, services…) on screen until the fresh answer arrives instead of flickering.
        const { identified, ...rest } = device;
        state.devices.set(device.mac, { ...prev, ...rest, status: 'online' });
    } else {
        state.devices.set(device.mac, { ...prev, ...device });
    }
}

function handleEvent(ev, ctx) {
    switch (ev.event) {
        case 'start':
            state.info = { ...state.info, local_ip: ev.local_ip, gateway: ev.gateway };
            setProgress(`Finding devices on ${ev.range}…`, null);
            break;
        case 'device':
            upsert(ev.device, { keepIdentity: true });
            ctx.found++;
            setProgress(`Found ${ctx.found} device${ctx.found === 1 ? '' : 's'}…`, null);
            break;
        case 'discovered':
            setProgress(`Found ${ev.count} device${ev.count === 1 ? '' : 's'}. Identifying them…`, 0);
            break;
        case 'update':
            upsert(ev.device, { keepIdentity: false });
            setProgress(`Identifying devices (${ev.done} of ${ev.total})…`, ev.done / ev.total);
            break;
        case 'done':
            state.scanMeta = { range: state.scanMeta && state.scanMeta.range, seconds: ev.seconds, probes: ev.probes };
            break;
        case 'summary':
            ctx.summary = ev;
            state.devices = new Map([...ev.devices, ...ev.offline].map((d) => [d.mac, d]));
            state.scans += 1;
            break;
        case 'error':
            throw new ApiError('server', ev.detail);
    }
    render();
}

async function startScan({ auto = false } = {}) {
    if (state.scanning) return;
    const raw = $('ipRange').value.trim();
    setRangeError('');
    removeBanner('error');
    removeBanner('baseline');
    state.scanning = true;
    state.controller = new AbortController();
    state.scanMeta = { range: raw || (state.info && state.info.default_range) };
    localStorage.setItem('ns-range', raw);
    XU.setLoading($('scanBtn'), true, 'Scanning');
    $('stopBtn').classList.remove('hidden');
    setProgress('Starting…', null);
    const started = Date.now();
    clearInterval(progressTimer);
    progressTimer = setInterval(() => { $('progressTime').textContent = `${((Date.now() - started) / 1000).toFixed(0)}s`; }, 500);
    const skeletonTimer = setTimeout(() => { state.showSkeleton = state.devices.size === 0; render(); }, 300);
    const ctx = { found: 0, summary: null };
    let aborted = false;
    try {
        await streamScan(raw, (ev) => handleEvent(ev, ctx), state.controller.signal);
        if (!ctx.summary) throw new ApiError('network', 'The connection to the scanner was lost before the scan finished.');
        scanFinished(ctx.summary);
    } catch (e) {
        if (e.name === 'AbortError') { aborted = true; toast('Scan stopped'); }
        else scanFailed(e, auto);
    } finally {
        clearTimeout(skeletonTimer);
        clearInterval(progressTimer);
        state.scanning = false;
        state.showSkeleton = false;
        state.controller = null;
        XU.setLoading($('scanBtn'), false);
        $('stopBtn').classList.add('hidden');
        $('progress').classList.add('hidden');
        if (aborted) await loadHistory();   // a stopped scan is not recorded: show the stored picture again
        render();
        updateFootnote();
        scheduleAuto();
    }
}

function scanFinished(summary) {
    const fresh = summary.devices.filter((d) => d.is_new);
    if (summary.baseline) {
        banner('baseline', 'info', `First scan complete. These ${summary.devices.length} devices are now your baseline. Anything new that joins later will be flagged.`, btn('Got it', () => removeBanner('baseline'), 'ghost'));
    }
    if (fresh.length) {
        const names = fresh.map((d) => `${displayName(d)} (${d.ip})`).join(', ');
        banner('new', 'new', `${fresh.length} new device${fresh.length === 1 ? '' : 's'} joined your network: ${names}.`,
            btn('Show', () => setFilter('new')), btn('Trust all', () => trustMany(fresh)), btn('Dismiss', () => removeBanner('new'), 'ghost'));
        toast(`${fresh.length} new device${fresh.length === 1 ? '' : 's'} on your network`);
    } else {
        removeBanner('new');
    }
    $('progressText').textContent = '';
}

function scanFailed(e, auto) {
    if (e.kind === 'validation') {
        setRangeError(e.message);
        $('ipRange').focus();
        return;
    }
    if (auto) { $('autoRefresh').checked = false; toast('Auto-refresh paused because the last scan failed.', 'error'); }
    if (e.kind === 'busy') { banner('error', 'error', e.message, btn('Try again', () => startScan())); return; }
    const network = e.kind === 'network';
    banner('error', 'error', network
        ? "Can't reach the scanner. Is it still running? The devices below are from your last scan."
        : `The scan didn't finish. ${e.message || ''}`.trim(), btn('Try again', () => startScan()));
}

function setRangeError(msg) {
    const el = $('rangeError');
    el.textContent = msg;
    el.classList.toggle('hidden', !msg);
    if (msg) $('ipRange').setAttribute('aria-invalid', 'true'); else $('ipRange').removeAttribute('aria-invalid');
}

function updateFootnote() {
    const m = state.scanMeta;
    const last = Math.max(0, ...[...state.devices.values()].filter((d) => d.status === 'online' || d.last_seen).map((d) => d.last_seen || 0));
    if (!m || !m.seconds) {
        $('footnote').textContent = last ? `Showing your last scan (${fmtAgo(last)}). Press “Scan network” to refresh.` : '';
        return;
    }
    const p = m.probes || {};
    const names = (p.mdns || 0) + (p.ssdp || 0) + (p.netbios || 0);
    $('footnote').textContent = `Scanned ${m.range} in ${m.seconds} s. ` + (names
        ? `Devices that announced themselves: ${p.mdns || 0} via Bonjour/mDNS, ${p.ssdp || 0} via UPnP, ${p.netbios || 0} via NetBIOS.`
        : 'No device announced its own name this time, so names come from DNS and the vendor.');
}

function scheduleAuto() {
    clearTimeout(state.autoTimer);
    if (!$('autoRefresh').checked) return;
    state.autoTimer = setTimeout(function tick() {
        if (!$('autoRefresh').checked) return;
        if (state.scanning || document.hidden) { state.autoTimer = setTimeout(tick, 5000); return; }   // skip, never stack scans
        startScan({ auto: true });
    }, AUTO_REFRESH_MS);
}

/* ------------------------------------------------------------------------------------------------ history */
async function loadHistory() {
    try {
        const [info, hist] = await Promise.all([api('/api/info'), api('/api/devices')]);
        state.info = info;
        state.scans = info.scans;
        state.devices = new Map(hist.devices.map((d) => [d.mac, { ...d, stale: true }]));   // stored picture, not yet re-checked
        $('ipRange').placeholder = `Auto-detect (${info.default_range})`;
    } catch (e) {
        banner('error', 'error', e.kind === 'network' ? "Can't reach the scanner. Is it still running?" : e.message,
            btn('Retry', async () => { removeBanner('error'); await loadHistory(); render(); }));
    }
    state.historyLoaded = true;
    updateFootnote();
}

/* ------------------------------------------------------------------------------------------------ device actions */
async function patchDevice(mac, patch, { okMessage } = {}) {
    const prev = state.devices.get(mac);
    state.devices.set(mac, { ...prev, ...patch });            // optimistic: reflect it instantly
    render();
    try {
        const saved = await api(`/api/devices/${encodeURIComponent(mac)}`, { method: 'PATCH', body: patch });
        state.devices.set(mac, { ...state.devices.get(mac), name: saved.name, trusted: saved.trusted });
        if (okMessage) toast(okMessage);
        render();
        return true;
    } catch (e) {
        state.devices.set(mac, prev);                         // roll back and say so
        render();
        toast(`Couldn't save that change. ${e.message}`, 'error');
        return false;
    }
}

async function trustMany(devices) {
    await Promise.all(devices.map((d) => patchDevice(d.mac, { trusted: true })));
    for (const d of devices) state.devices.set(d.mac, { ...state.devices.get(d.mac), is_new: false });
    removeBanner('new');
    render();
    toast(`Marked ${devices.length} device${devices.length === 1 ? '' : 's'} as trusted`);
}

function openDrawer(mac) {
    state.drawerMac = mac;
    buildDrawer();
    const dlg = $('drawer');
    if (!dlg.open) dlg.showModal();
}

function fact(label, value, { copy } = {}) {
    if (value == null || value === '') return null;
    return [h('dt', {}, label), h('dd', {}, h('span', { class: copy ? 'mono' : '' }, String(value)),
        copy ? h('button', {
            type: 'button', class: 'xu-btn xu-focus copy', 'data-variant': 'ghost', 'data-size': 'sm', 'aria-label': `Copy ${label}`,
            onclick: async () => toast((await copyText(String(value))) ? `${label} copied` : `Couldn't copy ${label}`),
        }, 'Copy') : null)];
}

function buildDrawer() {
    const d = state.devices.get(state.drawerMac);
    const body = $('drawerBody');
    if (!d) { body.replaceChildren(); return; }
    const name = displayName(d);
    const online = d.status === 'online';
    const canProbe = online || d.stale;   // stored devices have not been re-checked yet, so probing them is how you find out
    const nameInput = h('input', { type: 'text', id: 'renameInput', value: d.name || '', maxlength: '40', placeholder: name, 'aria-label': 'Device name', autocomplete: 'off' });
    const saveName = async () => {
        const v = nameInput.value.trim();
        if (v === (d.name || '')) return;
        await patchDevice(d.mac, { name: v }, { okMessage: v ? `Renamed to “${v}”` : 'Name cleared' });
        buildDrawer();
    };
    const pingOut = h('div', { class: 'result hidden', role: 'status' });
    const portsOut = h('div', {});
    const portsTable = (ports) => ports.length
        ? h('table', { class: 'ports' }, h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Port'), h('th', { scope: 'col' }, 'Service'))),
            h('tbody', {}, ports.map((p) => h('tr', {}, h('td', { class: 'mono' }, p.port), h('td', {}, p.service || '—', p.risk ? h('div', { class: 'risk' }, `⚠ ${p.risk}`) : null)))))
        : h('p', { class: 'muted' }, 'No open ports found.');
    const showPorts = (ports, note) => portsOut.replaceChildren(...[portsTable(ports), note && h('p', { class: 'muted' }, note)].filter(Boolean));
    showPorts(d.ports || []);

    const act = async (button, label, fn) => {
        XU.setLoading(button, true, label);
        try { await fn(); } catch (e) { toast(e.message, 'error'); } finally { XU.setLoading(button, false); }
    };
    const pingBtn = btn('Ping', () => act(pingBtn, 'Pinging', async () => {
        const r = await api(`/api/ping?ip=${encodeURIComponent(d.ip)}`);
        pingOut.classList.remove('hidden');
        pingOut.textContent = r.received
            ? `${r.received}/${r.sent} replies · min ${r.min_ms} ms · avg ${r.avg_ms} ms · max ${r.max_ms} ms`
            : `No reply (${r.loss_pct}% loss). It may be asleep or blocking ping.`;
    }));
    const portBtn = btn('Scan well-known ports', () => act(portBtn, 'Scanning ports', async () => {
        const r = await api(`/api/ports?ip=${encodeURIComponent(d.ip)}`);
        showPorts(r.ports, `Checked ${r.scanned} well-known ports in ${r.seconds} s. Devices that ignore rapid connection attempts (routers especially) can still hide a port.`);
    }));
    const wakeBtn = btn('Wake up', () => act(wakeBtn, 'Sending', async () => {
        await api('/api/wol', { method: 'POST', body: { mac: d.mac } });
        toast('Wake-up signal sent. The device may take a few seconds to appear. Scan again to check.');
    }));

    const forgetZone = h('div', { class: 'danger-zone' });
    const forgetBtn = btn('Remove from history', () => {
        const removeNow = btn('Remove', async () => {
            try {
                await api(`/api/devices/${encodeURIComponent(d.mac)}`, { method: 'DELETE' });
                state.devices.delete(d.mac);
                $('drawer').close();
                render();
                toast(`Removed “${name}”`);
            } catch (e) { toast(e.message, 'error'); }
        }, 'solid');
        removeNow.setAttribute('data-danger', '');
        forgetZone.replaceChildren(h('div', { class: 'd-actions' },
            h('span', {}, `Remove “${name}” and its history? This can't be undone.`),
            removeNow, btn('Cancel', () => forgetZone.replaceChildren(forgetBtn), 'ghost')));
        removeNow.focus();
    });
    forgetBtn.setAttribute('data-danger', '');
    forgetZone.append(forgetBtn);

    const trustSwitch = h('label', { class: 'xu-sw-field' },
        h('span', { class: 'xu-sw', 'data-shape': 'refined', 'data-size': 'md', 'data-labels': 'true' },
            h('input', {
                type: 'checkbox', role: 'switch', class: 'xu-focus', checked: d.trusted,
                onchange: (e) => patchDevice(d.mac, { trusted: e.target.checked }, { okMessage: e.target.checked ? 'Marked as trusted' : 'No longer trusted' }).then(buildDrawer),
            }),
            h('span', { class: 'xu-sw-track', 'aria-hidden': 'true' }, h('span', { class: 'xu-sw-track-fx' })),
            h('span', { class: 'xu-sw-label xu-sw-on', 'aria-hidden': 'true' }, 'ON'),
            h('span', { class: 'xu-sw-label xu-sw-off', 'aria-hidden': 'true' }, 'OFF'),
            h('span', { class: 'xu-sw-thumb', 'aria-hidden': 'true' }, h('span', { class: 'xu-sw-thumb-core' }))),
        h('span', { class: 'xu-sw-text' }, h('b', {}, 'Trusted device'), h('small', {}, 'You know this device. It will not be flagged as new.')));

    const sections = [
        h('div', { class: 'd-head' },
            h('span', { class: 'dev-icon' }, icon(d.identified ? d.type : null)),
            h('div', { class: 'd-title' }, h('h2', { id: 'drawerTitle' }, name), h('div', { class: 'd-tags' }, tagsFor(d),
                h('span', { class: `status ${online ? 'online' : 'offline'}` }, h('span', { class: 'dot' }), online ? 'Online' : d.stale ? `Last known · seen ${fmtAgo(d.last_seen)}` : `Offline · last seen ${fmtAgo(d.last_seen)}`))),
            h('button', { type: 'button', class: 'xu-btn xu-focus d-close', 'data-variant': 'ghost', 'data-size': 'sm', onclick: () => $('drawer').close() }, 'Close')),
        h('form', { class: 'd-section', onsubmit: (e) => { e.preventDefault(); saveName(); } },
            h('h3', {}, 'Name'), h('div', { class: 'rename' }, nameInput, h('button', { type: 'submit', class: 'xu-btn xu-focus', 'data-variant': 'soft', 'data-size': 'md' }, 'Save'))),
        h('div', { class: 'd-section' }, h('h3', {}, 'Identity'), h('dl', { class: 'facts' },
            fact('IP address', d.ip, { copy: true }), fact('MAC address', d.mac, { copy: true }),
            fact('Address type', d.randomized_mac ? 'Private (randomized), common on phones' : 'Hardware address'),
            fact('Vendor', d.vendor), fact('Maker', d.manufacturer), fact('Model', d.model), fact('Hostname', d.hostname),
            fact('Announced name', d.friendly_name), fact('Windows name', d.netbios_name), fact('Web page', d.http_title), fact('Web server', d.http_server),
            fact('Operating system', d.os), fact('Round-trip', d.latency_ms != null ? `${d.latency_ms} ms` : null), fact('TTL', d.ttl),
            fact('First seen', fmtDateTime(d.first_seen)), fact('Last seen', online ? 'Now' : fmtDateTime(d.last_seen)))),
        d.identified ? h('div', { class: 'd-section' }, h('h3', {}, `Looks like: ${d.type || 'Unknown'}${d.confidence ? ` (${d.confidence} confidence)` : ''}`),
            (d.evidence || []).length
                ? h('ul', { class: 'evidence' }, d.evidence.map((e) => h('li', {}, e)))
                : h('p', { class: 'muted' }, 'Not enough signals to say what this is. Rename it so you remember.')) : null,
        (d.services || []).length ? h('div', { class: 'd-section' }, h('h3', {}, 'Announces'), h('div', { class: 'chips' }, d.services.map((s) => h('span', { class: 'chip' }, s)))) : null,
        h('div', { class: 'd-section' }, h('h3', {}, 'Open ports'), portsOut,
            canProbe ? h('div', { class: 'd-actions' }, portBtn) : h('p', { class: 'muted' }, 'This device did not answer the last scan, so there is nothing to probe. Use Wake up or scan again.')),
        h('div', { class: 'd-section' }, h('h3', {}, 'Tools'), h('div', { class: 'd-actions' }, d.ip ? pingBtn : null, wakeBtn), pingOut),
        h('div', { class: 'd-section' }, h('h3', {}, 'Trust'), trustSwitch),
        forgetZone,
    ];
    body.replaceChildren(...sections.filter(Boolean));   // optional sections are null when empty; replaceChildren would print "null"
}

/* ------------------------------------------------------------------------------------------------ controls */
function setFilter(f) {
    state.filter = f;
    document.querySelectorAll('#filters button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.filter === f)));
    render();
}

$('scanForm').addEventListener('submit', (e) => { e.preventDefault(); startScan(); });
$('stopBtn').addEventListener('click', () => state.controller && state.controller.abort());
$('filters').addEventListener('click', (e) => { const b = e.target.closest('button[data-filter]'); if (b) setFilter(b.dataset.filter); });
$('search').addEventListener('input', debounce((e) => { state.query = e.target.value; render(); }, 150));
$('clearFilters').addEventListener('click', () => { $('search').value = ''; state.query = ''; setFilter('all'); $('search').focus(); });
$('showOffline').addEventListener('change', (e) => { state.showOffline = e.target.checked; render(); });
$('autoRefresh').addEventListener('change', (e) => {
    if (e.target.checked) { toast('Auto-refresh on: rescanning every 30 seconds'); startScan({ auto: true }); } else { clearTimeout(state.autoTimer); }
});
document.querySelectorAll('button.sort').forEach((b) => b.addEventListener('click', () => {
    state.sort = state.sort.key === b.dataset.sort ? { key: b.dataset.sort, dir: -state.sort.dir } : { key: b.dataset.sort, dir: 1 };
    render();
}));
document.querySelectorAll('button[data-export]').forEach((b) => b.addEventListener('click', () => {
    const link = h('a', { href: `/api/export?format=${b.dataset.export}`, download: '' });
    document.body.append(link);
    link.click();
    link.remove();
}));
$('drawer').addEventListener('click', (e) => { if (e.target === $('drawer')) $('drawer').close(); });   // click on the backdrop
$('drawer').addEventListener('close', () => { state.drawerMac = null; });

$('themeToggle').setAttribute('aria-pressed', String(document.documentElement.getAttribute('data-xu-theme') === 'dark'));
$('themeToggle').addEventListener('pressedchange', (e) => {
    const dark = e.detail.pressed;
    document.documentElement.setAttribute('data-xu-theme', dark ? 'dark' : 'light');
    localStorage.setItem('ns-theme', dark ? 'dark' : 'light');
});

window.addEventListener('online', () => removeBanner('error'));

/* ------------------------------------------------------------------------------------------------ start */
$('ipRange').value = localStorage.getItem('ns-range') || '';
if (DEMO) {
    // Static hosting has no scanner behind it, so say so up front and hide what needs a server.
    document.querySelectorAll('[data-export]').forEach((b) => b.classList.add('hidden'));
    banner('demo', 'info', 'Demo with sample data. This page cannot scan your network. To scan your real LAN, run the app on your own computer (see the README on GitHub).');
}
loadHistory().then(render);
