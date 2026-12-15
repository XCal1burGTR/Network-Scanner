// Small helpers. `h()` builds DOM with textContent only: device names, hostnames and page titles come from
// other machines on the LAN and must never be parsed as HTML.
export function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
        if (v == null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : v);
    }
    const add = (kid) => {
        if (kid == null || kid === false) return;
        if (Array.isArray(kid)) kid.forEach(add);
        else el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    };
    kids.forEach(add);
    return el;
}

// Static, hand-written SVG (24x24, stroke icons). Safe to parse as markup because no device data is involved.
const ICONS = {
    router: '<rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 17h.01M11 17h.01M8 14 6 8M16 14l2-6"/>',
    phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
    computer: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
    tv: '<rect x="3" y="6" width="18" height="12" rx="2"/><path d="m8 3 4 3 4-3"/>',
    speaker: '<rect x="6" y="2.5" width="12" height="19" rx="3"/><circle cx="12" cy="14.5" r="3"/><path d="M12 7.5h.01"/>',
    printer: '<path d="M7 9V3h10v6"/><rect x="3" y="9" width="18" height="8" rx="2"/><rect x="7" y="14" width="10" height="7" rx="1"/>',
    console: '<rect x="2.5" y="7" width="19" height="10" rx="5"/><path d="M7 10v4M5 12h4M15.5 11h.01M18 13h.01"/>',
    iot: '<rect x="7" y="7" width="10" height="10" rx="2"/><path d="M10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4"/>',
    server: '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 7h.01M7 17h.01"/>',
    network: '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="m11 7.3-5 9.4M13 7.3l5 9.4M7.5 19h9"/>',
    unknown: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 17h.01"/>',
};
const TYPE_ICON = {
    'Router': 'router', 'Phone': 'phone', 'Computer': 'computer', 'TV / Streaming': 'tv', 'Smart speaker': 'speaker',
    'Printer': 'printer', 'Game console': 'console', 'Smart home / IoT': 'iot', 'Server / NAS': 'server', 'Network device': 'network',
};

export function icon(type) {
    const span = document.createElement('span');
    span.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[TYPE_ICON[type] || 'unknown']}</svg>`;
    return span.firstChild;
}

export function fmtAgo(ts) {
    if (!ts) return 'never';
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 45) return 'just now';
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
}

export function fmtDateTime(ts) {
    return ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';
}

export function ipKey(ip) {
    return (ip || '0.0.0.0').split('.').reduce((n, p) => n * 256 + (parseInt(p, 10) || 0), 0);
}

export function displayName(d) {
    if (d.name) return d.name;
    if (d.friendly_name) return d.friendly_name;
    if (d.hostname) return d.hostname.replace(/\.(lan|local|home|localdomain|local\.html)$/i, '');
    if (d.netbios_name) return d.netbios_name;
    if (d.vendor) return `${d.vendor.split(/[ ,]/).slice(0, 2).join(' ')} device`;
    return d.randomized_mac ? 'Device with private address' : 'Unknown device';
}

export function debounce(fn, ms) {
    let t;
    return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

export async function copyText(text) {
    try {
        await navigator.clipboard.writeText(text);
        return true;
    } catch {
        const ta = h('textarea', { 'aria-hidden': 'true', style: 'position:fixed;opacity:0' });
        ta.value = text;
        document.body.append(ta);
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        return ok;
    }
}
