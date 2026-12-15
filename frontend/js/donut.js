// Device-type donut as plain SVG (no chart library, so the page works fully offline).
const NS = 'http://www.w3.org/2000/svg';
// Categorical hues with enough contrast on both the light and dark surface; colour is never the only cue (legend has counts).
// Each device type keeps its colour from scan to scan (rank-based colours would shuffle as counts change).
const TYPE_ORDER = ['Router', 'Phone', 'Computer', 'TV / Streaming', 'Smart speaker', 'Printer', 'Game console', 'Smart home / IoT', 'Server / NAS', 'Network device', 'Unknown', 'Identifying…'];
export const PALETTE = ['#4f7cff', '#1fb5a3', '#f0a030', '#e5658a', '#8b6cf0', '#5fbf52', '#d9774c', '#4aa3e0', '#c58bd9', '#b8a54a'];
const NEUTRAL = '#98a0a8';   // unidentified devices

export function renderDonut(container, legend, counts) {
    const colorOf = (type) => { const i = TYPE_ORDER.indexOf(type); return i < 0 || i >= PALETTE.length ? NEUTRAL : PALETTE[i]; };
    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1] || TYPE_ORDER.indexOf(a[0]) - TYPE_ORDER.indexOf(b[0]));
    const total = entries.reduce((n, [, c]) => n + c, 0);
    container.replaceChildren();
    legend.replaceChildren();
    container.setAttribute('aria-label', total ? `Devices by type: ${entries.map(([t, c]) => `${c} ${t}`).join(', ')}` : 'No devices');

    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 42 42');
    const ring = (color, dash, offset, title) => {
        const c = document.createElementNS(NS, 'circle');
        c.setAttribute('cx', '21'); c.setAttribute('cy', '21'); c.setAttribute('r', '15.9155');
        c.setAttribute('fill', 'none'); c.setAttribute('stroke', color); c.setAttribute('stroke-width', '5.5');
        c.setAttribute('stroke-dasharray', dash); c.setAttribute('stroke-dashoffset', offset);
        if (title) { const t = document.createElementNS(NS, 'title'); t.textContent = title; c.append(t); }
        return c;
    };
    svg.append(ring('var(--xu-surface-2)', '100 0', '0'));
    let acc = 25; // start at 12 o'clock
    entries.forEach(([type, count], i) => {
        const pct = (count / total) * 100;
        const gap = entries.length > 1 ? 0.6 : 0;
        svg.append(ring(colorOf(type), `${Math.max(pct - gap, 0.1)} ${100 - Math.max(pct - gap, 0.1)}`, String(acc), `${type}: ${count}`));
        acc -= pct;
        const li = document.createElement('li');
        const sw = document.createElement('i'); sw.style.background = colorOf(type);
        const name = document.createElement('span'); name.textContent = type;
        const n = document.createElement('b'); n.textContent = count;
        li.append(sw, name, n);
        legend.append(li);
    });
    const label = (cls, y, text) => { const t = document.createElementNS(NS, 'text'); t.setAttribute('class', cls); t.setAttribute('x', '21'); t.setAttribute('y', y); t.setAttribute('text-anchor', 'middle'); t.textContent = text; return t; };
    svg.append(label('total', '22.5', String(total)), label('total-sub', '27.5', 'devices'));
    container.append(svg);
}
