import { DEMO, demoApi, demoStream } from './demo.js';

export class ApiError extends Error {
    constructor(kind, message, status) { super(message); this.kind = kind; this.status = status; }
}

const kindOf = (status) => ({ 409: 'busy', 422: 'validation', 429: 'busy', 404: 'notFound', 403: 'forbidden', 415: 'forbidden' }[status] || (status >= 500 ? 'server' : 'http'));

async function toError(resp) {
    let detail = resp.statusText;
    try { detail = (await resp.json()).detail || detail; } catch { /* body was not JSON */ }
    return new ApiError(kindOf(resp.status), typeof detail === 'string' ? detail : 'Request failed.', resp.status);
}

// Demo mode (static GitHub Pages site): answer from the in-browser sample data instead of a server.
const demoError = (e) => (e.demoStatus ? new ApiError(kindOf(e.demoStatus), e.message, e.demoStatus) : e);

export async function api(path, { method = 'GET', body, signal } = {}) {
    if (DEMO) {
        try { return await demoApi(path, { method, body }); } catch (e) { throw demoError(e); }
    }
    let resp;
    try {
        resp = await fetch(path, {
            method, signal, cache: 'no-store',
            // The server requires a JSON content type on every write (a CSRF guard), including bodiless DELETEs.
            headers: method === 'GET' ? undefined : { 'Content-Type': 'application/json' },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
    } catch (e) {
        if (e.name === 'AbortError') throw e;
        throw new ApiError('network', "Can't reach the scanner. Is it still running?");
    }
    if (!resp.ok) throw await toError(resp);
    return resp.json();
}

// Reads the Server-Sent-Events scan with fetch (not EventSource) so HTTP errors such as 409/422 keep their message.
export async function streamScan(range, onEvent, signal) {
    if (DEMO) {
        try { return await demoStream(range, onEvent, signal); } catch (e) { throw demoError(e); }
    }
    let resp;
    try {
        resp = await fetch('/api/scan/stream' + (range ? `?ip_range=${encodeURIComponent(range)}` : ''), { signal, cache: 'no-store' });
    } catch (e) {
        if (e.name === 'AbortError') throw e;
        throw new ApiError('network', "Can't reach the scanner. Is it still running?");
    }
    if (!resp.ok) throw await toError(resp);
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    try {
        for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            let cut;
            while ((cut = buffer.indexOf('\n\n')) >= 0) {
                const chunk = buffer.slice(0, cut);
                buffer = buffer.slice(cut + 2);
                const line = chunk.split('\n').find((l) => l.startsWith('data:'));
                if (line) onEvent(JSON.parse(line.slice(5)));
            }
        }
    } catch (e) {
        if (e.name === 'AbortError') throw e;
        throw new ApiError('network', 'The connection to the scanner was lost during the scan.');
    }
}
