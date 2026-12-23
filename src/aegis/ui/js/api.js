/* API client. Bearer token from window.__AEGIS_TOKEN__. Falls back to js/mock.js (?mock=1, file://, or on request). */
(function () {
  'use strict';
  const A = (window.Aegis = window.Aegis || {});
  const qs = new URLSearchParams(location.search);

  class ApiError extends Error {
    constructor(msg, status, code, nextPhase) { super(msg); this.status = status; this.code = code; this.nextPhase = !!nextPhase; }
    get offline() { return this.status === 0; }
    get needsAdmin() { return this.code === 'needs_admin' || (this.status === 403 && !this.code); }
    get unsupported() { return this.status === 501 || this.nextPhase; }
  }

  const api = {
    mock: false,
    token: window.__AEGIS_TOKEN__ || qs.get('token') || '',
    ApiError,

    async request(method, path, body, opt) {
      opt = opt || {};
      if (api.mock) return A.mock.handle(method, path, body, opt);
      const headers = { Accept: 'application/json' };
      if (api.token) headers.Authorization = 'Bearer ' + api.token;
      let payload;
      if (body instanceof FormData) payload = body;
      else if (body !== undefined) { headers['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
      let res;
      try { res = await fetch('/api' + path, { method, headers, body: payload }); }
      catch (e) { throw new ApiError('Backend not reachable', 0); }
      if (!res.ok) {
        let d = null; try { d = await res.json(); } catch (e) { /* not json */ }
        const m = d && (d.message || d.detail || d.error);
        throw new ApiError(typeof m === 'string' ? m : (res.statusText || 'Request failed'), res.status, d && (d.code || d.error), d && d.next_phase);
      }
      if (opt.blob) return res.blob();
      const ct = res.headers.get('content-type') || '';
      return ct.includes('json') ? res.json() : res.text();
    },
    get(p, o) { return api.request('GET', p, undefined, o); },
    post(p, b, o) { return api.request('POST', p, b === undefined ? {} : b, o); },
    put(p, b, o) { return api.request('PUT', p, b, o); },
    del(p, o) { return api.request('DELETE', p, undefined, o); },

    /* Accepts either [..] or {items:[..]} */
    async list(p) {
      const d = await api.get(p);
      if (Array.isArray(d)) return d;
      if (d && Array.isArray(d.items)) return d.items;
      return [];
    },

    /* Live events. Returns a close function. */
    events(onEvent, onState) {
      if (api.mock) return A.mock.subscribe(onEvent);
      let es, closed = false;
      const open = () => {
        const url = '/api/events' + (api.token ? '?token=' + encodeURIComponent(api.token) : '');
        es = new EventSource(url);
        es.onopen = () => onState && onState(true);
        es.onerror = () => { onState && onState(false); };
        es.onmessage = (m) => {
          try { onEvent(JSON.parse(m.data)); } catch (e) { onEvent({ type: 'info', message: m.data }); }
        };
        ['detection', 'scan', 'quarantine', 'update', 'protection', 'status'].forEach((n) =>
          es.addEventListener(n, (m) => {
            try { const d = JSON.parse(m.data); d.type = d.type || n; onEvent(d); } catch (e) { /* ignore */ }
          }));
      };
      open();
      return () => { closed = true; if (es) es.close(); };
    },

    /* Download an export through the authenticated channel. */
    async download(path, filename) {
      const blob = await api.request('GET', path, undefined, { blob: true });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    },

    /* 'live' | 'mock' | 'offline' */
    async init() {
      if (qs.get('mock') === '1') { api.mock = true; return 'mock'; }
      try { await api.get('/status'); return 'live'; }
      catch (e) {
        if (e.offline && location.protocol === 'file:') { api.mock = true; return 'mock'; }
        if (e.offline) return 'offline';
        return 'live'; // reachable but errored (401/403/500): views show their own error states
      }
    }
  };
  A.api = api;
})();
