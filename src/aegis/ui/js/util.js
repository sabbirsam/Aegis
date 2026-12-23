/* Helpers: DOM builder, icons, formatting. All text goes through textContent (paths are untrusted). */
(function () {
  'use strict';
  const A = (window.Aegis = window.Aegis || {});
  const SVGNS = 'http://www.w3.org/2000/svg';

  const circ = (cx, cy, r) => `M${cx - r} ${cy}a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`;
  /* gear outline: n teeth, outer radius ro, inner ri */
  function gear(cx, cy, ro, ri, n) {
    const st = 2 * Math.PI / n; const pts = [];
    for (let i = 0; i < n; i++) {
      const a = i * st;
      [[ri, a - st * .32], [ro, a - st * .17], [ro, a + st * .17], [ri, a + st * .32]].forEach((p) => pts.push((cx + p[0] * Math.cos(p[1])).toFixed(2) + ' ' + (cy + p[0] * Math.sin(p[1])).toFixed(2)));
    }
    return 'M' + pts.join('L') + 'z';
  }
  const SH = 'M12 2.8l7.5 2.8v6.2c0 4.4-3.1 7.6-7.5 9.2-4.4-1.6-7.5-4.8-7.5-9.2V5.6z';
  const ICONS = {
    overview: 'M4 4h7v9H4z M4 16h7v4H4z M14 4h6v4h-6z M14 11h6v9h-6z',
    scan: circ(10.5, 10.5, 6.5) + 'M15.5 15.5L21 21',
    update: 'M20 12a8 8 0 0 0-14-5.3 M4 4v4h4 M4 12a8 8 0 0 0 14 5.3 M20 20v-4h-4',
    tools: 'M3 8h18v12H3z M9 8V5h6v3 M3 13h18 M11 13v2h2v-2',
    setup: gear(12, 12, 9.5, 7.6, 8) + circ(12, 12, 3),
    help: circ(12, 12, 9) + 'M9.6 9.4a2.6 2.6 0 1 1 3.6 2.4c-.8.4-1.2.9-1.2 1.8 M12 16.8v.01',
    account: circ(12, 12, 9) + circ(12, 9.8, 3) + 'M6.2 18.2c1.3-2.3 3.4-3.4 5.8-3.4s4.5 1.1 5.8 3.4',
    warn: 'M12 3.8l9.5 16.4h-19z M12 10v4.6 M12 17.4v.01',
    chevR: 'M9 5l7 7-7 7', chevD: 'M5 9l7 7 7-7', chevL: 'M15 5l-7 7 7 7',
    logs: 'M6 3h9l4 4v14H6z M15 3v4h4 M9 11h7 M9 14h7 M9 17h4',
    report: 'M5 3h10l4 4v4 M5 3v18h6 M8 8h5 M8 11h3 M8 14h2 M16 13l4 1.5v3c0 2.3-1.8 3.7-4 4.5-2.2-.8-4-2.2-4-4.5v-3z',
    processes: 'M3 4h18v16H3z M5.5 12.5h3.5l2-5 3 9 2-4h3',
    connections: 'M9 3h6v5H9z M12 8v4 M5 12h14 M5 12v3 M19 12v3 M12 12v3 M2.5 15h5v5h-5z M9.5 15h5v5h-5z M16.5 15h5v5h-5z',
    inspector: circ(12, 12, 9) + 'M12 12l4.2-3.6 M12 3.2v2 M3.2 12h2 M18.8 12h2 M6 6l1.4 1.4 M18 6l-1.4 1.4 M8.5 17h7',
    clock: circ(12, 12, 9) + 'M12 6.5V12l3.5 2',
    cleaner: 'M19 3l-7.5 7.5 M9.5 9.5l5 5 M9.5 9.5L5 14c-1 1-1.2 3-1 6 3 .2 5-.1 6-1l4.5-4.5 M7 15.5l1.5 1.5',
    netinspector: 'M2.5 9a13 13 0 0 1 19 0 M5.5 12.2a8.5 8.5 0 0 1 8-2.3 M8.5 15.3a4.2 4.2 0 0 1 3-1.3 M10.5 18.5v.01' + circ(17, 16.5, 3.2) + 'M19.4 18.9L22 21.5',
    quarantine: circ(12, 12, 9) + circ(12, 12, 2.2) + 'M12 9.8V3.5 M10.1 13.1L4.6 16.2 M13.9 13.1l5.5 3.1',
    folderGuard: 'M3 6h6l2 2h10v4 M3 6v13h8 M14 12.5l4-1.5 4 1.5v3c0 2.4-1.8 3.8-4 4.5-2.2-.7-4-2.1-4-4.5z',
    secure: 'M6 11h12v9H6z M8 11V8a4 4 0 0 1 8 0v3 M12 14.5v2.2',
    rollback: 'M4 12a8 8 0 1 0 2.6-5.9 M4 4v4.5h4.5 M12 8v4.5l3 1.5',
    pcShield: SH + 'M8.5 9h7v5h-7z M10.5 16.3h3',
    webShield: SH + circ(12, 12, 3.6) + 'M8.4 12h7.2 M12 8.4c-1.3 1.4-1.3 5.8 0 7.2 M12 8.4c1.3 1.4 1.3 5.8 0 7.2',
    netShield: SH + 'M10.5 8.2h3v2.4h-3z M12 10.6v1.6 M8.6 12.2h6.8 M8.6 12.2v1.4 M15.4 12.2v1.4 M12 12.2v1.4 M7.9 13.6h1.5v1.8H7.9z M11.2 13.6h1.5v1.8h-1.5z M14.6 13.6h1.5v1.8h-1.5z',
    toolsShield: SH + 'M8.5 9.5h7v5.5h-7z M10.5 9.5V8.2h3v1.3 M8.5 12.2h7',
    lifebuoy: circ(12, 12, 9) + circ(12, 12, 3.8) + 'M5.6 5.6l3.7 3.7 M18.4 5.6l-3.7 3.7 M5.6 18.4l3.7-3.7 M18.4 18.4l-3.7-3.7',
    bulb: 'M9.5 18h5 M10.5 21h3 M12 3a6 6 0 0 0-3.6 10.8c.7.5 1.1 1.2 1.1 2.2h5c0-1 .4-1.7 1.1-2.2A6 6 0 0 0 12 3z M12 .8v.01 M3.5 4l1 1 M20.5 4l-1 1',
    ext: 'M14 4h6v6 M20 4l-9 9 M18 14v6H4V6h6',
    theme: circ(12, 12, 8),
    minus: 'M5 14h14', max: 'M6 6h12v12H6z', winRestore: 'M9 6h9v9 M6 9h9v9H6z',
    list: 'M8 6h12 M8 12h12 M8 18h12 M4 6v.01 M4 12v.01 M4 18v.01',
    user: circ(12, 8, 3.5) + 'M5 20c1-4 3.8-6 7-6s6 2 7 6',
    folderOpen: 'M3 7h6l2 2h10v10H3z',
    threats: 'M12 4l9 16H3z M12 10v4 M12 17v.01',
    check: 'M5 12l4 4 10-10',
    x: 'M6 6l12 12 M18 6L6 18',
    plus: 'M12 5v14 M5 12h14',
    folder: 'M3 6h6l2 2h10v11H3z',
    file: 'M6 3h8l4 4v14H6z M14 3v4h4',
    play: 'M8 5l11 7-11 7z',
    pause: 'M8 5v14 M16 5v14',
    stop: 'M6 6h12v12H6z',
    trash: 'M4 7h16 M9 7V4h6v3 M6 7l1 13h10l1-13',
    download: 'M12 4v11 M7 11l5 5 5-5 M5 20h14',
    upload: 'M12 16V5 M7 9l5-5 5 5 M5 20h14',
    info: circ(12, 12, 9) + 'M12 11v5 M12 8v.01',
    alert: circ(12, 12, 9) + 'M12 7v6 M12 16v.01',
    globe: circ(12, 12, 9) + 'M3 12h18 M12 3c3 3 3 15 0 18 M12 3c-3 3-3 15 0 18',
    wall: 'M3 5h18v14H3z M3 10h18 M3 15h18 M9 5v5 M15 10v5 M9 15v4',
    cpu: 'M7 7h10v10H7z M10 10h4v4h-4z M9 3v4 M15 3v4 M9 17v4 M15 17v4 M3 9h4 M3 15h4 M17 9h4 M17 15h4',
    eye: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z' + circ(12, 12, 3),
    lock: 'M6 11h12v9H6z M8 11V8a4 4 0 0 1 8 0v3',
    copy: 'M8 8h11v12H8z M5 16V4h11',
    wifiOff: 'M3 3l18 18 M5 10a11 11 0 0 1 4-2 M19 10a11 11 0 0 0-3-2 M8.5 14a6 6 0 0 1 3-1 M12 18v.01',
    protection: SH,
    shieldCheck: SH + 'M8.6 12l2.4 2.4 4.4-4.8',
    shieldAlert: SH + 'M12 8v4.5 M12 15.5v.01',
    shieldX: SH + 'M9.5 9.5l5 5 M14.5 9.5l-5 5',
    edit: 'M4 20h4L19 9l-4-4L4 16z M13 7l4 4',
    power: 'M12 3v8 M6.8 6.8a8 8 0 1 0 10.4 0',
    chart: 'M4 20h16 M7 20v-7 M12 20V6 M17 20v-10',
    repo: circ(6.5, 5.5, 2.3) + circ(6.5, 18.5, 2.3) + circ(17.5, 8, 2.3) + 'M6.5 7.8v8.4 M17.5 10.3c0 4-5 4.2-10.8 6.2'
  };
  /* aliases for names used by older views */
  ICONS.search = ICONS.scan; ICONS.updates = ICONS.update; ICONS.schedules = ICONS.clock; ICONS.reports = ICONS.report;
  ICONS.settings = ICONS.setup; ICONS.chevron = ICONS.chevR;
  ICONS.restore = 'M9 14L4 9l5-5 M4 9h10a6 6 0 0 1 0 12h-3';
  const FILLED = { theme: 'M12 4a8 8 0 0 1 0 16z' };
  function icon(name, size) {
    const s = size || 16;
    const svg = document.createElementNS(SVGNS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', s); svg.setAttribute('height', s);
    svg.setAttribute('fill', 'none'); svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.5'); svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round'); svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false'); svg.setAttribute('class', 'ic');
    const p = document.createElementNS(SVGNS, 'path');
    p.setAttribute('d', ICONS[name] || ICONS.info);
    svg.appendChild(p);
    if (FILLED[name]) {
      const f = document.createElementNS(SVGNS, 'path');
      f.setAttribute('d', FILLED[name]); f.setAttribute('fill', 'currentColor');
      svg.appendChild(f);
    }
    return svg;
  }

  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) for (const k in attrs) {
      const v = attrs[k];
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'value') el.value = v;
      else if (k === 'checked' || k === 'disabled' || k === 'hidden' || k === 'selected') { if (v) el[k] = true; }
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, v);
    }
    append(el, kids);
    return el;
  }
  function append(el, kids) {
    for (const k of kids) {
      if (k === null || k === undefined || k === false) continue;
      if (Array.isArray(k)) append(el, k);
      else if (k instanceof Node) el.appendChild(k);
      else el.appendChild(document.createTextNode(String(k)));
    }
  }
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }

  const F = {
    bytes(n) {
      if (n === undefined || n === null || isNaN(n)) return '–';
      const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; n = Number(n);
      while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
      return (i === 0 ? n : n.toFixed(n >= 100 ? 0 : 1)) + ' ' + u[i];
    },
    num(n) { return n === undefined || n === null ? '–' : Number(n).toLocaleString('en-US'); },
    date(v) {
      if (!v) return '–';
      const d = new Date(typeof v === 'number' && v < 1e12 ? v * 1000 : v);
      if (isNaN(d)) return String(v);
      return d.toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
    },
    dshort(v) {
      const d = new Date(v); if (isNaN(d)) return String(v || '–');
      return d.toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
    },
    ago(v) {
      if (!v) return 'never';
      const d = new Date(typeof v === 'number' && v < 1e12 ? v * 1000 : v);
      if (isNaN(d)) return String(v);
      const s = Math.round((d - Date.now()) / 1000);
      const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
      const a = Math.abs(s);
      if (a < 60) return rtf.format(Math.round(s), 'second');
      if (a < 3600) return rtf.format(Math.round(s / 60), 'minute');
      if (a < 86400) return rtf.format(Math.round(s / 3600), 'hour');
      return rtf.format(Math.round(s / 86400), 'day');
    },
    dur(sec) {
      sec = Math.max(0, Math.round(sec || 0));
      const hr = Math.floor(sec / 3600); if (hr) return hr + 'h ' + String(Math.floor(sec % 3600 / 60)).padStart(2, '0') + 'm';
      const m = Math.floor(sec / 60), s = sec % 60;
      return m ? m + 'm ' + String(s).padStart(2, '0') + 's' : s + 's';
    },
    mid(p, max) {
      p = String(p || ''); max = max || 72;
      if (p.length <= max) return p;
      const keep = max - 1, head = Math.ceil(keep * 0.4), tail = keep - head;
      return p.slice(0, head) + '…' + p.slice(-tail);
    },
    short(hash) { return hash ? hash.slice(0, 12) + '…' + hash.slice(-6) : '–'; },
    cap(s) { s = String(s || ''); return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase(); },
    next(sched) { return sched.next_run ? F.date(sched.next_run) : '–'; }
  };

  A.U = { h, icon, $, $$, clear, F, ICONS };
})();
