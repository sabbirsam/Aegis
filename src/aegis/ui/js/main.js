/* Shell: routing, nav with badges, top bar (theme + window buttons), live events. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, $, clear } = A.U;
  const C = A.C;
  const qs = new URLSearchParams(location.search);

  /* ---------- theme ---------- */
  A.theme = function () { let t = 'light'; try { t = localStorage.getItem('aegis.theme') || 'light'; } catch (e) { /* ignore */ } return t === 'dark' ? 'dark' : 'light'; };
  A.applyTheme = function () { document.documentElement.setAttribute('data-theme', A.theme()); };
  A.setTheme = function (t) { try { localStorage.setItem('aegis.theme', t); } catch (e) { /* ignore */ } A.applyTheme(); };
  A.applyTheme();

  const NAV = [
    ['overview', 'Overview', 'overview'], ['scan', 'Computer scan', 'scan'], ['update', 'Update', 'update'],
    ['tools', 'Tools', 'tools'], ['setup', 'Setup', 'setup'], ['help', 'Help and support', 'help'], ['account', 'Account', 'account']
  ];
  /* old routes keep working */
  const ALIAS = { updates: 'update', threats: 'tools/threats', quarantine: 'tools/quarantine', reports: 'tools/reports', schedules: 'tools/scheduler', settings: 'setup/advanced', protection: 'setup' };
  const badges = { overview: 0, scan: 0, update: 0, setup: 0 };
  let cleanup = null, current = null;

  function buildNav() {
    const nav = $('#nav'); clear(nav);
    NAV.forEach((n) => {
      nav.appendChild(h('a', { href: '#/' + n[0], 'data-route': n[0] }, icon(n[2], 24), h('span', {}, n[1]),
        (n[0] in badges) ? h('span', { class: 'badge', id: 'badge-' + n[0], hidden: !badges[n[0]], 'aria-label': badges[n[0]] + ' items need attention' }, String(badges[n[0]] || '')) : null));
    });
    markCurrent();
  }
  function markCurrent() { $('#nav').querySelectorAll('a').forEach((a) => { if (a.dataset.route === current) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); }); }
  function paintBadges() {
    Object.keys(badges).forEach((k) => {
      const el = $('#badge-' + k); if (!el) return;
      el.textContent = badges[k] ? String(badges[k]) : ''; el.hidden = !badges[k];
      el.setAttribute('aria-label', badges[k] + ' items need attention');
    });
  }

  /* status -> badges. Uses status.badges when the backend sends it, otherwise derives from what is there. */
  A.lastStatus = null;
  A.setStatus = function (status) {
    if (!status) return;
    A.lastStatus = status;
    const b = status.badges || {};
    const mods = status.modules || {};
    const off = Object.keys(mods).filter((k) => !C.norm.mod(mods[k])).length;
    const plist = status.problems || status.causes || [];
    const dups = A.dupOfWaiting ? plist.filter((p) => A.dupOfWaiting(p)).length : 0;  // same detections as the pending card
    badges.overview = Math.max(0, (b.overview !== undefined ? b.overview : plist.length) - dups) + (A.incidentCount ? 1 : 0) + (A.pendingCount ? 1 : 0);  // one card each, so one badge each
    badges.scan = b.scan !== undefined ? b.scan : ((status.scans || []).filter((s) => !s.dismissed && (s.threats || s.detections)).length);
    badges.update = b.update !== undefined ? b.update : 0;
    badges.setup = b.setup !== undefined ? b.setup : off;
    paintBadges();
  };
  async function refreshStatus() {
    try {
      const [st] = await Promise.all([A.api.get('/status'), A.refreshIncidents ? A.refreshIncidents() : null]);
      A.setStatus(st); return st;
    } catch (e) { return null; }
  }
  A.refreshStatus = refreshStatus;
  /* after an event or a decision: refresh badges and, on Overview, the banner */
  /* Something changed (an action here, a live event, Defender): refresh the badges and redraw the open page.
     Batched; never while the user is typing in the page, a dialog/drawer is open or a bulk action runs. */
  let changeTimer = null;
  A.changed = function () {
    clearTimeout(changeTimer);
    return new Promise((done) => { changeTimer = setTimeout(async () => {
      await refreshStatus();
      const ae = document.activeElement;
      const typing = ae && ae.closest && ae.closest('#main') && /^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName) && ae.type !== 'checkbox' && ae.type !== 'radio';
      if (A.redraw && !A.bulkRunning && !typing && !document.querySelector('dialog[open]') && !document.querySelector('.drawer')) {
        try { await A.redraw(); } catch (e) { /* page shows its own error */ }
      }
      done();
    }, 400); });
  };

  /* ---------- routing ---------- */
  function resolve(hash) {
    let p = hash.replace(/^#\/?/, '').split('?')[0].split('/').filter(Boolean);
    if (!p.length) p = ['overview'];
    if (ALIAS[p[0]]) p = ALIAS[p[0]].split('/').concat(p.slice(1));
    for (let n = Math.min(p.length, 2); n >= 1; n--) {
      const key = p.slice(0, n).join('/');
      if (A.views[key]) return { key, args: p.slice(n), parent: p[0] };
    }
    return { key: 'overview', args: [], parent: 'overview' };
  }
  function route() {
    const r = resolve(location.hash);
    if (cleanup) { try { cleanup(); } catch (e) { /* ignore */ } cleanup = null; }
    C.closeDrawer();
    current = r.parent; A.currentRoute = r.key; markCurrent();
    const main = $('#main'); clear(main);
    const nav = NAV.find((n) => n[0] === r.parent);
    document.title = (A.titles && A.titles[r.key] || nav[1]) + ' · Aegis Shield';
    A.redraw = null;  // each page registers its own refresh (V.page does it for most)
    cleanup = A.views[r.key](main, r.args) || null;
    main.focus({ preventScroll: true }); window.scrollTo(0, 0);
  }

  function offlineScreen() {
    const main = $('#main'); clear(main);
    main.append(C.pageHead('Backend not reachable'), h('div', { class: 'errorbox', role: 'alert' },
      icon('wifiOff', 28), h('h3', {}, 'Aegis Shield cannot reach its service'),
      h('p', {}, 'The window opened, but the local service on this PC is not answering. It may still be starting, or it stopped. Protection status cannot be shown, so assume nothing is current.'),
      h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: () => location.reload() }, 'Try again'),
        h('a', { class: 'btn', href: location.pathname + '?mock=1' }, 'Open with sample data'))));
  }

  /* ---------- top bar buttons ---------- */
  function buildWinButtons() {
    const box = $('#winbtns'); clear(box);
    const theme = h('button', { type: 'button', 'aria-label': 'Switch light or dark theme', title: 'Theme', onclick: () => { A.setTheme(A.theme() === 'dark' ? 'light' : 'dark'); } }, icon('theme', 22));
    box.append(theme);
    const api = () => window.pywebview && window.pywebview.api;
    const frameless = async () => {
      if (qs.get('chrome') === '1') return true;
      const a = api(); if (!a || !a.is_frameless) return false;
      try { return !!(await a.is_frameless()); } catch (e) { return false; }
    };
    const call = (n) => () => { const a = api(); if (a && a[n]) a[n](); };
    const add = async () => {
      box.querySelectorAll('.wb').forEach((b) => b.remove());
      if (!(await frameless())) return;
      box.append(
        h('button', { class: 'wb min', type: 'button', 'aria-label': 'Minimize', onclick: call('minimize') }, icon('minus', 22)),
        h('button', { class: 'wb max', type: 'button', 'aria-label': 'Maximize or restore', onclick: call('toggle_maximize') }, icon('winRestore', 22)),
        h('button', { class: 'wb close', type: 'button', 'aria-label': 'Close', onclick: call('close') }, icon('x', 22)));
    };
    add();
    window.addEventListener('pywebviewready', add);
  }

  /* ---------- live events ---------- */
  function onEvent(ev) {
    if (!ev) return;
    const t = ev.topic || ev.type || 'info';
    if (A.topic && A.topic(t, Object.assign({}, ev, ev.payload || {}, ev.data || {}))) { A.changed(); return; }
    if (t === 'status' || t === 'detection' || t === 'quarantine' || t === 'protection' || t === 'scan') refreshStatus();
    if (/^(detection|threat|quarantine|protection|defender|behavior|incident|device|exclusion|settings|scan$|scan\.(done|finished|complete))/.test(t)) A.changed();
    if (t === 'scan_progress' || t === 'status') return;
    if (ev.silent) return;
    if (t === 'quarantine' && A.bulkRunning) return;  // one summary toast at the end of a bulk action instead
    // a detection that waits for a decision gets its own action toast (detection.action_needed): no second toast
    if (t === 'detection' && !/quarantined/i.test(String(ev.title || ''))) return;
    const level = ({ ok: 'ok', warn: 'warn', bad: 'bad', info: 'info', threat: 'bad', error: 'bad' })[ev.level] || (t === 'detection' ? ((String(ev.verdict).toUpperCase() === 'MALICIOUS') ? 'bad' : 'warn') : 'info');
    const title = ev.title || ({ detection: 'Detection', quarantine: 'File quarantined', update: 'Update', protection: 'Protection changed', scan: 'Scan' }[t] || 'Aegis Shield');
    C.toast({
      level, title, message: ev.message || ev.detail || '', path: ev.path,
      sticky: t === 'detection' && level === 'bad',
      action: t === 'detection' ? { label: 'View detections', run: () => { location.hash = '#/tools/threats'; } }
        : t === 'quarantine' ? { label: 'View quarantine', run: () => { location.hash = '#/tools/quarantine'; } } : null
    });
  }

  async function boot() {
    const mode = await A.api.init();
    buildWinButtons();
    if (mode === 'mock') {
      $('#mockbar').hidden = false;
      const sp = qs.get('state');
      if (sp) A.mock.setScenario(sp);
    }
    if (mode === 'offline') { buildNav(); offlineScreen(); return; }
    await refreshStatus();
    buildNav();
    window.addEventListener('hashchange', route);
    route();
    A.api.events(onEvent);
    if (mode === 'mock' && A.demo) A.demo(qs.get('demo'));
    setInterval(() => { if (document.visibilityState === 'visible') refreshStatus(); }, 30000);
  }
  boot();
})();
