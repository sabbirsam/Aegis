/* Views: Overview, Computer scan, scan log */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, clear, F } = A.U;
  const C = A.C;
  A.views = A.views || {};
  A.titles = {
    overview: 'Overview', scan: 'Computer scan', 'scan/log': 'Scan log', update: 'Update', tools: 'Tools', 'tools/logs': 'Log files', 'tools/threats': 'Detections',
    'tools/reports': 'Scan reports', 'tools/report': 'Security report', 'tools/processes': 'Running processes', 'tools/connections': 'Network connections',
    'tools/sysinspector': 'System inspector', 'tools/scheduler': 'Scheduler', 'tools/cleaner': 'System cleaner', 'tools/netinspector': 'Network inspector',
    'tools/quarantine': 'Quarantine', setup: 'Setup', 'setup/group': 'Setup', 'setup/module': 'Protection settings', 'setup/advanced': 'Advanced setup', help: 'Help and support', account: 'Account'
  };

  A.MODULES = [
    { id: 'realtime', name: 'Real-time file system protection', icon: 'eye', desc: 'Checks files as they are created, changed or run.' },
    { id: 'ai', name: 'AI detection', icon: 'cpu', desc: 'Local model that scores files. It never acts on its own.' },
    { id: 'ransomware', name: 'Ransomware shield', icon: 'lock', desc: 'Watches protected folders for mass encryption and renames.' },
    { id: 'web', name: 'Web protection', icon: 'globe', desc: 'Checks addresses against the blocklist and phishing patterns.' },
    { id: 'firewall', name: 'Firewall', icon: 'wall', desc: 'Manages Windows Firewall block rules and shows connections.' }
  ];

  /* One-click fixes returned by the backend as fix_action strings. */
  A.runFix = async function (action, after) {
    if (!action) return;
    try {
      if (action.startsWith('enable:')) {
        await A.api.post('/protection/' + action.slice(7) + '/toggle', { enabled: true });
        C.toast({ level: 'ok', title: 'Protection turned on' });
        if (A.refreshStatus) A.refreshStatus();
        after && after();
      } else if (action.startsWith('#')) location.hash = action;
      else if (action === 'update') location.hash = '#/update';
      else if (action === 'scan') location.hash = '#/scan';
      else if (action === 'threats' || action === 'review') location.hash = '#/tools/threats';
      else location.hash = '#/overview';
    } catch (e) { C.errorToast(e); }
  };

  /* ================= Overview ================= */
  const FEATURES = [
    { id: 'folderguard', title: 'Folder guard', icon: 'folderGuard', href: '#/setup/module/ransomware' },
    { id: 'web', title: 'Web protection', icon: 'webShield', href: '#/setup/module/web' },
    { id: 'firewall', title: 'Firewall', icon: 'wall', href: '#/setup/module/firewall' },
    { id: 'ai', title: 'AI detection', icon: 'cpu', href: '#/setup/module/ai' },
    { id: 'netinspector', title: 'Network inspector', icon: 'netinspector', href: '#/tools/netinspector' },
    { id: 'securefiles', title: 'Secure files', icon: 'secure', href: '#/tools/quarantine' }
  ];
  const MORE = [
    { id: 'scheduler', title: 'Scheduler', icon: 'clock', href: '#/tools/scheduler' },
    { id: 'cleaner', title: 'System cleaner', icon: 'cleaner', href: '#/tools/cleaner' },
    { id: 'rollback', title: 'Update rollback', icon: 'rollback', href: '#/update' },
    { id: 'ai-protection', title: 'AI protection', icon: 'cpu', href: '#/setup/ai' },
    { id: 'incidents', title: 'Incidents', icon: 'shieldAlert', href: '#/tools/incidents' },
    { id: 'apps', title: 'Restricted apps', icon: 'lock', href: '#/tools/apps' },
    { id: 'privacy', title: 'Privacy connection', icon: 'globe', href: '#/tools/privacy' },
    { id: 'vault', title: 'Password vault', icon: 'secure', href: '#/tools/vault' },
    { id: 'backup', title: 'Backup', icon: 'download', href: '#/tools/backup' }
  ];

  A.views.overview = function (root) {
    let timer, showMore = false;
    const draw = async () => {
      let status;
      try { status = await A.api.get('/status'); } catch (e) { clear(root); root.append(C.pageHead('Overview'), C.errorBox(e, () => { clear(root); draw(); })); return; }
      A.setStatus(status);
      clear(root);
      root.append(C.pageHead(''), banner(status), problems(status), tiles(status));
    };
    draw();
    A.redraw = draw;
    timer = setInterval(() => { if (document.visibilityState === 'visible' && !document.querySelector('dialog[open]') && !document.querySelector('.drawer')) draw(); }, 20000);
    return () => { clearInterval(timer); A.redraw = null; };

    function plist(status) {
      const waiting = A.waiting ? A.waiting() : [];
      const have = new Set(waiting.map((w) => w.fix_action));
      return waiting.concat(reported(status).filter((p) => !have.has(p.fix_action) && !(A.dupOfWaiting && A.dupOfWaiting(p))));
    }
    function reported(status) {
      if (Array.isArray(status.problems)) return status.problems;
      return (status.causes || []).map(C.norm.cause).map((c, i) => ({ id: c.code || 'c' + i, title: c.text, text: '', fix_label: c.fix_label, fix_action: c.fix_action }));
    }
    function banner(status) {
      const ps = plist(status);
      let st = C.norm.state(status.state);
      const waiting = A.waiting ? A.waiting() : [];
      if (waiting.some((p) => p.level === 'bad')) st = 'threat';
      else if (waiting.length && st === 'protected') st = 'attention';
      const cfg = {
        protected: { cls: 'ok', ico: 'shieldCheck', title: 'You are protected', fallback: 'All protection features are active and up to date.' },
        attention: { cls: 'warn', ico: 'shieldAlert', title: 'Attention needed', fallback: 'Something needs a decision from you.' },
        threat: { cls: 'bad', ico: 'warn', title: 'Security alert', fallback: 'A threat needs action.' }
      }[st];
      const line = ps.length ? ps[0].title + (ps.length > 1 ? ' (and ' + (ps.length - 1) + ' more)' : '') : cfg.fallback;
      return h('section', { class: 'banner ' + cfg.cls, 'aria-labelledby': 'st-title' },
        icon(cfg.ico, 72),
        h('div', {}, h('h1', { id: 'st-title' }, cfg.title), h('p', {}, line)));
    }
    function bannerButtons(status) {
      const ps = plist(status); const acts = [];
      if (ps.some((p) => p.fix_action === 'update')) acts.push(h('button', { class: 'btn big primary', type: 'button', onclick: () => A.runFix('update') }, 'Update now'));
      if (ps.some((p) => p.fix_action === 'scan' || p.fix_action === 'threats')) acts.push(h('button', { class: 'btn big ' + (acts.length ? 'plain' : 'primary'), type: 'button', onclick: () => { sessionStorage.setItem('aegis.autoscan', 'full'); location.hash = '#/scan'; } }, 'Run full scan'));
      return acts.length ? h('div', { class: 'banner-btns' }, acts) : null;
    }
    function problems(status) {
      const ps = plist(status);
      const btns = bannerButtons(status);
      const chip = A.quietChip();
      const row = btns || chip ? h('div', { class: 'banner-btns' }, btns ? Array.from(btns.childNodes) : null, chip) : null;
      if (!ps.length && !row) return h('div');
      return h('div', {}, row,
        ps.length ? h('div', { class: 'problem' }, ps.map((p) => h('article', { class: 'pcard' + (p.level === 'warn' ? ' warn' : '') },
          icon('warn', 24),
          h('div', {}, h('h3', {}, p.title), p.text ? h('p', {}, p.text) : null,
            p.fix_action ? h('button', { class: 'fix', type: 'button', onclick: () => A.runFix(p.fix_action, draw) }, icon('shieldCheck', 16), p.fix_label || 'Fix') : null)))) : null);
    }
    function tiles(status) {
      const conf = {};
      (status.features || []).forEach((f) => { conf[f.id] = f.configured !== false; });
      const tile = (f) => h('a', { class: 'tile', href: f.href }, icon(f.icon, 36), h('span', { class: 'tt' }, f.title),
        conf[f.id] === false ? h('span', { class: 'pill' }, 'SET UP') : null);
      const grid = h('div', { class: 'tiles' }, FEATURES.map(tile), showMore ? MORE.map(tile) : null);
      const btn = h('button', { type: 'button', 'aria-expanded': String(showMore), onclick: () => { showMore = !showMore; draw(); } }, showMore ? 'Show fewer features' : 'Show more features', icon('chevD', 14));
      return h('div', {}, grid, h('div', { class: 'more-features' }, btn));
    }
  };

  /* ================= Computer scan ================= */
  const KIND_TITLE = { quick: 'Quick scan', full: 'Full scan', custom: 'Custom scan', initial: 'Initial scan', removable: 'Removable media scan', startup: 'Startup scan', context: 'Scan' };
  const scanTitle = (s) => s.title || KIND_TITLE[s.kind] || (F.cap(s.kind || 'scan') + ' scan');
  const when = (v) => { const d = new Date(v); return isNaN(d) ? '' : d.toLocaleString('en-US'); };
  A.scanTitle = scanTitle;

  async function loadScans() {
    const st = await A.refreshStatus();
    if (st && Array.isArray(st.scans)) return st.scans.filter((s) => !s.dismissed);
    let hidden = []; try { hidden = JSON.parse(localStorage.getItem('aegis.dismissed') || '[]'); } catch (e) { /* ignore */ }
    const rows = await A.api.list('/reports');
    return rows.filter((r) => !hidden.includes(r.id)).map((r) => Object.assign({ finished_at: new Date(new Date(r.started_at).getTime() + (r.duration_s || 0) * 1000).toISOString() }, r));
  }

  A.views.scan = function (root) {
    let scanId = sessionStorage.getItem('aegis.scanid');
    let poll = null, lastView = null, alive = true;
    const hasPicker = () => window.pywebview && window.pywebview.api && window.pywebview.api.pick_paths;

    const menuBtn = h('button', { class: 'bigact', type: 'button', 'aria-haspopup': 'menu', 'aria-expanded': 'false', id: 'adv-btn', style: 'grid-template-columns:minmax(0,1fr)' },
      h('span', {}, h('span', { class: 'lt' }, 'Advanced scans', icon('chevD', 14)), h('span', { class: 'ld', style: 'display:block' }, 'Custom and removable media scans')));
    const full = h('button', { class: 'bigact', type: 'button', onclick: () => start('full') }, icon('scan', 64), h('span', {}, h('span', { class: 'lt' }, 'Scan your computer'), h('span', { class: 'ld', style: 'display:block' }, 'Scan all local disks and clean threats')));
    const menuHost = h('div', { class: 'menu-host' }, menuBtn);
    let menu = null;
    const closeMenu = () => { if (menu) { menu.remove(); menu = null; menuBtn.setAttribute('aria-expanded', 'false'); document.removeEventListener('click', outside, true); } };
    const outside = (e) => { if (menu && !menu.contains(e.target) && !menuBtn.contains(e.target)) closeMenu(); };
    function openMenu() {
      if (menu) { closeMenu(); return; }
      const item = (label, sub, fn) => h('button', { type: 'button', role: 'menuitem', onclick: () => { closeMenu(); fn(); } }, h('span', {}, label, sub ? h('small', {}, sub) : null));
      menu = h('div', { class: 'menu', role: 'menu', 'aria-labelledby': 'adv-btn' },
        item('Quick scan', 'Startup items, downloads and temp folders', () => start('quick')),
        item('Custom scan', 'Choose files and folders', customScan),
        item('Removable media scan', 'USB drives and other removable disks', () => start('removable')),
        item('Startup scan', 'Programs that run when Windows starts', () => start('startup')),
        h('hr'),
        item('Scan with exclusions off', 'Also checks items you excluded', exclusionsOff));
      menu.addEventListener('keydown', (e) => {
        const items = Array.from(menu.querySelectorAll('button')); const i = items.indexOf(document.activeElement);
        if (e.key === 'ArrowDown') { e.preventDefault(); items[(i + 1) % items.length].focus(); }
        else if (e.key === 'ArrowUp') { e.preventDefault(); items[(i + items.length - 1) % items.length].focus(); }
        else if (e.key === 'Escape') { e.stopPropagation(); closeMenu(); menuBtn.focus(); }
      });
      menuHost.append(menu); menuBtn.setAttribute('aria-expanded', 'true');
      menu.querySelector('button').focus();
      document.addEventListener('click', outside, true);
    }
    menuBtn.addEventListener('click', openMenu);

    const drop = h('div', { class: 'dropzone', role: 'button', tabindex: '0', 'aria-label': 'Drag and drop files here to scan them. Press Enter to choose a path.' }, 'Drag and drop files here to scan them');
    ['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over'); }));
    ['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
    drop.addEventListener('drop', (e) => {
      const dt = e.dataTransfer; const paths = []; let nopath = 0;
      Array.from(dt.files || []).forEach((f) => { const p = f.pywebviewFullPath || f.path; if (p) paths.push(p); else nopath++; });
      const txt = dt.getData('text/plain'); if (!paths.length && txt) txt.split(/\r?\n/).forEach((l) => { if (l.trim()) paths.push(l.trim()); });
      if (paths.length) start('custom', paths);
      else if (nopath) C.toast({ level: 'warn', title: 'No path received', message: 'This window did not expose the full path of the dropped item. Use Advanced scans, Custom scan instead.' });
    });
    drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); customScan(); } });

    const prog = h('section', { class: 'rcard run', hidden: true, 'aria-label': 'Scan progress' });
    const list = h('div', { 'aria-label': 'Scan results', role: 'list' });
    root.append(C.pageHead('Computer scan'),
      h('div', { class: 'scan-actions' }, full, menuHost), drop, prog, list);

    async function customScan() {
      const ta = h('textarea', { class: 'input mono', rows: 4, id: 'cs-paths', placeholder: 'C:\\Users\\Alex\\Downloads\nD:\\Projects', 'aria-label': 'Paths to scan, one per line' });
      const body = [h('p', { class: 't2' }, 'Enter one file or folder per line.'), ta];
      if (hasPicker()) body.push(h('div', {}, h('button', { class: 'btn', type: 'button', onclick: async () => { try { const got = (await window.pywebview.api.pick_paths()) || []; if (got.length) ta.value = (ta.value ? ta.value + '\n' : '') + got.join('\n'); } catch (e) { /* cancelled */ } } }, icon('folder'), 'Browse')));
      const res = await C.dialog({ title: 'Custom scan', body, actions: [{ label: 'Cancel', value: null }, { label: 'Scan', kind: 'primary', value: () => ta.value.split(/\r?\n/).map((x) => x.trim().replace(/^"|"$/g, '')).filter(Boolean), validate: () => { if (!ta.value.trim()) { ta.focus(); return false; } return true; } }], onOpen: () => ta.focus() });
      if (res && res.length) start('custom', res);
    }
    async function exclusionsOff() {
      if (!(await C.confirm({ title: 'Scan with exclusions off?', message: 'Files and folders you excluded will be scanned too. This can find more, and it can bring back false alarms you already dealt with.', confirm: 'Scan everything' }))) return;
      start('full', null, { ignore_exclusions: true });
    }

    async function start(kind, paths, extra) {
      if (lastView && ['running', 'paused'].includes(lastView.state)) { C.toast({ level: 'info', title: 'A scan is already running' }); return; }
      try {
        const r = await A.api.post('/scan', Object.assign({ kind, paths: kind === 'custom' ? paths : null }, extra || {}));
        scanId = r.scan_id || r.id; sessionStorage.setItem('aegis.scanid', scanId);
        lastView = { state: 'running', kind, progress: {}, findings: [] };
        renderProgress(lastView); beginPoll();
      } catch (e) { C.errorToast(e); }
    }

    function beginPoll() { stopPoll(); tick(); poll = setInterval(tick, 1000); }
    function stopPoll() { if (poll) clearInterval(poll); poll = null; }
    async function tick() {
      if (!scanId) return;
      try {
        const v = await A.api.get('/scan/' + encodeURIComponent(scanId));
        if (!alive) return;
        lastView = v;
        if (['running', 'paused'].includes(v.state)) renderProgress(v);
        else {
          const doneId = scanId;
          stopPoll(); prog.hidden = true; sessionStorage.removeItem('aegis.scanid'); scanId = null; lastView = null;
          if (v.state === 'completed' || v.state === 'cancelled' || v.state === 'error' || v.state === 'failed') { sessionStorage.removeItem('aegis.autolog'); location.hash = '#/scan/log/' + encodeURIComponent(doneId); return; }
          renderResults();
        }
      } catch (e) {
        if (e.status === 404) { sessionStorage.removeItem('aegis.scanid'); scanId = null; stopPoll(); prog.hidden = true; return; }
        stopPoll(); prog.hidden = false; clear(prog); prog.append(C.errorBox(e, beginPoll));
      }
    }
    async function control(op) {
      try { lastView = Object.assign(lastView, await A.api.post('/scan/' + encodeURIComponent(scanId) + '/' + op)); renderProgress(lastView); if (op === 'cancel') { stopPoll(); tick(); } }
      catch (e) { C.errorToast(e); }
    }
    function renderProgress(v) {
      const p = v.progress || {};
      const pct = Math.max(0, Math.min(100, p.percent !== undefined ? p.percent : (p.files_total ? Math.round(p.files_scanned / p.files_total * 100) : 0)));
      const st = v.state; const active = st === 'running' || st === 'paused';
      prog.hidden = false; clear(prog);
      prog.append(
        h('div', { class: 'row' }, h('div', { class: 'rt', style: 'font-size:18px' }, scanTitle(v) + (st === 'paused' ? ' (paused)' : '')),
          h('div', { class: 'right row' },
            active ? h('button', { class: 'btn sm', type: 'button', onclick: () => control(st === 'paused' ? 'resume' : 'pause') }, icon(st === 'paused' ? 'play' : 'pause', 14), st === 'paused' ? 'Resume' : 'Pause') : null,
            active ? h('button', { class: 'btn sm', type: 'button', onclick: async () => { if (await C.confirm({ title: 'Stop this scan?', message: 'Files already checked keep their results. The rest will not be scanned.', confirm: 'Stop scan', cancel: 'Keep scanning' })) control('cancel'); } }, icon('stop', 14), 'Stop') : null)),
        h('div', { class: 'progress-top', style: 'margin-top:14px' }, h('span', { class: 'pct' }, pct + '%'), h('span', { class: 't2 num' }, F.num(p.files_scanned) + (p.files_total ? ' of ' + F.num(p.files_total) : '') + ' files')),
        h('div', { class: 'meter', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(pct), 'aria-label': 'Scan progress' }, h('i', { style: 'width:' + pct + '%' })),
        h('div', { class: 'curfile', title: p.current_file || '' }, active && p.current_file ? F.mid(p.current_file, 120) : ' '),
        h('div', { class: 'facts' },
          fact('Elapsed', F.dur(p.elapsed_s)), fact('Files scanned', F.num(p.files_scanned)),
          fact('Threats found', F.num(p.threats !== undefined ? p.threats : (v.findings || []).length)), fact('State', F.cap(st))));
    }
    const fact = (l, v) => h('div', {}, h('div', { class: 'label' }, l), h('div', { class: 'v' }, v));

    async function dismiss(s, card) {
      try { await A.api.post('/scan/' + encodeURIComponent(s.id) + '/dismiss'); }
      catch (e) {
        if (!(e && (e.unsupported))) { C.errorToast(e); return; }
        let hid = []; try { hid = JSON.parse(localStorage.getItem('aegis.dismissed') || '[]'); } catch (x) { /* ignore */ }
        hid.push(s.id); try { localStorage.setItem('aegis.dismissed', JSON.stringify(hid)); } catch (x) { /* ignore */ }
      }
      card.remove(); A.refreshStatus();
      if (!list.children.length) list.append(h('p', { class: 'hint', style: 'padding:8px 0' }, 'No scan results to show.'));
    }
    function stIcon(n) { const i = icon(n, 26); i.classList.add('st'); return i; }
    function card(s) {
      const bad = (s.threats || s.detections || 0) > 0;
      const threats = s.threats || s.detections || 0;
      const cancelled = s.state === 'cancelled';
      const cls = bad ? 'bad' : cancelled ? '' : 'ok';
      const el = h('article', { class: 'rcard ' + cls, role: 'listitem' },
        stIcon(bad ? 'warn' : cancelled ? 'info' : 'check'),
        h('div', {}, h('div', { class: 'rt' }, scanTitle(s)),
          h('div', { class: 'rs' }, cancelled ? 'Scan cancelled' : bad ? 'Scan completed: Detections occurred' : 'Scan completed: no threats'),
          bad ? h('div', { class: 'rd' }, 'Detections occurred: ' + threats + (s.cleaned !== undefined ? ' (Cleaned: ' + s.cleaned + ')' : '')) : h('div', { class: 'rd' }, F.num(s.files_scanned) + ' files scanned')),
        h('div', { class: 'rtime' }, when(s.finished_at || s.started_at)),
        h('div', { class: 'rfoot' }, h('a', { class: 'link', href: '#/scan/log/' + encodeURIComponent(s.id) }, 'Show log'),
          h('button', { class: 'btn soft big', type: 'button', style: 'height:44px;padding:0 30px;font-size:16px', onclick: () => dismiss(s, el) }, 'Dismiss')));
      return el;
    }
    async function renderResults() {
      let scans;
      try { scans = await loadScans(); } catch (e) { clear(list); list.append(C.errorBox(e, renderResults)); return; }
      if (!alive) return;
      clear(list);
      scans.sort((a, b) => new Date(b.finished_at || b.started_at) - new Date(a.finished_at || a.started_at));
      if (!scans.length) list.append(h('p', { class: 'hint', style: 'padding:8px 0' }, 'No scan results to show. Run a scan to get started.'));
      scans.forEach((s) => list.append(card(s)));
    }

    renderResults();
    if (scanId) beginPoll();
    const auto = sessionStorage.getItem('aegis.autoscan');
    if (auto) { sessionStorage.removeItem('aegis.autoscan'); start(auto); }
    return () => { alive = false; stopPoll(); closeMenu(); };
  };

  /* ================= Scan log ================= */
  /* Quiet mode chip: shown only while quiet mode is on, updated live by the performance.mode event. */
  const REASON = { fullscreen: 'a full-screen app', high_cpu: 'the PC is busy', manual: 'you turned it on' };
  A.quietState = A.quietState || null;
  A.setQuiet = function (st) {
    A.quietState = st;
    document.querySelectorAll('[data-quietchip]').forEach((el) => fillQuiet(el));
  };
  function fillQuiet(el) {
    const st = A.quietState;
    el.hidden = !(st && st.quiet);
    if (el.hidden) return;
    const why = (st.reasons || []).map((r) => REASON[r]).filter(Boolean).join(', ');
    el.replaceChildren(icon('pause', 14), h('span', {}, 'Quiet mode on' + (why ? ': ' + why : '')));
    el.title = 'Background work such as scheduled scans waits until this ends. Threat checks stay on. Click to change.';
  }
  A.quietChip = function () {
    const el = h('button', { type: 'button', class: 'chip info quietchip', 'data-quietchip': '', hidden: true, onclick: () => { location.hash = '#/tools/quiet'; } });
    if (A.quietState) fillQuiet(el);
    else A.api.get('/performance/status').then((s) => A.setQuiet({ quiet: !!s.quiet, reasons: s.reasons || [] })).catch(() => {});
    return el;
  };

  A.views['scan/log'] = function (root, args) {
    const id = decodeURIComponent(args[0] || '');
    const host = h('div', { class: 'stack' });
    root.append(C.pageHead('Scan log', null, null, { back: ['Computer scan', '#/scan'] }), host);
    const exp = (fmt) => h('button', { class: 'btn sm', type: 'button', onclick: async () => { try { await A.api.download('/reports/' + encodeURIComponent(id) + '?fmt=' + fmt, 'aegis-scan-' + id + '.' + fmt); C.toast({ level: 'ok', title: 'Report exported', message: fmt.toUpperCase() }); } catch (e) { C.errorToast(e); } } }, fmt.toUpperCase());
    C.load(host, async () => {
      let rows = []; try { rows = await A.api.list('/reports'); } catch (e) { /* fall back below */ }
      let s = rows.find((r) => String(r.id) === id);
      if (!s && A.lastStatus) s = (A.lastStatus.scans || []).find((r) => String(r.id) === id);
      let full = null; try { full = await A.api.get('/scan/' + encodeURIComponent(id)); } catch (e) { /* older scan */ }
      if (s && full) s = Object.assign({}, s, { paths: full.paths || [] });
      let own = []; try { own = await A.api.list('/detections?limit=1000&scan_id=' + encodeURIComponent(id)); } catch (e) { /* none */ }
      const det = own.length ? own : await A.api.list('/detections?limit=200');
      return { s, det, own: own.length > 0 };
    }, ({ s, det, own }) => {
      if (!s) { host.append(h('div', { class: 'card' }, C.empty('logs', 'Scan not found', 'This scan is no longer listed.', { label: 'Back to Computer scan', run: () => { location.hash = '#/scan'; } }))); return; }
      const start = new Date(s.started_at).getTime() - 60e3; const end = start + (s.duration_s || 0) * 1000 + 120e3;
      let items = own ? det : det.filter((d) => { const t = new Date(d.timestamp).getTime(); return t >= start && t <= end; });
      let approx = false;
      if (!items.length && s.threats) { items = det.slice().sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp)).slice(0, s.threats); approx = true; }
      host.append(
        h('section', { class: 'card edge ' + (s.threats ? 'bad' : 'ok') }, h('div', { class: 'card-body' },
          h('h2', { style: 'font:400 20px var(--font);margin-bottom:12px' }, scanTitle(s)),
          h('dl', { class: 'kv' },
            (s.paths && s.paths.length) ? h('dt', {}, 'Scanned') : null,
            (s.paths && s.paths.length) ? h('dd', { class: 'mono', style: 'word-break:break-all' }, s.paths.slice(0, 5).join('\n') + (s.paths.length > 5 ? '\n+' + (s.paths.length - 5) + ' more' : '')) : null,
            h('dt', {}, 'Started'), h('dd', {}, when(s.started_at)),
            h('dt', {}, 'Duration'), h('dd', {}, F.dur(s.duration_s)),
            h('dt', {}, 'Files scanned'), h('dd', { class: 'num' }, F.num(s.files_scanned)),
            h('dt', {}, 'Detections'), h('dd', {}, String(s.threats || 0) + (s.cleaned !== undefined ? ' (Cleaned: ' + s.cleaned + ')' : ''))),
          h('div', { class: 'row', style: 'margin-top:16px' }, h('span', { class: 't2' }, 'Export log'), exp('json'), exp('csv'), exp('html')))),
        items.length ? h('section', { class: 'card' },
          h('div', { class: 'card-head' }, h('h2', {}, 'Detections'), approx ? h('span', { class: 'sub' }, 'Most recent detections') : null),
          C.table([
            { h: 'Verdict', render: (r) => C.verdictChip(r.verdict) },
            { h: 'Threat', render: (r) => h('div', {}, h('div', { class: 'cell-main' }, r.threat_name || 'Unnamed detection'), h('div', { class: 'cell-path', title: r.path }, r.path)) },
            { h: 'Status', render: (r) => C.statusChip(r.status || 'open') },
            { h: '', cls: 'r', render: (r) => h('button', { class: 'btn sm', type: 'button', onclick: () => C.openFinding(r, () => {}) }, 'Why flagged') }
          ], items, { onRow: (r) => C.openFinding(r, () => {}), caption: 'Scan detections' })) :
          h('div', { class: 'card' }, C.empty('shieldCheck', 'Nothing flagged', 'No detections were recorded for this scan.')));
    });
  };
})();
