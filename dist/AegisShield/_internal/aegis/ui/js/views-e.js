/* Views: Tools hub and the tool pages (logs, security report, processes, connections, system inspector, cleaner, network inspector). */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, clear, F } = A.U;
  const C = A.C;
  const back = { back: ['Tools', '#/tools'] };
  const rows = (d) => Array.isArray(d) ? d : (d && Array.isArray(d.items) ? d.items : []);
  const riskLevel = (r) => {
    if (typeof r === 'string') return ({ high: 'high', critical: 'high', bad: 'high', medium: 'medium', warn: 'medium', medium_risk: 'medium' })[r.toLowerCase()] || 'low';
    const n = Number(r) || 0; return n >= 70 ? 'high' : n >= 35 ? 'medium' : 'low';
  };
  const riskChip = (lvl, score) => h('span', { class: 'chip ' + ({ high: 'bad', medium: 'warn', low: 'ok' })[lvl] }, F.cap(lvl) + (score !== undefined && score !== null ? ' ' + score : ''));
  const RANK = { high: 0, medium: 1, low: 2 };

  /* ================= Tools hub ================= */
  A.views.tools = function (root) {
    const L = C.linkItem;
    root.append(C.pageHead('Tools'),
      h('div', { class: 'tgroup' },
        h('div', { class: 'tcol' }, L('logs', 'Log files', 'Information about all important program events', '#/tools/logs'), L('report', 'Security report', 'See how Aegis Shield protects you', '#/tools/report')),
        h('div', { class: 'tcol' }, L('processes', 'Running processes', 'Reputation information about what is running', '#/tools/processes'), L('connections', 'Network connections', 'Overview of established connections and real time statistics', '#/tools/connections'))),
      h('div', { class: 'tgroup' },
        h('div', { class: 'tcol' }, L('inspector', 'System inspector', 'Tool to collect detailed information about this system', '#/tools/sysinspector'), L('cleaner', 'System cleaner', 'Check Windows settings that malware often changes', '#/tools/cleaner')),
        h('div', { class: 'tcol' }, L('clock', 'Scheduler', 'Manage and schedule tasks', '#/tools/scheduler'), L('netinspector', 'Network inspector', 'Check the security of your network', '#/tools/netinspector'))),
      h('div', { class: 'tgroup' },
        h('div', { class: 'tcol' }, L('shieldAlert', 'Incidents', 'Programs that did something unusual, and what was done', '#/tools/incidents'), L('lock', 'Restricted apps', 'Limit what a program you keep may reach', '#/tools/apps'), L('quarantine', 'Quarantine', 'Safe storage of infected files', '#/tools/quarantine')),
        h('div', { class: 'tcol' }, L('webShield', 'Browser protection', 'Pair the Chrome and Edge extension', '#/tools/browser'), L('globe', 'Privacy connection', 'Change your IP address and country with Tor', '#/tools/privacy'), L('file', 'Email scanning', 'Check saved messages and their attachments', '#/tools/mail'))),
      h('div', { class: 'tgroup' },
        h('div', { class: 'tcol' }, L('secure', 'Password vault', 'Encrypted logins behind a master password', '#/tools/vault'), L('alert', 'Breach check', 'Find passwords seen in data leaks', '#/tools/breach'), L('trash', 'Junk cleanup', 'Preview temporary files, then clean', '#/tools/cleanup'), L('chart', 'Drive health', 'Disk warnings and free space', '#/tools/drives')),
        h('div', { class: 'tcol' }, L('search', 'Vulnerability check', 'Outdated apps and risky settings', '#/tools/vuln'), L('pause', 'Quiet and gaming mode', 'Hold back background work', '#/tools/quiet'), L('download', 'Backup', 'Keep versions of your important folders', '#/tools/backup'), L('chart', 'External drives', 'Scan USB sticks and external disks when connected', '#/tools/devices'))));
  };

  /* ================= Log files ================= */
  A.views['tools/logs'] = function (root) {
    const f = { type: '', level: '', range: '7', q: '' };
    let offset = 0; const limit = 50;
    const host = h('div');
    const sel = (id, label, opts, key) => h('div', { class: 'field' }, h('label', { for: id }, label),
      h('select', { class: 'input', id, onchange: (e) => { f[key] = e.target.value; offset = 0; load(); } }, opts.map((o) => h('option', { value: o[0], selected: f[key] === o[0] }, o[1]))));
    const search = h('input', { class: 'input', id: 'lq', type: 'search', placeholder: 'Search the message' });
    let t; search.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => { f.q = search.value.trim(); offset = 0; load(); }, 250); });
    const query = () => {
      const p = []; if (f.type) p.push('type=' + f.type); if (f.level) p.push('level=' + f.level);
      if (f.range !== 'all') p.push('since=' + encodeURIComponent(new Date(Date.now() - (+f.range) * 86400e3).toISOString()));
      if (f.q) p.push('q=' + encodeURIComponent(f.q));
      return p.join('&');
    };
    const exp = (fmt) => h('button', { class: 'btn sm', type: 'button', onclick: async () => { try { await A.api.download('/logs/export?fmt=' + fmt + '&' + query(), 'aegis-log.' + fmt); C.toast({ level: 'ok', title: 'Log exported', message: fmt.toUpperCase() }); } catch (e) { C.errorToast(e); } } }, icon('download', 14), 'Export ' + fmt.toUpperCase());
    root.append(C.pageHead('Log files', null, null, back), C.logTabs('tools/logs'),
      h('section', { class: 'card' },
        h('div', { class: 'filters' },
          sel('lf-t', 'Type', [['', 'All types'], ['detection', 'Detections'], ['scan', 'Scans'], ['update', 'Updates'], ['protection', 'Protection'], ['quarantine', 'Quarantine'], ['system', 'System']], 'type'),
          sel('lf-l', 'Level', [['', 'All levels'], ['info', 'Information'], ['warn', 'Warning'], ['error', 'Error']], 'level'),
          sel('lf-r', 'Period', [['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days'], ['all', 'All']], 'range'),
          h('div', { class: 'field search' }, h('label', { for: 'lq' }, 'Search'), search),
          h('div', { class: 'row' }, exp('csv'), exp('json'))),
        host));

    async function load() {
      clear(host);
      await C.load(host, () => A.api.get('/logs?limit=' + limit + '&offset=' + offset + (query() ? '&' + query() : '')), (d) => {
        const items = rows(d); const total = d && d.total !== undefined ? d.total : items.length;
        if (!items.length) { host.append(C.empty('logs', 'No log entries', 'Nothing matches these filters.')); return; }
        host.append(C.table([
          { h: 'Time', render: (r) => h('span', { class: 't2 num' }, F.dshort(r.timestamp || r.ts)) },
          { h: 'Type', render: (r) => h('span', { class: 'chip neutral' }, F.cap(r.type)) },
          { h: 'Level', render: (r) => h('span', { class: 'chip ' + ({ error: 'bad', warn: 'warn', warning: 'warn' })[r.level] || 'ok' }, F.cap(r.level || 'info')) },
          { h: 'Message', render: (r) => h('span', {}, F.mid(r.message, 100)) }
        ], items, { caption: 'Log entries', onRow: (r) => C.openDrawer('Log entry', null, h('dl', { class: 'kv' }, Object.keys(r).map((k) => [h('dt', {}, k), h('dd', { class: k === 'message' ? '' : 'mono' }, typeof r[k] === 'object' ? JSON.stringify(r[k]) : String(r[k]))]).flat())) }),
        h('div', { class: 'pager' }, h('span', {}, (offset + 1) + '–' + Math.min(offset + limit, total) + ' of ' + total),
          h('button', { class: 'btn sm right', type: 'button', disabled: offset === 0, onclick: () => { offset = Math.max(0, offset - limit); load(); } }, 'Previous'),
          h('button', { class: 'btn sm', type: 'button', disabled: offset + limit >= total, onclick: () => { offset += limit; load(); } }, 'Next')));
      }, { empty: [] });
    }
    load();
  };

  /* ================= Security report ================= */
  A.views['tools/report'] = function (root) {
    let days = 30;
    const host = h('div', { class: 'stack' });
    const sel = h('select', { class: 'input', 'aria-label': 'Period', style: 'width:170px', onchange: (e) => { days = +e.target.value; load(); } }, [[7, 'Last 7 days'], [30, 'Last 30 days'], [90, 'Last 90 days']].map((o) => h('option', { value: o[0], selected: days === o[0] }, o[1])));
    root.append(C.pageHead('Security report', 'See how Aegis Shield protects you', sel, back), host);

    function chart(by) {
      const W = 900, H = 240, L = 40, B = 28, T = 10, R = 8;
      const NS = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(NS, 'svg');
      svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H); svg.setAttribute('class', 'chart'); svg.setAttribute('role', 'img');
      const max = Math.max(3, ...by.map((d) => d.threats || 0));
      const top = Math.ceil(max / 3) * 3;
      svg.setAttribute('aria-label', 'Threats found per day over the last ' + days + ' days. ' + (by.length ? by.reduce((a, d) => a + (d.threats || 0), 0) + ' in total.' : 'No data yet.'));
      const el = (n, a, txt) => { const e = document.createElementNS(NS, n); Object.keys(a).forEach((k) => e.setAttribute(k, a[k])); if (txt !== undefined) e.textContent = txt; svg.appendChild(e); return e; };
      for (let i = 0; i <= 3; i++) {
        const y = T + (H - B - T) * (1 - i / 3);
        el('line', { x1: L, x2: W - R, y1: y, y2: y, class: 'grid' });
        el('text', { x: L - 8, y: y + 4, 'text-anchor': 'end' }, String(Math.round(top * i / 3)));
      }
      if (!by.length) el('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle' }, 'No data to show yet');
      const bw = (W - L - R) / Math.max(by.length, 1);
      by.forEach((d, i) => {
        const v = d.threats || 0; const hh = (H - B - T) * v / top;
        if (v) el('rect', { x: L + i * bw + bw * .15, y: H - B - hh, width: bw * .7, height: hh, class: 'bar' }).appendChild(Object.assign(document.createElementNS(NS, 'title'), { textContent: d.date + ': ' + v + ' threat' + (v === 1 ? '' : 's') }));
        if (by.length && i % Math.ceil(by.length / 8) === 0) el('text', { x: L + i * bw + bw / 2, y: H - 8, 'text-anchor': 'middle' }, new Date(d.date).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }));
      });
      return svg;
    }
    async function load() {
      clear(host);
      await C.load(host, () => A.api.get('/reports/security?days=' + days), (d) => {
        const e = !!d._empty; const n = (v) => e ? '–' : F.num(v);
        const by = d.by_day || [];
        const stat = (label, v, sub) => h('div', { class: 'card stat' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, v), h('div', { class: 'cmp' }, sub || ' '));
        host.append(
          h('div', { class: 'big-stats' },
            stat('Files scanned', n(d.files_scanned), 'Last ' + days + ' days'), stat('Threats found', n(d.threats_found), e ? ' ' : (d.threats_blocked || 0) + ' blocked before they ran'),
            stat('Web checks', n(d.web_checks), e ? ' ' : (d.web_blocked || 0) + ' blocked'), stat('Ransomware blocks', n(d.ransomware_blocks), e ? ' ' : (d.scans || 0) + ' scans, ' + (d.updates || 0) + ' updates')),
          h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Threats found per day')),
            h('div', { class: 'card-body' }, chart(by),
              h('div', { class: 'legend' }, h('span', {}, h('i', { style: 'background:var(--teal)' }), 'Threats found')))));
      }, { empty: { _empty: true, by_day: [] } });
    }
    load();
  };

  /* ================= Running processes ================= */
  A.views['tools/processes'] = function (root) {
    const host = h('div'); let q = ''; let items = [];
    const search = h('input', { class: 'input', type: 'search', placeholder: 'Filter by name, path or PID', 'aria-label': 'Filter processes', style: 'width:280px' });
    search.addEventListener('input', () => { q = search.value.trim().toLowerCase(); draw(); });
    root.append(C.pageHead('Running processes', 'Reputation information about what is running', [search, h('button', { class: 'btn', type: 'button', onclick: load }, icon('update', 16), 'Refresh')], back), host);

    const openLoc = async (p) => {
      const a = window.pywebview && window.pywebview.api;
      if (a && a.open_location) { try { await a.open_location(p.path); return; } catch (e) { /* fall through */ } }
      try { await navigator.clipboard.writeText(p.path); C.toast({ level: 'info', title: 'Path copied', message: 'Opening folders is not available here. Paste the path into Explorer.' }); } catch (e) { C.toast({ level: 'info', title: 'Location', path: p.path }); }
    };
    async function scanOne(p) {
      try {
        const r = await A.api.post('/tools/processes/' + p.pid + '/scan');
        C.toast({ level: String(r.verdict).toUpperCase() === 'CLEAN' ? 'ok' : 'warn', title: p.name + ': ' + F.cap(r.verdict), message: (r.reasons && r.reasons[0]) || '' });
      } catch (e) { C.errorToast(e); }
    }
    async function terminate(p) {
      const ok = await C.confirm({ title: 'Terminate this process?', message: 'The program is closed immediately and unsaved work in it is lost. Closing a Windows system process can make the PC unstable.', facts: C.fileFacts(p.path, null, [h('dt', {}, 'Process'), h('dd', {}, p.name + ' (PID ' + p.pid + ')')]), confirm: 'Terminate', danger: true });
      if (!ok) return;
      const send = (force) => A.api.post('/tools/processes/' + p.pid + '/terminate', force ? { confirm: true, force: true } : { confirm: true });
      try {
        try { await send(false); }
        catch (e) {
          if (!(e && e.status === 409 && e.code === 'needs_force')) throw e;
          if (!(await C.confirm({ title: 'Really terminate ' + p.name + '?', message: e.message, confirm: 'Terminate anyway', danger: true }))) return;
          await send(true);
        }
        C.toast({ level: 'ok', title: 'Process terminated', message: p.name }); load();
      } catch (e) { C.errorToast(e); }
    }
    function draw() {
      clear(host.querySelector('.tbl-host') || host);
      const box = host.querySelector('.tbl-host'); if (!box) return;
      const list = items.filter((p) => !q || (p.name + ' ' + p.path + ' ' + p.pid).toLowerCase().includes(q))
        .sort((a, b) => RANK[riskLevel(b.risk_level || b.risk_score) ] - RANK[riskLevel(a.risk_level || a.risk_score)] || (b.risk_score || 0) - (a.risk_score || 0));
      if (!list.length) { box.append(C.empty('processes', 'No processes to show', q ? 'Nothing matches the filter.' : 'The process list is empty.')); return; }
      box.append(C.table([
        { h: 'Process', render: (p) => h('div', {}, h('div', { class: 'cell-main' }, p.name), h('div', { class: 'cell-path', title: p.path }, p.path || 'System')) },
        { h: 'PID', cls: 'r', render: (p) => p.pid },
        { h: 'User', render: (p) => p.user || '–' },
        { h: 'Signature', render: (p) => (p.pending || p.signed === null || p.signed === undefined) ? h('span', { class: 'chip neutral' }, 'Checking') : p.signed ? h('span', {}, p.signer || 'Verified signature') : h('span', { class: 'chip warn' }, 'Not verified') },
        { h: 'Reputation', render: (p) => h('div', {}, h('div', {}, 'Seen ' + F.num(p.seen_count) + (p.seen_count === 1 ? ' time' : ' times')), h('div', { class: 'cell-sub' }, p.first_seen ? 'First seen ' + F.dshort(p.first_seen) : 'New')) },
        { h: 'Risk', render: (p) => riskChip(riskLevel(p.risk_level || p.risk_score), p.risk_score) },
        { h: '', cls: 'r', render: (p) => h('div', { class: 'acts' },
          h('button', { class: 'btn sm', type: 'button', 'aria-label': 'Scan ' + p.name, onclick: () => scanOne(p) }, 'Scan'),
          h('button', { class: 'btn sm', type: 'button', 'aria-label': 'Open location of ' + p.name, disabled: !p.path, onclick: () => openLoc(p) }, 'Open location'),
          h('button', { class: 'btn sm', type: 'button', 'aria-label': 'Terminate ' + p.name, onclick: () => terminate(p) }, 'Terminate')) }
      ], list, { caption: 'Running processes' }));
    }
    async function load() {
      clear(host); const box = h('div', { class: 'card tbl-host' }); const top = h('div'); host.append(top, box);
      const holder = h('div', { class: 'loading', role: 'status' }, 'Loading'); box.append(holder);
      try { items = rows(await A.api.get('/tools/processes')); clear(box); draw(); }
      catch (e) {
        clear(box); items = [];
        if (e && e.status === 501) { top.append(C.nextPhase()); top.style.marginBottom = '12px'; draw(); } else box.append(C.errorBox(e, load));
      }
    }
    load();
  };

  /* ================= Network connections ================= */
  A.views['tools/connections'] = function (root) {
    let group = false, timer; const hist = []; let throughput = false;
    const host = h('div', { class: 'stack' }); const chartBox = h('section', { class: 'card' }); const tblBox = h('section', { class: 'card' });
    const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'View' },
      [['Connections', false], ['By process', true]].map((o) => h('button', { type: 'button', 'aria-pressed': String(group === o[1]), onclick: () => { group = o[1]; seg.querySelectorAll('button').forEach((b, i) => b.setAttribute('aria-pressed', String((i === 1) === group))); draw(); } }, o[0])));
    root.append(C.pageHead('Network connections', 'Overview of established connections and real time statistics', seg, back), host);
    host.append(chartBox, tblBox);
    let data = [];
    const rate = (n) => F.bytes(n || 0) + '/s';
    function chart() {
      clear(chartBox);
      const W = 900, H = 160, L = 56, T = 8, B = 20, NS = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H); svg.setAttribute('class', 'chart'); svg.setAttribute('role', 'img');
      svg.setAttribute('aria-label', 'Bytes received and sent per second, last ' + hist.length + ' samples');
      const max = Math.max(1000, ...hist.map((s) => Math.max(s.i, s.o)));
      const add = (n, a, txt) => { const e = document.createElementNS(NS, n); Object.keys(a).forEach((k) => e.setAttribute(k, a[k])); if (txt !== undefined) e.textContent = txt; svg.appendChild(e); };
      [0, 1, 2].forEach((i) => { const y = T + (H - B - T) * (1 - i / 2); add('line', { x1: L, x2: W, y1: y, y2: y, class: 'grid' }); add('text', { x: L - 8, y: y + 4, 'text-anchor': 'end' }, F.bytes(max * i / 2) + '/s'); });
      const line = (key, color) => {
        if (hist.length < 2) return;
        const pts = hist.map((s, i) => (L + (W - L) * i / 59).toFixed(1) + ',' + (T + (H - B - T) * (1 - s[key] / max)).toFixed(1)).join(' ');
        add('polyline', { points: pts, fill: 'none', stroke: color, 'stroke-width': 2, 'stroke-linejoin': 'round' });
      };
      line('i', 'var(--teal)'); line('o', 'var(--warn-line)');
      chartBox.append(h('div', { class: 'card-head' }, h('h2', {}, 'Traffic'), h('span', { class: 'sub' }, 'Updated every 3 seconds')),
        h('div', { class: 'card-body' }, throughput ? svg : h('p', { class: 'hint' }, 'Per-second traffic is not reported for these connections.'),
          throughput ? h('div', { class: 'legend' }, h('span', {}, h('i', { style: 'background:var(--teal)' }), 'Received'), h('span', {}, h('i', { style: 'background:var(--warn-line)' }), 'Sent')) : null));
    }
    function draw() {
      clear(tblBox);
      if (!data.length) { tblBox.append(C.empty('connections', 'No connections', 'No active TCP or UDP connections right now.')); return; }
      if (group) {
        const g = {}; data.forEach((r) => { const k = (r.process || '?') + '|' + r.pid; (g[k] = g[k] || { process: r.process, pid: r.pid, n: 0, i: 0, o: 0 }); g[k].n++; g[k].i += r.bytes_in_s || 0; g[k].o += r.bytes_out_s || 0; });
        tblBox.append(C.table([
          { h: 'Process', render: (r) => h('div', {}, h('div', { class: 'cell-main' }, r.process || '–'), h('div', { class: 'cell-sub num' }, 'PID ' + r.pid)) },
          { h: 'Connections', cls: 'r', render: (r) => r.n }, { h: 'In', cls: 'r', render: (r) => rate(r.i) }, { h: 'Out', cls: 'r', render: (r) => rate(r.o) }
        ], Object.values(g).sort((a, b) => (b.i + b.o) - (a.i + a.o)), { caption: 'Connections by process' }));
        return;
      }
      tblBox.append(C.table([
        { h: 'Process', render: (r) => h('div', {}, h('div', { class: 'cell-main' }, r.process || '–'), h('div', { class: 'cell-sub num' }, 'PID ' + r.pid)) },
        { h: 'Local', render: (r) => h('span', { class: 'mono' }, r.local) }, { h: 'Remote', render: (r) => h('span', { class: 'mono' }, r.remote) },
        { h: 'Proto', render: (r) => String(r.proto || '').toUpperCase() },
        { h: 'State', render: (r) => h('span', { class: 'chip neutral' }, F.cap(String(r.state).replace('_', ' '))) },
        { h: 'In', cls: 'r', render: (r) => r.bytes_in_s === undefined ? '–' : rate(r.bytes_in_s) }, { h: 'Out', cls: 'r', render: (r) => r.bytes_out_s === undefined ? '–' : rate(r.bytes_out_s) }
      ], data, { caption: 'Network connections' }));
    }
    async function load() {
      try {
        data = rows(await A.api.get('/network/connections'));
        throughput = data.some((r) => r.bytes_in_s !== undefined || r.bytes_out_s !== undefined);
        hist.push({ i: data.reduce((a, r) => a + (r.bytes_in_s || 0), 0), o: data.reduce((a, r) => a + (r.bytes_out_s || 0), 0) }); if (hist.length > 60) hist.shift();
        chart(); draw();
      } catch (e) { clear(tblBox); tblBox.append(C.errorBox(e, load)); }
    }
    load(); timer = setInterval(() => { if (document.visibilityState === 'visible') load(); }, 3000);
    return () => clearInterval(timer);
  };

  /* ================= System inspector ================= */
  A.views['tools/sysinspector'] = function (root) {
    const host = h('div', { class: 'stack' });
    const exportBtn = h('button', { class: 'btn', type: 'button', onclick: async () => { try { await A.api.download('/tools/sysinspector/export?fmt=html', 'aegis-system-report.html'); C.toast({ level: 'ok', title: 'Report exported', message: 'HTML' }); } catch (e) { C.errorToast(e); } } }, icon('download', 16), 'Export HTML');
    root.append(C.pageHead('System inspector', 'Tool to collect detailed information about this system', [h('button', { class: 'btn primary', type: 'button', onclick: load }, icon('update', 16), 'Collect report'), exportBtn], back), host);
    const secs = (d) => {
      if (d && Array.isArray(d.sections)) return d.sections;
      if (d && d.sections && typeof d.sections === 'object') return Object.keys(d.sections).map((k) => ({ id: k, title: F.cap(k), items: d.sections[k] }));
      return [];
    };
    async function load() {
      clear(host);
      await C.load(host, () => A.api.get('/tools/sysinspector'), (d) => {
        const list = secs(d);
        if (!list.length) { host.append(h('div', { class: 'card' }, C.empty('inspector', 'No report yet', 'Choose Collect report to gather information about this PC.'))); return; }
        if (d.generated_at) host.append(h('p', { class: 'hint' }, 'Collected ' + F.date(d.generated_at) + '. Items are sorted by risk.'));
        list.forEach((s, i) => {
          const items = rows(s.items).slice().sort((a, b) => RANK[riskLevel(a.risk)] - RANK[riskLevel(b.risk)]);
          const worst = items.length ? riskLevel(items[0].risk) : 'low';
          host.append(h('details', { class: 'sec', open: worst !== 'low' || i === 0 },
            h('summary', {}, s.title || F.cap(s.id), h('span', { class: 'sub' }, items.length + ' items'), riskChip(worst)),
            C.table([{ h: 'Item', render: (r) => h('span', { class: 'cell-main' }, r.name) }, { h: 'Details', render: (r) => h('span', { class: 't2' }, F.mid(r.detail, 110)) }, { h: 'Risk', render: (r) => riskChip(riskLevel(r.risk)) }], items, { caption: s.title })));
        });
      }, { empty: { sections: [] } });
    }
    load();
  };

  /* ================= System cleaner ================= */
  A.views['tools/cleaner'] = function (root) {
    const host = h('div', { class: 'stack' });
    root.append(C.pageHead('System cleaner', 'Checks Windows settings that malware often changes. Nothing is changed unless you choose Reset.', null, back), host);
    async function act(c, op) {
      if (op === 'reset') {
        const ok = await C.confirm({ title: 'Reset ' + c.title + '?', message: 'A backup of the current value is saved first, so you can undo this.',
          facts: h('dl', { class: 'kv dlg-facts' }, h('dt', {}, 'Now'), h('dd', {}, c.current || '–'), h('dt', {}, 'After reset'), h('dd', {}, c.expected || '–')), confirm: 'Reset' });
        if (!ok) return;
      } else if (!(await C.confirm({ title: 'Undo the reset of ' + c.title + '?', message: 'The previous value is put back. This is the value malware may have set.', confirm: 'Undo reset' }))) return;
      try { await A.api.post('/tools/cleaner/' + encodeURIComponent(c.id) + '/' + op); C.toast({ level: 'ok', title: op === 'reset' ? 'Reset done' : 'Reset undone', message: c.title }); load(); } catch (e) { C.errorToast(e); }
    }
    async function load() {
      clear(host);
      await C.load(host, () => A.api.get('/tools/cleaner'), (d) => {
        const list = rows(d);
        if (!list.length) { host.append(h('div', { class: 'card' }, C.empty('cleaner', 'Nothing checked yet', 'The checks will appear here.'))); return; }
        const changed = list.filter((c) => c.status && c.status !== 'ok').length;
        host.append(h('div', { class: 'note' + (changed ? ' warn' : '') }, icon(changed ? 'warn' : 'check', 16), changed ? changed + ' setting' + (changed === 1 ? ' differs' : 's differ') + ' from the safe default.' : 'All checked settings are as expected.'),
          h('section', { class: 'card' }, list.map((c) => {
            const bad = c.status && c.status !== 'ok';
            const ic = icon(bad ? 'warn' : 'check', 24); ic.style.color = bad ? 'var(--bad-line)' : 'var(--ok-line)';
            return h('div', { class: 'mrow', style: 'grid-template-columns:28px minmax(0,1fr) minmax(0,260px) auto' }, ic,
              h('div', {}, h('div', { class: 'mn' }, c.title), h('div', { class: 'md' }, c.description)),
              h('div', { class: 'ms' + (bad ? ' off' : ''), style: 'text-align:left' }, c.current || ''),
              h('div', { class: 'acts' },
                bad && c.can_reset !== false ? h('button', { class: 'btn sm', type: 'button', 'aria-label': 'Reset ' + c.title, onclick: () => act(c, 'reset') }, 'Reset') : null,
                c.can_undo ? h('button', { class: 'btn sm', type: 'button', 'aria-label': 'Undo reset of ' + c.title, onclick: () => act(c, 'undo') }, 'Undo') : null));
          })));
      }, { empty: [] });
    }
    load();
  };

  /* ================= Network inspector ================= */
  A.views['tools/netinspector'] = function (root) {
    const host = h('div', { class: 'stack' });
    const scanBtn = h('button', { class: 'btn primary', type: 'button', onclick: scan }, icon('scan', 16), 'Scan network');
    root.append(C.pageHead('Network inspector', 'Check the security of your network', scanBtn, back), host);
    async function scan() {
      const ok = await C.confirm({ title: 'Scan your local network?', message: 'Aegis Shield will send a ping to each address in your local /24 network (for example 192.168.1.1 to 192.168.1.254) to find devices. It does not scan the internet and does not test passwords.', confirm: 'Scan network' });
      if (!ok) return;
      scanBtn.disabled = true;
      try { const d = await A.api.post('/tools/netinspector/scan', { confirm: true }); render(d && d.devices ? d : await A.api.get('/tools/netinspector')); C.toast({ level: 'ok', title: 'Network scan finished' }); }
      catch (e) { C.errorToast(e); }
      scanBtn.disabled = false;
    }
    function render(d) {
      const keep = host.querySelector('.note'); clear(host); if (keep) host.append(keep);
      const devs = d.devices || []; const ports = d.listening_ports || [];
      const exposed = ports.filter((p) => p.exposed).length;
      host.append(
        h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Devices on your network'), h('span', { class: 'sub' }, d.scanned_at ? 'Last scan ' + F.ago(d.scanned_at) : 'Not scanned yet')),
          devs.length ? C.table([
            { h: 'Device', render: (r) => h('div', {}, h('div', { class: 'cell-main' }, r.hostname || 'Unknown device'), h('div', { class: 'cell-sub' }, r.is_self ? 'This PC' : r.is_gateway ? 'Gateway' : '')) },
            { h: 'IP address', render: (r) => h('span', { class: 'mono' }, r.ip) }, { h: 'MAC', render: (r) => h('span', { class: 'mono' }, r.mac) },
            { h: 'Vendor', render: (r) => r.vendor || 'Unknown' }, { h: 'First seen', render: (r) => h('span', { class: 't2 num' }, F.dshort(r.first_seen)) }, { h: 'Last seen', render: (r) => h('span', { class: 't2 num' }, F.ago(r.last_seen)) },
            { h: '', render: (r) => r.flagged ? h('span', { class: 'chip warn' }, 'New device') : null }
          ], devs, { caption: 'Network devices' }) : C.empty('netinspector', 'No devices listed', 'Run a network scan to list devices.')),
        h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Ports open on this PC'), h('span', { class: 'sub' }, exposed + ' reachable from the network')),
          ports.length ? C.table([
            { h: 'Port', cls: 'r', render: (r) => r.port }, { h: 'Protocol', render: (r) => String(r.proto || '').toUpperCase() },
            { h: 'Process', render: (r) => h('div', {}, h('div', { class: 'cell-main' }, r.process), h('div', { class: 'cell-sub num' }, 'PID ' + r.pid)) },
            { h: 'Listening on', render: (r) => h('span', { class: 'mono' }, r.address) },
            { h: 'Exposure', render: (r) => h('span', { class: 'chip ' + (r.exposed ? 'warn' : 'ok') }, r.exposed ? 'Reachable from network' : 'This PC only') }
          ], ports, { caption: 'Listening ports' }) : C.empty('connections', 'No listening ports', 'Nothing is listening on this PC.')));
    }
    C.load(host, () => A.api.get('/tools/netinspector'), render, { empty: { devices: [], listening_ports: [] } });
  };
})();
