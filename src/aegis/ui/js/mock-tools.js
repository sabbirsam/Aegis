/* Mock data for the Tools, reports, logs and support endpoints. Design review only (?mock=1). */
(function () {
  'use strict';
  const A = window.Aegis;
  const M = A.mock; const db = M.db; const on = M.on;
  const { iso, err, MIN, HOUR, DAY } = M.util;
  const rnd = (seed) => { let x = seed >>> 0; return () => { x = (x * 1664525 + 1013904223) >>> 0; return x / 4294967296; }; };

  db.processes = [
    ['System', 4, 'SYSTEM', '', true, 'Microsoft Windows', 99999, 3650, 2], ['svchost.exe', 1788, 'SYSTEM', 'C:\\Windows\\System32\\svchost.exe', true, 'Microsoft Windows', 99999, 3650, 3],
    ['firefox.exe', 4120, 'Alex', 'C:\\Program Files\\Mozilla Firefox\\firefox.exe', true, 'Mozilla Corporation', 412, 220, 6], ['Teams.exe', 9012, 'Alex', 'C:\\Users\\Alex\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe', true, 'Microsoft Corporation', 380, 190, 8],
    ['Code.exe', 2260, 'Alex', 'C:\\Users\\Alex\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe', true, 'Microsoft Corporation', 301, 160, 9], ['python.exe', 6204, 'Alex', 'C:\\Python312\\python.exe', true, 'Python Software Foundation', 144, 90, 12],
    ['OneDrive.exe', 3340, 'Alex', 'C:\\Users\\Alex\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe', true, 'Microsoft Corporation', 520, 400, 7], ['setup_helper_9f2.exe', 7712, 'Alex', 'C:\\Users\\Alex\\AppData\\Local\\Temp\\setup_helper_9f2.exe', false, '', 1, 0, 78],
    ['netscan.exe', 8120, 'Alex', 'C:\\Users\\Alex\\Desktop\\old_tools\\netscan.exe', false, '', 2, 9, 58], ['updater.exe', 5530, 'Alex', 'C:\\Users\\Alex\\AppData\\Roaming\\SyncTool\\updater.exe', false, '', 4, 31, 41],
    ['explorer.exe', 2480, 'Alex', 'C:\\Windows\\explorer.exe', true, 'Microsoft Windows', 99999, 3650, 2], ['AegisService.exe', 3100, 'SYSTEM', 'C:\\Program Files\\Aegis\\AegisService.exe', true, 'Aegis Shield', 1, 12, 1]
  ].map((p) => ({ name: p[0], pid: p[1], user: p[2], path: p[3], signed: p[4], signer: p[5], seen_count: p[6], first_seen: iso(p[7] * DAY), risk_score: p[8], risk_level: p[8] >= 70 ? 'high' : p[8] >= 35 ? 'medium' : 'low', pending: p[1] === 5530 })).map((p) => (p.pending ? Object.assign(p, { signed: null }) : p));
  on('GET', /^\/tools\/processes$/, () => ({ items: db.processes }));
  on('POST', /^\/tools\/processes\/(\d+)\/scan$/, (m) => { const p = db.processes.find((x) => String(x.pid) === m[1]); if (!p) throw err(404, 'Process not found'); return { verdict: p.risk_score >= 70 ? 'SUSPICIOUS' : 'CLEAN', score: p.risk_score, reasons: p.risk_score >= 70 ? ['Unsigned file started from %TEMP%', 'High entropy'] : ['No reason to flag this file'] }; });
  on('POST', /^\/tools\/processes\/(\d+)\/terminate$/, (m, b) => { if (!b || b.confirm !== true) throw err(422, 'Confirmation required', 'confirm_required'); if (m[1] === '2480' && b.force !== true) throw err(409, 'Terminating Windows Explorer closes your desktop and taskbar. Send force=true if you really want that.', 'needs_force'); db.processes = db.processes.filter((x) => String(x.pid) !== m[1]); return { ok: true }; });

  on('GET', /^\/tools\/sysinspector$/, () => ({
    generated_at: new Date().toISOString(),
    sections: [
      { id: 'os', title: 'Operating system', items: [{ name: 'Windows 11 Home', detail: 'Build 26200, 64-bit, installed 2025-08-14', risk: 'low' }, { name: 'Secure Boot', detail: 'Enabled', risk: 'low' }, { name: 'Last boot', detail: '2 days ago', risk: 'low' }] },
      { id: 'hardware', title: 'Hardware', items: [{ name: 'CPU', detail: 'Intel Core i7-1255U, 10 cores', risk: 'low' }, { name: 'Memory', detail: '16 GB, 61% in use', risk: 'low' }, { name: 'Disk C:', detail: '512 GB, 41% free', risk: 'low' }] },
      { id: 'autoruns', title: 'Startup items', items: [{ name: 'SyncTool updater', detail: 'Run key, C:\\Users\\Alex\\AppData\\Roaming\\SyncTool\\updater.exe (unsigned)', risk: 'medium' }, { name: 'OneDrive', detail: 'Run key, signed by Microsoft Corporation', risk: 'low' }, { name: 'setup_helper_9f2', detail: 'Startup folder, unsigned, runs from Temp', risk: 'high' }] },
      { id: 'services', title: 'Services', items: [{ name: 'AegisService', detail: 'Running, automatic, signed', risk: 'low' }, { name: 'LegacyToolSvc', detail: 'Running, automatic, unsigned', risk: 'medium' }, { name: 'WinDefend', detail: 'Running, automatic, signed', risk: 'low' }] },
      { id: 'drivers', title: 'Drivers', items: [{ name: 'npf.sys', detail: 'Packet capture driver, signed, loaded', risk: 'low' }, { name: 'olddrv.sys', detail: 'Unsigned driver, loaded', risk: 'high' }] },
      { id: 'tasks', title: 'Scheduled tasks', items: [{ name: 'GoogleUpdateTaskMachine', detail: 'Daily, signed', risk: 'low' }, { name: 'SyncToolCheck', detail: 'Every 30 min, runs updater.exe, unsigned', risk: 'medium' }] },
      { id: 'hosts', title: 'Hosts file', items: [{ name: '127.0.0.1 localhost', detail: 'Default entry', risk: 'low' }, { name: '203.0.113.9 update.example-bank.com', detail: 'Redirects a banking host', risk: 'high' }] },
      { id: 'proxy', title: 'Proxy settings', items: [{ name: 'WinINET proxy', detail: 'Not set', risk: 'low' }, { name: 'PAC script', detail: 'Not set', risk: 'low' }] }
    ]
  }));
  on('GET', /^\/tools\/sysinspector\/export$/, () => new Blob(['<!doctype html><title>System report</title><h1>System report</h1>'], { type: 'text/html' }));

  db.cleaner = [
    { id: 'taskmgr', title: 'Task Manager', description: 'Task Manager must not be disabled by policy.', status: 'changed', current: 'Disabled (DisableTaskMgr = 1)', expected: 'Enabled', can_undo: false },
    { id: 'regedit', title: 'Registry Editor', description: 'Registry Editor must not be disabled by policy.', status: 'ok', current: 'Enabled', expected: 'Enabled', can_undo: false },
    { id: 'cmd', title: 'Command Prompt', description: 'Command Prompt must not be disabled by policy.', status: 'ok', current: 'Enabled', expected: 'Enabled', can_undo: false },
    { id: 'defender-ui', title: 'Windows Security app', description: 'The Windows Defender interface must not be hidden by policy.', status: 'ok', current: 'Visible', expected: 'Visible', can_undo: false },
    { id: 'hosts', title: 'Hosts file', description: 'The hosts file should only contain local entries.', status: 'changed', current: '1 entry redirects update.example-bank.com', expected: 'Only localhost entries', can_undo: true, can_reset: true },
    { id: 'proxy', title: 'Proxy', description: 'A proxy that you did not set can redirect your traffic.', status: 'ok', current: 'Not set', expected: 'Not set', can_undo: false },
    { id: 'explorer', title: 'Explorer file name extensions', description: 'Extensions should be visible so that invoice.pdf.exe is obvious.', status: 'ok', current: 'Visible', expected: 'Visible', can_undo: false },
    { id: 'ifeo', title: 'Image File Execution Options', description: 'Debugger entries here can hijack a program.', status: 'ok', current: 'No debugger entries', expected: 'No debugger entries', can_undo: false }
  ];
  on('GET', /^\/tools\/cleaner$/, () => ({ items: db.cleaner }));
  on('POST', /^\/tools\/cleaner\/([^/]+)\/(reset|undo)$/, (m) => {
    const c = db.cleaner.find((x) => x.id === m[1]); if (!c) throw err(404, 'Unknown check');
    if (m[2] === 'reset') { c.status = 'ok'; c.current = c.expected; c.can_undo = true; } else { c.status = 'changed'; c.current = 'Restored to the previous (changed) value'; c.can_undo = false; }
    return c;
  });

  db.devices = [
    { ip: '192.168.1.1', mac: '4C:ED:FB:12:90:A1', vendor: 'ASUSTek', hostname: 'router.lan', first_seen: iso(90 * DAY), last_seen: iso(1 * MIN), is_gateway: true },
    { ip: '192.168.1.24', mac: 'A4:6B:B6:33:0E:5C', vendor: 'Intel', hostname: 'ALEX-PC (this PC)', first_seen: iso(90 * DAY), last_seen: iso(0), is_self: true },
    { ip: '192.168.1.31', mac: 'F0:18:98:7A:21:D4', vendor: 'Apple', hostname: 'alexs-iphone', first_seen: iso(60 * DAY), last_seen: iso(10 * MIN) },
    { ip: '192.168.1.42', mac: 'B8:27:EB:90:11:76', vendor: 'Raspberry Pi', hostname: 'pi-hole.lan', first_seen: iso(45 * DAY), last_seen: iso(2 * MIN) },
    { ip: '192.168.1.57', mac: '3C:5A:B4:CC:08:19', vendor: 'Google', hostname: '', first_seen: iso(2 * DAY), last_seen: iso(3 * HOUR), flagged: true }
  ];
  const lports = [{ port: 135, proto: 'tcp', process: 'svchost.exe', pid: 1788, address: '0.0.0.0', exposed: true }, { port: 445, proto: 'tcp', process: 'System', pid: 4, address: '0.0.0.0', exposed: true }, { port: 8765, proto: 'tcp', process: 'python.exe', pid: 6204, address: '127.0.0.1', exposed: false }, { port: 3389, proto: 'tcp', process: 'svchost.exe', pid: 1052, address: '0.0.0.0', exposed: true }];
  on('GET', /^\/tools\/netinspector$/, () => ({ devices: db.devices, listening_ports: lports, scanned_at: iso(2 * HOUR) }));
  on('POST', /^\/tools\/netinspector\/scan$/, (m, b) => { if (!b || b.confirm !== true) throw err(422, 'Confirmation required', 'confirm_required'); if (m[1] === '2480' && b.force !== true) throw err(409, 'Terminating Windows Explorer closes your desktop and taskbar. Send force=true if you really want that.', 'needs_force'); return { devices: db.devices, listening_ports: lports, scanned_at: new Date().toISOString() }; });

  on('GET', /^\/reports\/security$/, (m, b, q) => {
    const days = +q.days || 30; const r = rnd(days); const by = [];
    for (let i = days - 1; i >= 0; i--) by.push({ date: new Date(Date.now() - i * DAY).toISOString().slice(0, 10), threats: r() < 0.7 ? 0 : Math.ceil(r() * 3), files_scanned: Math.round(20000 + r() * 40000) });
    return { days, files_scanned: by.reduce((a, d) => a + d.files_scanned, 0), threats_found: by.reduce((a, d) => a + d.threats, 0), threats_blocked: db.threatsBlocked, web_checks: 1284, web_blocked: 17, ransomware_blocks: 0, scans: 22, updates: 14, by_day: by };
  });

  const TYPES = ['detection', 'scan', 'update', 'protection', 'quarantine', 'system'];
  const MSG = { detection: ['Suspicious file flagged: setup_helper_9f2.exe', 'Download blocked: update_flash_player.exe'], scan: ['Quick scan completed: 18420 files, 0 threats', 'Full scan started'], update: ['Signatures 2026.11.23.1 installed', 'Update check: already current'], protection: ['Real-time file system protection paused', 'Firewall rule added'], quarantine: ['File moved to quarantine: eicar_test.com'], system: ['Service started', 'Settings saved'] };
  const lr = rnd(5); db.logs = [];
  for (let i = 0; i < 140; i++) { const t = TYPES[Math.floor(lr() * TYPES.length)]; const ms = MSG[t]; db.logs.push({ id: 'l' + i, timestamp: iso(i * 47 * MIN + Math.floor(lr() * 20) * MIN), type: t, level: t === 'detection' ? 'warn' : (lr() < 0.06 ? 'error' : 'info'), message: ms[Math.floor(lr() * ms.length)] }); }
  function filt(q) {
    let rows = db.logs.slice();
    if (q.type) rows = rows.filter((x) => x.type === q.type);
    if (q.level) rows = rows.filter((x) => x.level === q.level);
    if (q.since) rows = rows.filter((x) => new Date(x.timestamp) >= new Date(q.since));
    if (q.q) rows = rows.filter((x) => x.message.toLowerCase().includes(q.q.toLowerCase()));
    return rows;
  }
  on('GET', /^\/logs$/, (m, b, q) => { const rows = filt(q); const off = +q.offset || 0; const lim = +q.limit || 50; return { items: rows.slice(off, off + lim), total: rows.length }; });
  on('GET', /^\/logs\/export$/, (m, b, q) => { const rows = filt(q); return q.fmt === 'json' ? new Blob([JSON.stringify(rows, null, 2)], { type: 'application/json' }) : new Blob(['timestamp,type,level,message\r\n' + rows.map((r) => [r.timestamp, r.type, r.level, '"' + r.message + '"'].join(',')).join('\r\n')], { type: 'text/csv' }); });

  on('POST', /^\/support\/diagnostics$/, () => ({ path: 'C:\\Users\\Alex\\Documents\\Aegis\\diagnostics-20261123.zip', size: 184320 }));
  on('GET', /^\/settings\/export$/, () => new Blob([JSON.stringify(db.settings, null, 2)], { type: 'application/json' }));
  on('POST', /^\/settings\/import$/, (m, b) => { if (!b || typeof b !== 'object') throw err(422, 'Not a settings file'); db.settings = b; return { ok: true }; });
  on('POST', /^\/protection\/([^/]+)\/pause$/, (m, b) => {
    const k = m[1]; if (!(k in db.modules)) throw err(404, 'Unknown module');
    db.modules[k] = false; db.pauses[k] = { until: b && b.until_restart ? 'restart' : new Date(Date.now() + ((b && b.minutes) || 10) * MIN).toISOString() };
    return { module: k, enabled: false, paused_until: db.pauses[k].until };
  });
  on('POST', /^\/scan\/([^/]+)\/dismiss$/, (m) => { const r = db.reports.find((x) => x.id === m[1]); if (!r) throw err(404, 'Scan not found'); r.dismissed = true; return { ok: true }; });
})();
(function () {
  const A = window.Aegis; const db = A.mock.db;
  A.mock.on('GET', /^\/network\/connections$/, () => ({ items: db.connections.map((c, i) => (i < 5 ? Object.assign({}, c, { bytes_in_s: Math.round((c.bytes_in_s || 20000 * (i + 1)) * (0.6 + Math.random() * 0.8)), bytes_out_s: Math.round((c.bytes_out_s || 3000 * (i + 1)) * (0.6 + Math.random() * 0.8)) }) : c)) }));
})();
