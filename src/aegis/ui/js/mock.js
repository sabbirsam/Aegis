/* Mock backend for demos and standalone testing. Mirrors the response shapes the UI expects (see docs/UI.md). */
(function () {
  'use strict';
  const A = (window.Aegis = window.Aegis || {});
  const MIN = 60e3, HOUR = 3600e3, DAY = 86400e3;
  const iso = (ms) => new Date(Date.now() - ms).toISOString();
  const err = (status, message, code) => { const e = new A.api.ApiError(message, status, code); return e; };
  const delay = (v, ms) => new Promise((r) => setTimeout(() => r(JSON.parse(JSON.stringify(v === undefined ? {} : v))), ms === undefined ? 120 : ms));
  const hex = (seed) => { let s = '', x = seed * 2654435761 >>> 0; for (let i = 0; i < 64; i++) { x = (x * 1664525 + 1013904223) >>> 0; s += (x >>> 28).toString(16); } return s; };

  const db = {
    modules: { realtime: false, ransomware: true, web: true, firewall: true, ai: true },
    pauses: { realtime: { until: 'restart' } },
    features: { folderguard: false, web: true, firewall: true, ai: true, netinspector: false, securefiles: false, scheduler: true, cleaner: false, rollback: true },
    sigVersion: '2026.11.23.1', modelVersion: 'aegis-ml 0.4.2',
    lastUpdateOk: Date.now() - 2 * HOUR, lastCheck: Date.now() - 2 * HOUR,
    pendingUpdate: null, rollbackAvailable: true,
    threatsBlocked: 14,
    forceState: null,
    settings: {
      scan: { archives: true, archive_depth: 3, max_file_mb: 200, on_detect: 'ask', scan_removable: true, scan_on_download: true },
      realtime: { on_create: true, on_modify: true, on_execute: true },
      ransomware: { protected_folders: ['C:\\Users\\Alex\\Documents', 'C:\\Users\\Alex\\Pictures', 'C:\\Users\\Alex\\Desktop'] },
      web: { allowlist: ['intranet.example.org', 'docs.python.org'] },
      notifications: { toasts: true, detections: true, updates: true, protection_changes: true },
      cloud: { enabled: false, ask_before_upload: true }
    },
    exclusions: [
      { id: 'x1', kind: 'path', value: 'D:\\Builds\\cache', created_at: iso(12 * DAY) },
      { id: 'x2', kind: 'extension', value: '.vmdk', created_at: iso(30 * DAY) },
      { id: 'x3', kind: 'hash', value: hex(77), created_at: iso(3 * DAY) }
    ],
    schedules: [
      { id: 's1', name: 'Nightly quick scan', kind: 'quick', frequency: 'daily', time: '02:30', days: [], interval_hours: 0, paths: [], enabled: true },
      { id: 's2', name: 'Weekend full scan', kind: 'full', frequency: 'weekly', time: '04:00', days: [6], interval_hours: 0, paths: [], enabled: true },
      { id: 's3', name: 'Downloads sweep', kind: 'custom', frequency: 'interval', time: '', days: [], interval_hours: 6, paths: ['C:\\Users\\Alex\\Downloads'], enabled: false }
    ],
    firewall: [
      { id: 'f1', name: 'Aegis: block legacy-updater.exe outbound', direction: 'out', action: 'block', program: 'C:\\Program Files (x86)\\LegacyTool\\legacy-updater.exe', remote_ip: '', port: '', protocol: 'any', enabled: true },
      { id: 'f2', name: 'Aegis: block 203.0.113.0/24', direction: 'out', action: 'block', program: '', remote_ip: '203.0.113.0/24', port: '', protocol: 'any', enabled: true },
      { id: 'f3', name: 'Aegis: block telnet outbound', direction: 'out', action: 'block', program: '', remote_ip: '', port: '23', protocol: 'tcp', enabled: true }
    ],
    connections: [
      { pid: 4120, process: 'firefox.exe', local: '192.168.1.24:51822', remote: '151.101.65.69:443', state: 'ESTABLISHED', proto: 'tcp', bytes_in_s: 182000, bytes_out_s: 12400 },
      { pid: 4120, process: 'firefox.exe', local: '192.168.1.24:51840', remote: '142.250.74.35:443', state: 'ESTABLISHED', proto: 'tcp' },
      { pid: 9012, process: 'Teams.exe', local: '192.168.1.24:52011', remote: '52.113.194.132:443', state: 'ESTABLISHED', proto: 'tcp' },
      { pid: 1788, process: 'svchost.exe', local: '0.0.0.0:135', remote: '0.0.0.0:0', state: 'LISTEN', proto: 'tcp' },
      { pid: 3340, process: 'OneDrive.exe', local: '192.168.1.24:51377', remote: '13.107.42.12:443', state: 'ESTABLISHED', proto: 'tcp' },
      { pid: 6204, process: 'python.exe', local: '127.0.0.1:8765', remote: '0.0.0.0:0', state: 'LISTEN', proto: 'tcp' },
      { pid: 2260, process: 'Code.exe', local: '192.168.1.24:51690', remote: '140.82.112.4:443', state: 'TIME_WAIT', proto: 'tcp' }
    ]
  };

  function F(id, path, verdict, score, name, cat, layers, reasons, ago, status) {
    return { id, path, sha256: hex(id.length * 31 + path.length), verdict, score, threat_name: name, category: cat, layers, reasons, timestamp: iso(ago), status: status || 'open' };
  }
  const sigL = (hit, text) => ({ hit, score: hit ? 100 : 0, verdict: hit ? 'MALICIOUS' : 'CLEAN', reasons: text ? [text] : [] });
  db.detections = [
    F('d1', 'C:\\Users\\Alex\\Downloads\\eicar_test.com', 'MALICIOUS', 100, 'EICAR-Test-File', 'test', { signature: sigL(true, 'SHA-256 matches built-in EICAR test signature'), heuristic: { score: 12, reasons: ['Tiny file, no PE header'] }, ml: { probability: 0.08, reasons: ['Not an executable format'] } }, ['Signature match: EICAR-Test-File', 'A signature hit decides the verdict on its own'], 25 * MIN, 'quarantined'),
    F('d2', 'C:\\Users\\Alex\\AppData\\Local\\Temp\\setup_helper_9f2.exe', 'SUSPICIOUS', 78, 'Heur.PackedDropper', 'dropper', { signature: sigL(false), heuristic: { score: 74, reasons: ['Section entropy 7.8 (packed)', 'Imports VirtualAlloc, WriteProcessMemory, CreateRemoteThread', 'Executed from the Temp folder'] }, ml: { probability: 0.83, reasons: ['High entropy in .text', 'Few imports for file size', 'No version resource'] } }, ['Heuristic and ML layers agree', 'Unsigned file launched from %TEMP%'], 3 * HOUR),
    F('d3', 'C:\\Users\\Alex\\Downloads\\Invoice_2291.pdf.exe', 'SUSPICIOUS', 66, 'Heur.DoubleExtension', 'trojan', { signature: sigL(false), heuristic: { score: 69, reasons: ['Double extension .pdf.exe', 'Document icon on an executable'] }, ml: { probability: 0.62, reasons: ['Resource icon mismatch', 'Small import table'] } }, ['Heuristic and ML layers agree'], 5 * HOUR, 'open'),
    F('d4', 'C:\\Users\\Alex\\Documents\\macros\\sync.ps1', 'SUSPICIOUS', 45, 'ML.ScriptObfuscated', 'script', { signature: sigL(false), heuristic: { score: 31, reasons: ['Long base64 string'] }, ml: { probability: 0.71, reasons: ['Character n-gram profile close to obfuscated downloaders'] } }, ['Only the ML layer flagged this file. One layer alone is capped at Suspicious and is never acted on automatically'], 1 * DAY, 'open'),
    F('d5', 'C:\\Users\\Alex\\Downloads\\keygen_v2.zip', 'MALICIOUS', 100, 'Trojan.GenericKD.4417', 'trojan', { signature: sigL(true, 'Byte pattern rule TRJ-0172 matched at offset 0x4a20'), heuristic: { score: 88, reasons: ['Embedded PE in archive', 'Persistence key string'] }, ml: { probability: 0.96, reasons: ['Import profile typical for trojans'] } }, ['Signature match: TRJ-0172'], 2 * DAY, 'quarantined'),
    F('d6', 'D:\\Builds\\tools\\packer.exe', 'SUSPICIOUS', 52, 'Heur.Packer.UPX', 'packer', { signature: sigL(false), heuristic: { score: 55, reasons: ['UPX section names'] }, ml: { probability: 0.31, reasons: ['Known developer tool layout'] } }, ['Heuristic only. Does not reach the agreement threshold'], 4 * DAY, 'ignored'),
    F('d7', 'C:\\Users\\Alex\\Downloads\\crack_setup.exe', 'MALICIOUS', 100, 'Win32/Agent.XQ', 'trojan', { signature: sigL(true, 'SHA-256 in signature set 2026.11.19.3'), heuristic: { score: 91, reasons: ['Writes Run key', 'Packed'] }, ml: { probability: 0.97, reasons: ['Strong match'] } }, ['Signature match'], 6 * DAY, 'quarantined'),
    F('d8', 'C:\\Users\\Alex\\Desktop\\old_tools\\netscan.exe', 'SUSPICIOUS', 58, 'Heur.NetTool', 'riskware', { signature: sigL(false), heuristic: { score: 60, reasons: ['Raw socket imports', 'Port scanning strings'] }, ml: { probability: 0.58, reasons: ['Network tool profile'] } }, ['Heuristic and ML layers agree. Often a legitimate admin tool'], 9 * DAY, 'open')
  ];
  db.quarantine = db.detections.filter((d) => d.status === 'quarantined').map((d, i) => ({
    id: 'q' + (i + 1), detection_id: d.id, original_path: d.path, sha256: d.sha256, threat_name: d.threat_name, size: [68, 4812034, 1203712][i] || 20480, quarantined_at: d.timestamp, reason: d.reasons[0]
  }));
  db.reports = [
    { id: 'r0', kind: 'initial', title: 'Initial scan', started_at: iso(20 * HOUR), duration_s: 2410, files_scanned: 402118, threats: 9, cleaned: 8, state: 'completed', dismissed: false },
    { id: 'r1', kind: 'quick', started_at: iso(2 * HOUR), duration_s: 94, files_scanned: 18420, threats: 0, cleaned: 0, state: 'completed', dismissed: false },
    { id: 'r2', kind: 'custom', started_at: iso(25 * MIN), duration_s: 6, files_scanned: 41, threats: 1, cleaned: 0, state: 'completed', dismissed: true },
    { id: 'r3', kind: 'full', started_at: iso(2 * DAY), duration_s: 3150, files_scanned: 612844, threats: 1, cleaned: 1, state: 'completed', dismissed: true },
    { id: 'r4', kind: 'quick', started_at: iso(3 * DAY), duration_s: 88, files_scanned: 18102, threats: 0, cleaned: 0, state: 'completed', dismissed: true },
    { id: 'r5', kind: 'quick', started_at: iso(4 * DAY), duration_s: 31, files_scanned: 7210, threats: 0, cleaned: 0, state: 'cancelled', dismissed: true }
  ];

  /* Scan simulation */
  const scans = {};
  const bus = new Set();
  const emit = (ev) => bus.forEach((fn) => fn(ev));
  function findingsFor(kind) {
    return [
      db.detections[1], db.detections[3]
    ].map((d) => Object.assign({}, d, { id: 'sf-' + d.id, status: 'open' }));
  }
  function startScan(kind, paths) {
    const id = 'sc' + Date.now();
    const total = kind === 'full' ? 9800 : kind === 'quick' ? 2600 : 1400;
    const s = { id, kind, paths: paths || [], state: 'running', total, files: 0, threats: 0, started: Date.now(), elapsed: 0, findings: [], pool: findingsFor(kind) };
    s.timer = setInterval(() => {
      if (s.state !== 'running') return;
      s.elapsed += 0.4;
      s.files = Math.min(total, s.files + Math.round(total / 60 * (0.6 + Math.random() * 0.8)));
      const frac = s.files / total;
      if (frac > 0.3 && s.pool.length === 2) { s.findings.push(s.pool.shift()); s.threats++; }
      if (frac > 0.7 && s.pool.length === 1) { s.findings.push(s.pool.shift()); s.threats++; }
      if (s.files >= total) {
        s.state = 'completed'; clearInterval(s.timer);
        db.reports.unshift({ id: 'r' + Date.now(), kind, started_at: new Date(s.started).toISOString(), duration_s: Math.round(s.elapsed), files_scanned: total, threats: s.threats, cleaned: 0, state: 'completed', dismissed: false });
        emit({ type: 'scan', message: 'Scan finished: ' + s.threats + ' item(s) need review', level: s.threats ? 'warn' : 'ok', title: 'Scan complete' });
      }
    }, 400);
    scans[id] = s; return s;
  }
  const FILES = ['C:\\Windows\\System32\\drivers\\etc\\hosts', 'C:\\Users\\Alex\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cache\\f_00a1c2', 'C:\\Program Files\\Common Files\\Microsoft Shared\\ink\\en-US\\tipresx.dll.mui', 'C:\\Users\\Alex\\Documents\\Projects\\quarterly_report_final_v7.xlsx', 'C:\\ProgramData\\Package Cache\\{a5c1}\\vc_redist.x64.exe', 'C:\\Users\\Alex\\Downloads\\setup_helper_9f2.exe', 'C:\\Users\\Alex\\AppData\\Roaming\\Code\\logs\\20261123T083012\\main.log'];
  function scanView(s) {
    return {
      id: s.id, kind: s.kind, state: s.state,
      progress: { files_scanned: s.files, files_total: s.total, percent: Math.round(s.files / s.total * 100), current_file: s.state === 'completed' ? '' : FILES[s.files % FILES.length], threats: s.threats, elapsed_s: Math.round(s.elapsed) },
      findings: s.findings
    };
  }

  let sseStarted = false;
  function startSse() {
    if (sseStarted) return; sseStarted = true;
    if (new URLSearchParams(location.search).get('demo')) return;
    setTimeout(() => emit({ type: 'detection', level: 'warn', title: 'Download blocked', path: 'C:\\Users\\Alex\\Downloads\\update_flash_player.exe', message: 'Suspicious. Not opened; review in Threats & history.' }), 7000);
    setTimeout(() => emit({ type: 'update', level: 'info', title: 'Signatures checked', message: 'Signature set 2026.11.23.1 is current.' }), 16000);
  }

  const NAMES = { realtime: 'Real-time file system protection', firewall: 'Firewall management', ransomware: 'Ransomware shield', web: 'Web protection', ai: 'AI detection' };
  const outdated = () => Date.now() - db.lastUpdateOk > 3 * DAY;
  function scansList() {
    return db.reports.filter((r) => !r.dismissed).map((r) => ({ id: r.id, kind: r.kind, title: r.title || null, state: r.state, started_at: r.started_at, finished_at: new Date(new Date(r.started_at).getTime() + r.duration_s * 1000).toISOString(), files_scanned: r.files_scanned, threats: r.threats, cleaned: r.cleaned || 0, dismissed: false }));
  }
  function status() {
    const m = db.modules; const problems = [];
    for (const k of ['realtime', 'firewall', 'ransomware', 'web', 'ai']) {
      if (!m[k]) {
        const paused = db.pauses[k];
        problems.push({ id: 'off:' + k, title: NAMES[k] + (paused ? ' is paused' : ' is turned off'), text: k === 'realtime' ? 'This feature is paused and your computer is not protected against some types of threats. This is very dangerous and protection should be re-enabled immediately.' : 'This feature is off, so your computer is less protected than it should be.', fix_label: 'Enable ' + NAMES[k].toLowerCase(), fix_action: 'enable:' + k, level: k === 'realtime' ? 'bad' : 'warn' });
      }
    }
    if (outdated()) problems.push({ id: 'stale', title: 'Detection rules are out of date', text: 'Signatures are more than 3 days old. New threats may not be recognised.', fix_label: 'Update now', fix_action: 'update', level: 'warn' });
    if (db.forceState === 'threat') problems.unshift({ id: 'threat', title: 'A malicious file is still active', text: '1 file flagged as malicious is still active on this PC.', fix_label: 'Review detections', fix_action: '#/tools/threats', level: 'bad' });
    let state = 'protected';
    if (problems.length) state = problems.some((p) => p.level === 'bad') ? 'threat' : 'attention';
    const scans = scansList();
    const modules = Object.fromEntries(Object.entries(m).map(([k, v]) => [k, v ? { enabled: true } : { enabled: false, paused_until: db.pauses[k] ? db.pauses[k].until : null }]));
    return {
      state, problems, causes: problems.map((p) => ({ text: p.title, fix_label: p.fix_label, fix_action: p.fix_action })), modules, is_admin: false,
      badges: { overview: problems.length, scan: scans.filter((x) => x.threats).length, update: outdated() ? 1 : 0, setup: Object.values(m).filter((v) => !v).length },
      features: Object.entries(db.features).map(([id, configured]) => ({ id, configured })),
      scans, version: '1.0.0', data_dir: 'C:\\Users\\Alex\\AppData\\Local\\AegisShield'
    };
  }

  const routes = [];
  const on = (method, re, fn) => routes.push({ method, re, fn });

  on('GET', /^\/status$/, () => status());
  on('GET', /^\/dashboard$/, () => {
    const last = db.reports.find((r) => r.state === 'completed');
    return {
      status: status(),
      last_scan: last ? { id: last.id, kind: last.kind, finished_at: new Date(new Date(last.started_at).getTime() + last.duration_s * 1000).toISOString(), files_scanned: last.files_scanned, threats: last.threats } : null,
      signature_version: db.sigVersion, model_version: db.modelVersion,
      threats_blocked: db.threatsBlocked, threats_blocked_prev: 9, period_days: 30,
      open_detections: db.detections.filter((d) => d.status === 'open').length,
      quarantine_count: db.quarantine.length,
      health: { engine_cpu_pct: 3, engine_mem_mb: 142, disk_free_pct: 41, db_ok: true, realtime_queue: 0, uptime_s: 18 * 3600 },
      is_admin: false
    };
  });
  on('POST', /^\/scan$/, (m, b) => { const s = startScan(b.kind, b.paths); return { scan_id: s.id }; });
  on('GET', /^\/scan\/([^/]+)$/, (m) => { const s = scans[m[1]]; if (!s) throw err(404, 'Scan not found'); return scanView(s); });
  on('POST', /^\/scan\/([^/]+)\/cancel$/, (m) => { const s = scans[m[1]]; if (!s) throw err(404, 'Scan not found'); s.state = 'cancelled'; clearInterval(s.timer); return scanView(s); });
  on('POST', /^\/scan\/([^/]+)\/pause$/, (m) => { const s = scans[m[1]]; if (!s) throw err(404, 'Scan not found'); s.state = 'paused'; return scanView(s); });
  on('POST', /^\/scan\/([^/]+)\/resume$/, (m) => { const s = scans[m[1]]; if (!s) throw err(404, 'Scan not found'); s.state = 'running'; return scanView(s); });

  on('GET', /^\/detections$/, (m, b, q) => {
    let items = db.detections.slice();
    if (q.verdict) items = items.filter((d) => d.verdict === q.verdict.toUpperCase());
    if (q.status) items = items.filter((d) => d.status === q.status);
    if (q.q) items = items.filter((d) => (d.path + d.threat_name + d.sha256).toLowerCase().includes(q.q.toLowerCase()));
    if (q.limit) items = items.slice(0, +q.limit);
    return { items, total: items.length };
  });
  on('POST', /^\/detections\/([^/]+)\/(quarantine|ignore)$/, (m) => {
    const d = db.detections.find((x) => x.id === m[1] || ('sf-' + x.id) === m[1]);
    if (!d) throw err(404, 'Detection not found');
    if (m[2] === 'ignore') { d.status = 'ignored'; return d; }
    d.status = 'quarantined';
    db.quarantine.unshift({ id: 'q' + Date.now(), detection_id: d.id, original_path: d.path, sha256: d.sha256, threat_name: d.threat_name, size: 52224, quarantined_at: new Date().toISOString(), reason: d.reasons[0] });
    return d;
  });

  on('GET', /^\/quarantine$/, () => ({ items: db.quarantine }));
  on('POST', /^\/quarantine\/([^/]+)\/restore$/, (m, b) => {
    const i = db.quarantine.findIndex((x) => x.id === m[1]); if (i < 0) throw err(404, 'Not in quarantine');
    const q = db.quarantine.splice(i, 1)[0]; const d = db.detections.find((x) => x.id === q.detection_id); if (d) d.status = 'ignored';
    return { ok: true, restored_to: (b && b.dest) || q.original_path };
  });
  on('POST', /^\/quarantine\/([^/]+)\/delete$/, (m) => {
    const i = db.quarantine.findIndex((x) => x.id === m[1]); if (i < 0) throw err(404, 'Not in quarantine');
    db.quarantine.splice(i, 1); return { ok: true };
  });

  on('GET', /^\/settings$/, () => db.settings);
  on('PUT', /^\/settings$/, (m, b) => { db.settings = b; return db.settings; });
  on('GET', /^\/exclusions$/, () => ({ items: db.exclusions }));
  on('POST', /^\/exclusions$/, (m, b) => { const x = { id: 'x' + Date.now(), kind: b.kind, value: b.value, created_at: new Date().toISOString() }; db.exclusions.push(x); return x; });
  on('DELETE', /^\/exclusions\/([^/]+)$/, (m) => { db.exclusions = db.exclusions.filter((x) => x.id !== m[1]); return { ok: true }; });
  on('GET', /^\/schedules$/, () => ({ items: db.schedules.map(withNext) }));
  on('PUT', /^\/schedules$/, (m, b) => { db.schedules = (b.items || b).map((s, i) => Object.assign({ id: 's' + Date.now() + i }, s)); return { items: db.schedules.map(withNext) }; });
  function withNext(s) {
    const n = new Date(); let when = null;
    if (s.enabled) {
      if (s.frequency === 'interval') when = new Date(Date.now() + (s.interval_hours || 1) * HOUR / 2);
      else {
        const [hh, mm] = (s.time || '02:00').split(':').map(Number);
        when = new Date(n.getFullYear(), n.getMonth(), n.getDate(), hh, mm);
        for (let i = 0; i < 9; i++) { if (when > n && (s.frequency === 'daily' || (s.days || []).includes(when.getDay()))) break; when = new Date(when.getTime() + DAY); }
      }
    }
    return Object.assign({}, s, { next_run: when ? when.toISOString() : null });
  }

  on('POST', /^\/update\/check$/, () => {
    db.lastCheck = Date.now();
    db.pendingUpdate = db.pendingUpdate || { signatures: '2026.11.23.4', model: null, size: 1843200 };
    return { available: true, current: { signatures: db.sigVersion, model: db.modelVersion }, latest: db.pendingUpdate, checked_at: new Date().toISOString(), signature_valid: true };
  });
  on('POST', /^\/update\/apply$/, () => {
    if (!db.pendingUpdate) throw err(409, 'No update has been checked');
    db.sigVersion = db.pendingUpdate.signatures; db.pendingUpdate = null; db.lastUpdateOk = Date.now(); db.rollbackAvailable = true;
    return { ok: true, version: db.sigVersion, signature_verified: true };
  });
  on('POST', /^\/update\/rollback$/, () => { db.sigVersion = '2026.11.21.2'; return { ok: true, version: db.sigVersion }; });
  on('GET', /^\/update$/, () => ({ signature_version: db.sigVersion, model_version: db.modelVersion, last_check: new Date(db.lastCheck).toISOString(), last_success: new Date(db.lastUpdateOk).toISOString(), rollback_available: db.rollbackAvailable, pending: db.pendingUpdate }));
  on('POST', /^\/update\/import$/, () => { throw err(422, 'Bundle signature could not be verified. Nothing was applied.'); });

  on('GET', /^\/firewall\/rules$/, () => ({ items: db.firewall }));
  on('POST', /^\/firewall\/rules$/, (m, b) => { if (!b.name) throw err(422, 'Rule needs a name'); const r = Object.assign({ id: 'f' + Date.now(), enabled: true, action: 'block' }, b); db.firewall.push(r); return r; });
  on('DELETE', /^\/firewall\/rules\/([^/]+)$/, (m) => { db.firewall = db.firewall.filter((r) => r.id !== m[1]); return { ok: true }; });
  on('GET', /^\/network\/connections$/, () => ({ items: db.connections }));
  on('POST', /^\/web\/check$/, (m, b) => {
    const u = String(b.url || '').toLowerCase();
    if (/login|verify|secure.*\.(xyz|top)|\d+\.\d+\.\d+\.\d+/.test(u) || u.includes('free-gift')) return { verdict: 'SUSPICIOUS', score: 71, reasons: ['Host is a bare IP address or look-alike', 'Login keywords in a non-brand domain', 'Domain age is not checked offline'] };
    if (u.includes('evil') || u.includes('malware')) return { verdict: 'MALICIOUS', score: 100, reasons: ['Host is on the local blocklist'] };
    return { verdict: 'CLEAN', score: 4, reasons: ['No blocklist entry', 'No phishing patterns in the address'] };
  });
  on('GET', /^\/reports$/, () => ({ items: db.reports }));
  on('GET', /^\/reports\/([^/]+)$/, (m, b, q) => {
    const r = db.reports.find((x) => x.id === m[1]); if (!r) throw err(404, 'Report not found');
    const fmt = q.fmt || 'json';
    if (fmt === 'csv') return new Blob(['path,verdict,score\r\n"C:\\Users\\Alex\\Downloads\\x.exe",SUSPICIOUS,78\r\n'], { type: 'text/csv' });
    if (fmt === 'html') return new Blob(['<!doctype html><title>Report ' + r.id + '</title><h1>Scan report ' + r.id + '</h1><p>' + r.files_scanned + ' files, ' + r.threats + ' threats.</p>'], { type: 'text/html' });
    return new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' });
  });
  on('POST', /^\/protection\/([^/]+)\/toggle$/, (m, b) => {
    const k = m[1]; if (!(k in db.modules)) throw err(404, 'Unknown module');
    db.modules[k] = b && typeof b.enabled === 'boolean' ? b.enabled : !db.modules[k];
    if (db.modules[k]) delete db.pauses[k];
    if (!db.modules[k]) emit({ type: 'protection', level: 'warn', title: 'Protection changed', message: k + ' was turned off' });
    return { module: k, enabled: db.modules[k] };
  });

  A.mock = {
    db, on: (method, re, fn) => routes.unshift({ method, re, fn }), util: { iso, err, MIN, HOUR, DAY, emit },
    setScenario(name) {
      if (name === 'ok') { db.detections.forEach((d) => { if (d.status === 'open') d.status = 'ignored'; }); db.quiet = true; Object.keys(db.modules).forEach((k) => { db.modules[k] = true; }); db.pauses = {}; db.reports.forEach((r) => { r.dismissed = true; }); db.forceState = null; }
      if (name === 'attention') { db.modules.realtime = true; delete db.pauses.realtime; db.modules.web = false; }
      if (name === 'threat') db.forceState = 'threat';
    },
    subscribe(fn) { bus.add(fn); startSse(); return () => bus.delete(fn); },
    handle(method, fullPath, body, opt) {
      const [path, query] = fullPath.split('?');
      const q = Object.fromEntries(new URLSearchParams(query || ''));
      for (const r of routes) {
        if (r.method !== method) continue;
        const m = path.match(r.re); if (!m) continue;
        try {
          const out = r.fn(m, body, q);
          if (out instanceof Blob) return Promise.resolve(opt && opt.blob ? out : out);
          return delay(out);
        } catch (e) { return new Promise((_, rej) => setTimeout(() => rej(e), 120)); }
      }
      return Promise.reject(err(404, 'No mock for ' + method + ' ' + path));
    }
  };
})();
