/* Mock data for the v3 routes and event topics (?mock=1 only). No real keys, hosts or people. */
(function () {
  'use strict';
  const A = window.Aegis;
  const M = A.mock; const db = M.db; const on = M.on;
  const { iso, err, MIN, HOUR, DAY, emit } = M.util;
  const sha = 'ab12cd34'.repeat(8);
  const later = (ms) => new Date(Date.now() + ms).toISOString();
  const find = (list, id) => { const x = list.find((i) => String(i.id) === decodeURIComponent(id)); if (!x) throw err(404, 'Not found'); return x; };
  const drop = (list, x) => list.splice(list.indexOf(x), 1);
  const ok = () => ({ ok: true });

  /* AI */
  const nowS = () => Math.floor(Date.now() / 1000);
  let keys = [
    { id: 1, provider: 'anthropic', label: 'Claude main', key: 'sk-…4f2a', model: 'claude-opus-5-6', base_url: '', priority: 0, enabled: true, status: 'ready', cooldown_until: null, last_error: '', today: { requests: 37, ok: 37, failures: 0 } },
    { id: 2, provider: 'gemini', label: 'Gemini backup', key: 'AI…9kQz', model: 'gemini-flash-latest', base_url: '', priority: 1, enabled: true, status: 'cooling', cooldown_until: nowS() + 120, last_error: '429 quota exceeded', today: { requests: 120, ok: 117, failures: 3 } },
    { id: 3, provider: 'openai', label: 'Local server', key: 'sk-…0000', model: 'local-model', base_url: 'http://127.0.0.1:11434/v1', priority: 2, enabled: false, status: 'disabled', cooldown_until: null, last_error: '', today: { requests: 0, ok: 0, failures: 0 } }
  ];
  let ai = { strategy: 'failover', models: { anthropic: 'claude-opus-5-6', gemini: 'gemini-flash-latest', openai: 'local-model' }, openai_base_url: '', auto_analyze: true, auto_analyze_unsigned: false, send_content_allowed: false };
  const verdict = { verdict: 'suspicious', confidence: 0.82, summary: 'Packed, unsigned installer that injects into other processes. Typical of a dropper.', reasons: ['Process injection imports'], recommended_action: 'restrict', provider: 'Claude', model: 'claude-opus-5-6' };
  on('GET', /^\/ai\/keys$/, () => ({ keys, strategy: ai.strategy }));
  on('POST', /^\/ai\/keys$/, (m, b) => { const k = { id: Date.now(), provider: b.provider, label: b.label, model: b.model, base_url: b.base_url || '', priority: keys.length, enabled: true, key: 'sk-…' + String(b.key).slice(-4), status: 'ready', cooldown_until: null, last_error: '', today: { requests: 0, ok: 0, failures: 0 } }; keys.push(k); return k; });
  on('PUT', /^\/ai\/keys\/([^/]+)$/, (m, b) => { const k = find(keys, m[1]); const { key, ...rest } = b; Object.assign(k, rest, key ? { key: 'sk-…' + key.slice(-4) } : {}); if ('enabled' in rest) k.status = k.enabled ? 'ready' : 'disabled'; return k; });
  on('DELETE', /^\/ai\/keys\/([^/]+)$/, (m) => { drop(keys, find(keys, m[1])); return ok(); });
  const testKey = (k) => { const good = k.provider !== 'openai'; const ms = good ? 500 + Math.round(Math.random() * 500) : 40; return { id: k.id, label: k.label, provider: k.provider, model: k.model, ok: good, status: good ? 'ok' : 'error', latency_ms: ms, error: good ? '' : 'Connection refused' }; };
  on('POST', /^\/ai\/keys\/([^/]+)\/test$/, (m) => testKey(find(keys, m[1])));
  on('POST', /^\/ai\/test-all$/, () => ({ results: keys.map(testKey) }));
  on('GET', /^\/ai\/settings$/, () => ai);
  on('PUT', /^\/ai\/settings$/, (m, b) => Object.assign(ai, b));
  on('POST', /^\/ai\/analyze$/, (m, b) => (b.include_content && !ai.send_content_allowed ? (() => { throw err(403, 'Sending a file is turned off.'); })() : { status: 'ok', result: verdict, message: '' }));
  on('GET', /^\/ai\/usage$/, () => ({ today: { requests: keys.reduce((a, k) => a + k.today.requests, 0), failures: keys.reduce((a, k) => a + k.today.failures, 0) } }));

  /* Restricted apps and response */
  let rules = [
    { id: 'a1', path: 'C:\\Users\\Alex\\Downloads\\free_converter\\converter.exe', sha256: sha, network: 'allowlist', allow_hosts: ['update.converter.example'], allow_ports: [443], file_access: 'low_integrity', watched_folders: ['C:\\Users\\Alex\\Documents'], notes: '', created: iso(2 * DAY) },
    { id: 'a2', path: 'D:\\Builds\\tools\\packer.exe', sha256: sha, network: 'block', allow_hosts: [], allow_ports: [], file_access: 'normal', watched_folders: [], notes: 'Build tool', created: iso(9 * DAY) }
  ];
  const activity = [
    { rule_id: 'a1', timestamp: iso(4 * MIN), kind: 'network', target: 'tracker.ads.example:443', action: 'blocked' },
    { rule_id: 'a1', timestamp: iso(30 * MIN), kind: 'network', target: 'update.converter.example:443', action: 'allowed' },
    { rule_id: 'a1', timestamp: iso(31 * MIN), kind: 'file', target: 'C:\\Users\\Alex\\Documents\\tax.pdf', action: 'blocked' },
    { rule_id: 'a1', timestamp: iso(32 * MIN), kind: 'process', target: 'cmd.exe', action: 'logged' }
  ];
  const addRule = (b) => { const r = Object.assign({ id: 'a' + Date.now(), sha256: sha, created: iso(0) }, b); rules.push(r); return r; };
  on('GET', /^\/appcontrol\/rules$/, () => ({ items: rules }));
  on('POST', /^\/appcontrol\/rules$/, (m, b) => addRule(b));
  on('PUT', /^\/appcontrol\/rules\/([^/]+)$/, (m, b) => Object.assign(find(rules, m[1]), b));
  on('DELETE', /^\/appcontrol\/rules\/([^/]+)$/, (m) => { drop(rules, find(rules, m[1])); return ok(); });
  on('GET', /^\/appcontrol\/activity$/, (m, b, q) => ({ items: q.rule_id ? activity.filter((a) => a.rule_id === q.rule_id) : activity }));
  on('POST', /^\/detections\/([^/]+)\/restrict$/, (m, b) => addRule(b));
  on('POST', /^\/detections\/([^/]+)\/allow-once$/, ok);
  on('POST', /^\/detections\/([^/]+)\/exclude$/, ok);
  let response = { auto_quarantine: 'signature', suspend_on_violation: false };
  on('GET', /^\/response\/settings$/, () => response);
  on('PUT', /^\/response\/settings$/, (m, b) => Object.assign(response, b));

  /* Behaviour and incidents */
  const incidents = [
    { id: 'i1', time: iso(3 * MIN), state: 'contained', pid: 7712, app: 'pdfhelper.exe', path: 'C:\\Users\\Alex\\AppData\\Roaming\\PDFHelper\\pdfhelper.exe', sha256: sha, signer: null,
      owner_software: { name: 'PDF Helper Toolbar', publisher: 'Example Soft Ltd', install_location: 'C:\\Users\\Alex\\AppData\\Roaming\\PDFHelper' },
      summary: 'Read saved browser passwords, then tried to send data to an unknown server.',
      timeline: [
        { time: iso(4 * MIN), action: 'Started a hidden command shell', target: 'powershell.exe -WindowStyle Hidden', why: 'A PDF tool has not done this before.' },
        { time: iso(3.5 * MIN), action: 'Read saved passwords', target: 'C:\\Users\\Alex\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data', why: 'Only the browser should open this file.' },
        { time: iso(3 * MIN), action: 'Tried to connect out', target: '203.0.113.66:4444', why: 'Never contacted before.' }],
      actions_taken: ['Suspended the process', 'Blocked its outbound network in Windows Firewall', 'Stopped the command shell it started'],
      ai: { purpose: 'It appears to collect saved browser logins and send them elsewhere.', risk: 'high', summary: 'Tried to read your saved passwords and send them to an unknown server.', recommended_action: 'remove', confidence: 0.91, provider: 'Claude' },
      options: ['keep_contained', 'allow', 'remove'] },
    { id: 'i2', time: iso(2 * DAY), state: 'allowed', pid: 5530, app: 'updater.exe', path: 'C:\\Users\\Alex\\AppData\\Roaming\\SyncTool\\updater.exe', sha256: sha, signer: 'Sync Tool GmbH', owner_software: { name: 'Sync Tool', publisher: 'Sync Tool GmbH', install_location: 'C:\\Users\\Alex\\AppData\\Roaming\\SyncTool' }, summary: 'Connected to a new update server.', timeline: [{ time: iso(2 * DAY), action: 'Tried to connect out', target: 'cdn2.synctool.example:443', why: 'New destination.' }], actions_taken: ['Blocked the connection until you decided'], ai: null }
  ];
  on('GET', /^\/incidents$/, () => ({ items: incidents }));
  on('GET', /^\/incidents\/([^/]+)$/, (m) => find(incidents, m[1]));
  on('POST', /^\/incidents\/([^/]+)\/(keep_contained|allow|remove|restore)$/, (m, b) => {
    const i = find(incidents, m[1]); i.state = { keep_contained: 'tracked', allow: 'allowed', remove: 'removed', restore: 'restored' }[m[2]];
    if (m[2] === 'keep_contained') addRule(b);
    i.actions_taken = i.actions_taken.concat('You chose: ' + m[2].replace('_', ' '));
    return i;
  });
  on('POST', /^\/ai\/explain-behavior$/, (m, b) => { const i = find(incidents, b.incident_id); i.ai = { purpose: 'It appears to collect saved logins and send them to a remote server.', risk: 'high', summary: 'Credential collection followed by an upload attempt.', recommended_action: 'remove', confidence: 0.88, provider: 'Claude' }; return i.ai; });
  let beh = { containment: { auto: 'ask', modes: ['high_confidence', 'ask', 'off'] }, baseline: { learning_days: 7, learning_runs: 5 }, watch: { reliable_mode: false, reliable: {} }, honesty: { limits: 'Detection happens after the access started: data may already have been read. Aegis runs in user mode without a kernel driver and cannot guarantee a device can never be hacked. Keep Microsoft Defender on.' } };
  const progs = { trusted: [{ path: 'C:\\Users\\Alex\\AppData\\Roaming\\SyncTool\\updater.exe', sha256: 'a1b2c3', app: 'updater.exe', ts: nowS() - 2 * 86400 }], strict: [] };
  on('GET', /^\/behavior\/programs$/, () => progs);
  on('POST', /^\/behavior\/programs\/forget$/, (m, b) => { const l = progs[b.list]; const x = l.findIndex((p) => p.path === b.path); if (x >= 0) l.splice(x, 1); return Object.assign({ ok: true, removed: x >= 0 }, progs); });
  on('GET', /^\/behavior\/settings$/, () => beh);
  on('PUT', /^\/behavior\/settings$/, (m, b) => { ['containment', 'baseline', 'watch'].forEach((k) => Object.assign(beh[k], b[k] || {})); return beh; });
  const profiles = [
    { id: 'p1', app: 'firefox.exe', path: 'C:\\Program Files\\Mozilla Firefox\\firefox.exe', baseline: { files: ['its own profile', 'Downloads'], hosts: ['web', 'cdn'] }, runs: 40, learning: false },
    { id: 'p2', app: 'Code.exe', path: 'C:\\Users\\Alex\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe', baseline: { files: ['project folders'], children: ['shell'] }, runs: 30, learning: false },
    { id: 'p3', app: 'converter.exe', path: rules[0].path, baseline: {}, runs: 1, learning: true }
  ];
  on('GET', /^\/behavior\/profiles$/, () => ({ items: profiles }));
  on('POST', /^\/behavior\/profiles\/([^/]+)\/reset$/, (m) => { const p = find(profiles, m[1]); p.baseline = {}; p.learning = true; return p; });

  /* Browser, privacy, mail */
  let pairs = [{ extension_id: 'abcdefghijklmnopabcdefghijklmnop', name: 'Chrome', created: Date.now() / 1000 - 3 * DAY / 1000, last_seen: Date.now() / 1000 - 120 }];
  on('GET', /^\/browser\/status$/, () => ({ enabled: true, listening: true, port: 8765, pairing_pending: false, paired: pairs, extension_dir: 'C:\\Program Files\\Aegis Shield\\extension', blocklist_version: '2026.12.20' }));
  on('POST', /^\/browser\/pair\/start$/, () => ({ code: 'K7QM-4XW9', expires_in: 300, port: 8765 }));
  let devs = { settings: { autoscan: true, block_programs: true, include_optical: false, trusted: [] }, blocked: [{ pid: 4120, name: 'autorun.exe', exe: 'F:\\autorun.exe', root: 'F:\\', ts: Date.now() / 1000 - 40 }],
    drives: [{ root: 'F:\\', letter: 'F', kind: 'removable', bus: 'USB', label: 'KINGSTON', serial: '1A2B3C4D', fs: 'FAT32', total: 32e9, watched: true, status: 'threats', threats: 2, files: 812, scanned_at: Date.now() / 1000 - 20 },
      { root: 'I:\\', letter: 'I', kind: 'fixed', bus: 'USB', label: 'Backup disk', serial: '0E52ED48', fs: 'NTFS', total: 1e12, watched: true, status: 'clean', threats: 0, files: 48211, scanned_at: Date.now() / 1000 - 3600 }],
    note: 'Programs on a new drive are held until it is scanned. Without a kernel driver Aegis cannot stop other programs from opening files on the drive during the scan.' };
  on('GET', /^\/devices$/, () => devs);
  on('PUT', /^\/devices\/settings$/, (m, b) => { Object.assign(devs.settings, b || {}); return devs.settings; });
  on('POST', /^\/devices\/([A-Za-z])\/([a-z-]+)$/, (m) => { const r = m[1].toUpperCase() + ':\\'; const d = devs.drives.find((x) => x.root === r); if (!d) throw err(404, 'That drive is not connected.');
    if (m[2] === 'scan') { d.status = 'scanning'; } if (m[2] === 'release' || m[2] === 'stop-programs' || m[2] === 'eject') devs.blocked = devs.blocked.filter((b) => b.root !== r);
    if (m[2] === 'eject') devs.drives = devs.drives.filter((x) => x !== d); if (m[2] === 'trust') d.status = 'trusted'; if (m[2] === 'untrust') d.status = 'not_scanned'; return { ok: true }; });
  let trusted = ['intranet.example.org'];
  on('GET', /^\/browser\/trusted$/, () => ({ items: trusted.slice().sort() }));
  on('POST', /^\/browser\/trust$/, (m, b) => { const d = String((b || {}).domain || '').toLowerCase().replace(/^https?:\/\//, '').split('/')[0]; if (!/\./.test(d)) throw err(422, 'Enter a site such as example.com.'); if (!trusted.includes(d)) trusted.push(d); return { ok: true, domain: d, items: trusted }; });
  on('POST', /^\/browser\/untrust$/, (m, b) => { trusted = trusted.filter((x) => x !== (b || {}).domain); return { ok: true, items: trusted }; });
  on('DELETE', /^\/browser\/pair\/([^/]+)$/, (m) => { const n = pairs.length; pairs = pairs.filter((x) => x.extension_id !== decodeURIComponent(m[1])); if (pairs.length === n) throw err(404, 'Not found'); return { ok: true }; });
  const NOTES = ['Tor is slower than a normal connection.', 'Only programs that use the proxy are covered. Others connect directly.', 'Some websites block or challenge Tor users.', 'It does not stop malware and does not make unsafe sites safe.'];
  const tor = { state: 'not_installed', installed: false, version: '', bootstrap: 0, country: '', system_proxy: false, system_proxy_requested: false, system_proxy_supported: true, socks: '127.0.0.1:9150', http_proxy: '127.0.0.1:9151', exit_ip: null, exit_country: null, exit_country_name: '', is_tor: false, error: '', notes: NOTES, vpn: [{ id: 'wireguard', name: 'WireGuard', path: 'C:\\Program Files\\WireGuard\\wireguard.exe' }] };
  const step = (state, done) => { tor.state = state; tor.bootstrap = 10; const t = setInterval(() => { tor.bootstrap += 30; if (tor.bootstrap >= 100) { clearInterval(t); tor.bootstrap = state === 'connecting' ? 100 : 0; done(); } }, 700); };
  on('GET', /^\/privacy\/status$/, () => tor);
  on('GET', /^\/privacy\/countries$/, () => ({ items: [{ code: '', name: 'Automatic (fastest)' }].concat([['de', 'Germany'], ['nl', 'Netherlands'], ['fr', 'France'], ['se', 'Sweden'], ['ch', 'Switzerland'], ['gb', 'United Kingdom'], ['us', 'United States'], ['ca', 'Canada'], ['jp', 'Japan']].map((c) => ({ code: c[0], name: c[1] }))) }));
  on('POST', /^\/privacy\/install$/, () => { step('installing', () => { tor.installed = true; tor.version = '14.0'; tor.state = 'disconnected'; }); return { ok: true, state: 'installing' }; });
  on('POST', /^\/privacy\/connect$/, (m, b) => { tor.country = b.country || ''; tor.system_proxy_requested = !!b.system_proxy; step('connecting', () => { tor.state = 'connected'; tor.is_tor = true; tor.system_proxy = tor.system_proxy_requested; tor.exit_ip = '185.220.101.7'; tor.exit_country = tor.country || 'nl'; tor.exit_country_name = 'Netherlands'; }); return tor; });
  on('POST', /^\/privacy\/disconnect$/, () => { Object.assign(tor, { state: 'disconnected', bootstrap: 0, system_proxy: false, is_tor: false, exit_ip: null, exit_country: null }); return tor; });
  on('POST', /^\/privacy\/vpn\/open$/, ok);
  on('GET', /^\/mail\/status$/, () => ({ realtime: true, watched: ['C:\\Users\\Alex\\Downloads'], scanned: 12, threats: 1, recent: [{ path: 'C:\\Users\\Alex\\Downloads\\invoice.eml', verdict: 'malicious', ts: Date.now() / 1000 - 600 }], notes: ['Only saved .eml messages are checked. Aegis does not read your mailbox.'] }));
  on('POST', /^\/mail\/scan$/, () => ({ verdict: 'malicious', scanned: 2, items: [
    { path: 'C:\\Users\\Alex\\Downloads\\invoice.eml', verdict: 'malicious', subject: 'Invoice', from: 'billing@example.xyz', reasons: ['Attachment invoice.pdf.exe: Program disguised as a document', 'Link to secure-login.example.xyz looks suspicious.'], attachments: [], links: [], links_checked: 9 },
    { path: 'C:\\Users\\Alex\\Downloads\\hello.eml', verdict: 'clean', reasons: [], attachments: [], links: [], links_checked: 1 }] }));

  /* Extras (shapes from docs/EXTRAS.md) */
  const vault = { exists: true, unlocked: false, locks_in_s: 0, retry_after_s: 0, auto_lock_minutes: 10, clipboard_clear_s: 30, min_password_length: 10, entries: 2 };
  let entries = [{ id: 'v1', site: 'example.com', username: 'alex', password: 'correct-horse-12', notes: '' }, { id: 'v2', site: 'bank.example', username: 'alex.s', password: 'battery-staple-77', notes: 'Card reader needed' }];
  const pub = (e) => ({ id: e.id, site: e.site, username: e.username, has_password: !!e.password, has_notes: !!e.notes, updated: Math.floor(Date.now() / 1000) - 86400 });
  const gen = (n) => Array.from(crypto.getRandomValues(new Uint32Array(n)), (x) => 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%+-_'[x % 62]).join('');
  const need = () => { if (!vault.unlocked) throw err(423, 'The vault is locked.'); };
  on('GET', /^\/vault\/status$/, () => { vault.entries = entries.length; return vault; });
  on('POST', /^\/vault\/create$/, (m, b) => { if (String(b.password || '').length < 10) throw err(422, 'Use at least 10 characters.'); vault.unlocked = true; vault.exists = true; return vault; });
  on('POST', /^\/vault\/unlock$/, () => { vault.unlocked = true; return vault; });
  on('POST', /^\/vault\/lock$/, () => { vault.unlocked = false; return { ok: true, unlocked: false }; });
  on('POST', /^\/vault\/change-password$/, () => { need(); return vault; });
  on('PUT', /^\/vault\/settings$/, (m, b) => { need(); Object.assign(vault, b); return vault; });
  on('POST', /^\/vault\/generate$/, (m, b) => ({ password: gen(+b.length || 20) }));
  on('GET', /^\/vault\/entries$/, () => { need(); return { items: entries.map(pub) }; });
  on('POST', /^\/vault\/entries$/, (m, b) => { need(); const e = Object.assign({ username: '', password: '', notes: '' }, b, { id: 'v' + Date.now() }); entries.push(e); return e; });
  on('GET', /^\/vault\/entries\/([^/]+)$/, (m) => { need(); return find(entries, m[1]); });
  on('DELETE', /^\/vault\/entries\/([^/]+)$/, (m) => { need(); drop(entries, find(entries, m[1])); return ok(); });
  on('POST', /^\/vault\/entries\/([^/]+)\/copy$/, () => { need(); return { ok: true, clears_in_s: 30 }; });
  const breach = { has_key: false, key_masked: '', last_vault_check: null };
  on('GET', /^\/breach\/status$/, () => breach);
  on('POST', /^\/breach\/password$/, (m, b) => { const weak = String(b.password).length < 10; return { breached: weak, count: weak ? 51234 : 0, advice: weak ? 'Choose another password.' : 'Not found in the known leaks.' }; });
  on('POST', /^\/breach\/vault$/, () => { need(); const results = entries.slice(0, 1).map((e) => ({ id: e.id, site: e.site, username: e.username, count: 127 })); return { checked: entries.length, breached: results.length, ts: Math.floor(Date.now() / 1000), results }; });
  on('PUT', /^\/breach\/settings$/, (m, b) => { breach.has_key = !!b.hibp_api_key; breach.key_masked = b.hibp_api_key ? '…' + String(b.hibp_api_key).slice(-4) : ''; return breach; });
  on('POST', /^\/breach\/email$/, () => { if (!breach.has_key) throw err(409, 'Save your Have I Been Pwned API key first.'); return { breached: true, count: 1, breaches: [{ name: 'ExampleForum', domain: 'forum.example', date: '2024-03-11', data: ['email addresses', 'passwords'] }] }; });
  let junk = [
    { id: 'user_temp', label: 'Your temporary files', size_bytes: 1288490188, file_count: 5120, deletable: true, blocked_reason: null, requires_admin: false, permanent: true, truncated: false },
    { id: 'chrome_cache', label: 'Chrome cache', size_bytes: 524288000, file_count: 2210, deletable: false, blocked_reason: 'browser_open', requires_admin: false, permanent: true, truncated: false },
    { id: 'recycle_bin', label: 'Recycle Bin', size_bytes: 73400320, file_count: 41, deletable: true, blocked_reason: null, requires_admin: false, permanent: true, truncated: false },
    { id: 'windows_update', label: 'Windows Update downloads', size_bytes: 2147483648, file_count: 310, deletable: false, blocked_reason: 'needs_admin', requires_admin: true, permanent: true, truncated: false }
  ];
  on('GET', /^\/cleanup\/preview$/, () => ({ preview_id: 'p' + Date.now(), expires_in_s: 600, total_bytes: junk.reduce((a, j) => a + j.size_bytes, 0), categories: junk }));
  on('POST', /^\/cleanup\/run$/, (m, b) => { if (b.confirm !== true) throw err(422, 'Confirm the deletion first.'); const sel = junk.filter((j) => b.categories.includes(j.id)); const freed = sel.reduce((a, j) => a + j.size_bytes, 0); junk = junk.map((j) => b.categories.includes(j.id) ? Object.assign({}, j, { size_bytes: 0, file_count: 0 }) : j); return { deleted: sel.reduce((a, j) => a + j.file_count, 0), freed_bytes: freed, skipped: 0, results: sel.map((j) => ({ id: j.id, deleted: j.file_count, freed_bytes: j.size_bytes, skipped: 0, blocked_reason: null })) }; });
  on('GET', /^\/health\/drives$/, () => ({ overall: 'warning', smart_available: true, failure_predicted: true, notes: [], checked_at: Math.floor(Date.now() / 1000),
    disks: [
      { id: '0', name: 'NVMe SSD 1 TB', media_type: 'SSD', size_bytes: 1e12, health: 'Healthy', operational_status: 'OK', predict_failure: false, status: 'ok', advice: '' },
      { id: '1', name: 'USB HDD 2 TB', media_type: 'HDD', size_bytes: 2e12, health: 'Warning', operational_status: 'OK', predict_failure: true, status: 'critical', advice: 'The drive predicts a failure. Back up your files now and replace it.' }],
    volumes: [{ mount: 'C:', fstype: 'NTFS', total_bytes: 99e10, free_bytes: 41e10, free_pct: 41.4, status: 'ok' }, { mount: 'E:', fstype: 'NTFS', total_bytes: 2e12, free_bytes: 12e10, free_pct: 6, status: 'warning' }] }));
  const vulnRes = (t) => ({ checked_at: t, windows: { product: 'Windows 11 Home', version: '24H2', build: '26100.2894', pending_updates: 2, reboot_required: false },
    apps: { available: true, message: '', items: [{ name: '7-Zip', id: '7zip.7zip', current: '23.01', available: '24.09', source: 'winget', truncated: false, update_command: 'winget upgrade --id 7zip.7zip' }, { name: 'VLC media player', id: 'VideoLAN.VLC', current: '3.0.18', available: '3.0.21', source: 'winget', truncated: false, update_command: 'winget upgrade --id VideoLAN.VLC' }] },
    checks: [
      { id: 'rdp', title: 'Remote Desktop', status: 'risk', detail: 'This PC accepts remote sign-ins.', recommendation: 'Turn it off in Windows Settings if you do not use it.' },
      { id: 'smb1', title: 'SMBv1', status: 'ok', detail: 'The old file sharing protocol is off.', recommendation: '' },
      { id: 'defender', title: 'Microsoft Defender', status: 'ok', detail: 'Defender is on.', recommendation: 'Keep it on.' },
      { id: 'updates', title: 'Windows updates', status: 'warning', detail: '2 updates are waiting.', recommendation: 'Install them in Windows Update.' },
      { id: 'reboot', title: 'Restart', status: 'ok', detail: 'No restart is needed.', recommendation: '' }],
    summary: { outdated_apps: 2, issues: 2 } });
  let vulnLast = vulnRes(Math.floor(Date.now() / 1000) - 86400);
  on('GET', /^\/vuln\/status$/, () => ({ result: vulnLast }));
  on('POST', /^\/vuln\/scan$/, () => (vulnLast = vulnRes(Math.floor(Date.now() / 1000))));
  const perf = { quiet: false, reasons: [], since: null, manual: null, manual_remaining_s: null, cpu_pct: 12.5, deferred: 0, settings: { mode: 'auto', fullscreen_detect: true, cpu_detect: false, lower_priority: true, cpu_threshold: 85, cpu_sustain_s: 30, poll_s: 5 } };
  on('GET', /^\/performance\/status$/, () => perf);
  on('POST', /^\/performance\/quiet$/, (m, b) => { perf.manual = b.enabled === undefined ? null : b.enabled; perf.quiet = perf.manual === true; perf.reasons = perf.quiet ? ['manual'] : []; perf.deferred = perf.quiet ? 4 : 0; perf.manual_remaining_s = perf.quiet && b.minutes ? b.minutes * 60 : null; return perf; });
  on('PUT', /^\/performance\/settings$/, (m, b) => { Object.assign(perf.settings, b); return perf; });
  const bk = { settings: { sources: ['C:\\Users\\Alex\\Documents', 'C:\\Users\\Alex\\Pictures'], destination: 'E:\\', max_versions: 10, max_file_mb: 200, max_total_mb: 5120 }, destination_available: true, progress: { running: false, copied: 0, current: '' },
    last: { copied: 2418, copied_bytes: 3.4e9, unchanged: 12, too_large: 0, over_cap: 0, errors: 0, pruned: 0, missing_sources: [], cancelled: false, finished_at: Math.floor(Date.now() / 1000) - 3 * 86400, total_bytes: 3.4e9 } };
  const bfiles = [{ id: 'f1', path: 'C:\\Users\\Alex\\Documents\\Budget 2026.xlsx', versions: 3, latest_ts: Math.floor(Date.now() / 1000) - 3 * 86400, size_bytes: 184320 }, { id: 'f2', path: 'C:\\Users\\Alex\\Pictures\\Holiday\\IMG_0042.jpg', versions: 1, latest_ts: Math.floor(Date.now() / 1000) - 3 * 86400, size_bytes: 4194304 }];
  on('GET', /^\/backup\/status$/, () => bk);
  on('GET', /^\/backup\/files$/, () => ({ total: bfiles.length, items: bfiles }));
  on('GET', /^\/backup\/files\/([^/]+)$/, (m) => { const f = find(bfiles, m[1]); return { id: f.id, path: f.path, versions: Array.from({ length: f.versions }, (x, i) => ({ version: String(1700000000000 - i * 86400000) + '_' + f.path.split('\\').pop(), ts: f.latest_ts - i * 86400, size_bytes: f.size_bytes })) }; });
  on('PUT', /^\/backup\/settings$/, (m, b) => { Object.assign(bk.settings, b); return bk; });
  on('POST', /^\/backup\/run$/, () => { bk.progress = { running: true, copied: 0, current: 'C:\\Users\\Alex\\Documents\\Budget 2026.xlsx' }; const t = setInterval(() => { bk.progress.copied += 800; if (bk.progress.copied >= 2400) { clearInterval(t); bk.progress = { running: false, copied: 0, current: '' }; bk.last = Object.assign({}, bk.last, { copied: 2431, finished_at: Math.floor(Date.now() / 1000) }); } }, 700); return { started: true }; });
  on('POST', /^\/backup\/cancel$/, () => { bk.progress.running = false; return ok(); });
  on('POST', /^\/backup\/restore$/, (m, b) => ({ ok: true, restored_to: (b.target_dir || 'C:\\Users\\Alex\\Documents') + '\\Budget 2026 (restored).xlsx', replaced: false, previous_saved_as: null }));

  /* Events. A.demo('all' | topic) fires them; without ?demo two alerts arrive after a moment. */
  const inc = incidents[0];
  const EVENTS = {
    'behavior.contained': Object.assign({ incident_id: 'i1' }, inc),
    'detection.action_needed': { detection_id: 'd2', path: db.detections[1].path, name: 'setup_helper_9f2.exe', verdict: 'SUSPICIOUS', score: 78, reasons: db.detections[1].layers.heuristic.reasons, ai: verdict, actions: ['quarantine', 'restrict', 'allow_once', 'exclude'] },
    'detection.quarantined': { detection_id: 'd1', quarantine_id: 'q1', path: db.detections[0].path, name: 'eicar_test.com', reasons: ['Signature match: EICAR-Test-File'] },
    'appcontrol.blocked': { app: 'converter.exe', path: rules[0].path, kind: 'network', target: 'tracker.ads.example:443', rule_id: 'a1' },
    'ai.key_limited': { label: 'Gemini backup', provider: 'gemini', retry_after: 60 },
    'ai.all_keys_failed': {},
    'privacy.state': { state: 'connected', exit_country: 'nl' },
    'web.blocked': { url: 'http://secure-login.example.xyz/verify' },
    'mail.threat': { name: 'invoice.pdf.exe', reason: 'Attachment is a program disguised as a document.', path: 'C:\\Users\\Alex\\Downloads\\message.eml' },
    'vault.breach_found': { site: 'example.com' },
    'performance.mode': { mode: 'quiet', reason: 'A full-screen app is running' }
  };
  db.detections[1].ai = verdict;
  M.events = EVENTS;
  M.fire = (name) => {
    if (name === 'behavior.contained') incidents[0].state = 'contained';
    if (name === 'detection.action_needed') db.detections[1].status = 'open';
    emit(Object.assign({ type: name }, EVENTS[name]));
  };
  const scenario = M.setScenario;
  M.setScenario = (name) => { scenario(name); if (name === 'ok') incidents.forEach((i) => { if (i.state === 'contained') i.state = 'allowed'; }); };
  A.demo = function (which) {
    if (which === 'none') return;
    if (!which) { if (db.quiet) return; setTimeout(() => M.fire('detection.action_needed'), 4000); return; }
    setTimeout(() => (which === 'all' ? Object.keys(EVENTS) : which.split(',')).forEach((n) => EVENTS[n] && M.fire(n)), 300);
  };
})();
