/* Live event topics -> toasts. A.topic(name, payload) returns true when it handled the event. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, F } = A.U;
  const C = A.C;
  const enc = encodeURIComponent;
  const go = (hash) => () => { location.hash = hash; };
  const info = (level, title, message, hash, label, path) => C.toast({ level, title, message, path, action: hash ? { label: label || 'Open', run: go(hash) } : null });

  async function contained(d) {
    let id = d.incident_id || d.id;
    if (!id) {
      const list = A.V.rows(await A.api.get('/incidents').catch(() => []));
      const hit = list.find((i) => i.path === d.path); id = hit && hit.id;
    }
    const inc = Object.assign({}, d, { id });
    const first = (d.timeline || [])[0];
    const tried = (d.ai && d.ai.summary) || d.summary || (first ? first.action + ' ' + first.target : 'It did something outside its normal behaviour.');
    const acts = [{ label: 'Details', kind: 'primary', run: () => { location.hash = '#/tools/incidents' + (id ? '/' + enc(id) : ''); return false; } }];
    const isContained = d.contained === true || d.state === 'contained';
    const opts = Array.isArray(d.options) ? d.options : null;
    if (id) {
      if (!opts || opts.includes('keep_contained')) acts.push({ label: isContained ? 'Keep contained' : 'Limit it', run: () => A.incident.keep(inc) });
      acts.push({ label: 'Allow...', run: () => A.incident.allow(inc) });
      if (!opts || opts.includes('remove')) acts.push({ label: 'Remove', kind: 'quiet destructive', run: () => A.incident.remove(inc) });
    }
    C.toast({ key: 'inc:' + (id || d.path), level: isContained ? 'bad' : 'warn', title: (isContained ? 'Contained: ' : 'Unusual behaviour: ') + d.app, message: tried, ai: d.ai, actions: acts });
  }

  const TOPICS = {
    // A scan finished. On the Scan page the page itself opens the log; elsewhere offer it (or open it for a
    // right-click scan, which the user is waiting for).
    'scan.finished': (d) => {
      const id = d.scan_id || d.id; if (!id || A.currentRoute === 'scan') return;
      const log = '#/scan/log/' + enc(id);
      if (sessionStorage.getItem('aegis.autolog') === String(id)) { sessionStorage.removeItem('aegis.autolog'); location.hash = log; return; }
      const n = d.threats || 0;
      C.toast({ key: 'scan-done-' + id, level: n ? 'bad' : 'ok', title: n ? 'Scan finished: ' + n + ' threat' + (n === 1 ? '' : 's') + ' found' : 'Scan finished: no threats found',
        message: (d.files_scanned !== undefined ? d.files_scanned + ' files checked' : ''), action: { label: 'Show results', run: go(log) } });
    },
    // "Scan with Aegis Shield" from the Explorer right-click menu: show that scan's progress
    'scan.requested': (d) => {
      if (!d.scan_id) return;
      sessionStorage.setItem('aegis.scanid', String(d.scan_id));
      sessionStorage.setItem('aegis.autolog', String(d.scan_id));  // open its results when it finishes
      if (location.hash === '#/scan') window.dispatchEvent(new HashChangeEvent('hashchange'));
      else location.hash = '#/scan';
      const n = (d.paths || []).length;
      C.toast({ level: 'info', title: 'Scanning your selection', message: n === 1 ? d.paths[0] : n + ' items' });
    },
    'behavior.contained': (d) => { contained(d); },
    'detection.action_needed': (d) => {
      const id = enc(d.detection_id); const has = d.actions || ['quarantine', 'restrict', 'allow_once', 'exclude'];
      const all = {
        quarantine: { label: 'Quarantine', kind: 'primary', run: async () => { await A.api.post('/detections/' + id + '/quarantine'); C.toast({ level: 'ok', title: 'Moved to quarantine', message: d.name, action: { label: 'View quarantine', run: () => { location.hash = '#/tools/quarantine'; } } }); } },
        restrict: { label: 'Restrict', run: () => C.restrictDetection(d.detection_id, d.path) },
        allow_once: { label: 'Allow once', run: async () => { await A.api.post('/detections/' + id + '/allow-once'); C.toast({ level: 'info', title: 'Allowed once', message: d.name }); } },
        exclude: { label: 'Exclude', run: async () => {
          if (!(await C.confirm({ title: 'Exclude this file?', message: 'This exact file is skipped by every scan and by real-time protection from now on.', facts: C.fileFacts(d.path, d.sha256), confirm: 'Exclude file' }))) return false;
          await A.api.post('/detections/' + id + '/exclude', { kind: 'hash' }); C.toast({ level: 'ok', title: 'Exclusion added', message: d.name });
        } }
      };
      // many at once (a scan of a folder full of samples): show 3 single toasts; the "for all" bar covers the rest
      const thost = document.getElementById('toasts');
      const singles = thost ? thost.querySelectorAll('[data-key^="det:"]:not([data-key="det:all"])').length : 0;
      const exists = thost && thost.querySelector('[data-key="det:' + d.detection_id + '"]');
      if (singles >= 3 && !exists) { if (A.bulk) A.bulk.refreshGroupToast(); return; }
      C.toast({ key: 'det:' + d.detection_id, level: String(d.verdict).toUpperCase() === 'MALICIOUS' ? 'bad' : 'warn', title: 'Action needed: ' + (d.name || 'file'), message: F.cap(d.verdict) + (d.score != null ? ', score ' + d.score : '') + '. ' + ((d.reasons || [])[0] || ''), path: d.path, ai: d.ai, actions: has.map((a) => all[a]).filter(Boolean) });
      if (A.bulk) A.bulk.refreshGroupToast();
    },
    'detection.quarantined': (d) => {
      C.toast({ key: 'det:' + d.detection_id, level: 'ok', title: 'Quarantined: ' + (d.name || 'file'), message: (d.reasons || [])[0], path: d.path, actions: [
        { label: 'Restore', run: async () => {
          if (!(await C.confirm({ title: 'Restore this file?', message: 'It goes back to its original location and can run again.', facts: C.fileFacts(d.path, d.sha256), confirm: 'Restore' }))) return false;
          await A.api.post('/quarantine/' + enc(d.quarantine_id) + '/restore', {}); C.toast({ level: 'ok', title: 'File restored', path: d.path });
        } },
        { label: 'Restore and restrict', run: () => C.restrictDetection(d.detection_id, d.path) },
        { label: 'View quarantine', kind: 'quiet', run: () => { location.hash = '#/tools/quarantine'; } }
      ] });
    },
    'appcontrol.blocked': (d) => {
      const acts = [];
      if (d.kind === 'network') acts.push({ label: 'Allow this destination', run: async () => {
        const rule = A.V.rows(await A.api.get('/appcontrol/rules')).find((r) => String(r.id) === String(d.rule_id));
        if (!rule) { C.toast({ level: 'warn', title: 'Rule not found' }); return false; }
        const host = String(d.target).replace(/^\[?([^\]]*?)\]?(:\d+)?$/, '$1');
        if (!(await C.confirm({ title: 'Allow ' + host + '?', message: d.app + ' will be able to connect to this destination from now on.', confirm: 'Allow destination' }))) return false;
        await A.api.put('/appcontrol/rules/' + enc(rule.id), Object.assign({}, rule, { network: rule.network === 'block' ? 'allowlist' : rule.network, allow_hosts: Array.from(new Set((rule.allow_hosts || []).concat(host))) }));
        C.toast({ level: 'ok', title: 'Destination allowed', message: host });
      } });
      else acts.push({ label: 'Edit rule', run: () => { location.hash = '#/tools/apps'; } });
      acts.push({ label: 'Keep blocking', run: () => true });
      C.toast({ key: 'app:' + d.rule_id + ':' + d.target, level: 'warn', title: 'Blocked ' + d.app + ' from ' + d.target, path: d.path, actions: acts });
    },
    'ai.key_limited': (d) => info(d.reason === 'invalid' ? 'bad' : 'warn', d.reason === 'invalid' ? 'AI key rejected' : d.reason === 'model' ? 'AI model not available' : 'AI key limited', d.message || ((d.label || d.provider || 'A key') + ' hit a limit. The next key is used.'), '#/setup/ai'),
    'ai.all_keys_failed': (d) => info('bad', 'No AI key is working', d.message || 'Local protection keeps running without AI verdicts.', '#/setup/ai'),
    'privacy.state': (d) => info(d.state === 'connected' ? 'ok' : d.error ? 'bad' : 'info', 'Privacy connection', d.error || (F.cap(d.state) + (d.exit_country ? ', exit ' + String(d.exit_country).toUpperCase() : '')), '#/tools/privacy'),
    'device.threats': (d) => C.toast({ key: 'dev:' + d.root, level: 'bad', title: d.title || ('Threats on drive ' + d.root), message: d.message || '',
      actions: [{ label: 'Review threats', kind: 'primary', run: () => { location.hash = '#/tools/threats'; return false; } },
        { label: 'Stop programs and eject', run: async () => { await A.api.post('/devices/' + enc(String(d.root)[0]) + '/eject'); C.toast({ level: 'ok', title: 'Drive ejected', message: d.root }); } },
        { label: 'Mark safe for now', run: async () => {
          if (!(await C.confirm({ title: 'Treat drive ' + d.root + ' as safe for now?', message: 'Programs on hold from this drive continue, and new ones are not held, until the drive is unplugged or scanned again. The flagged files stay in Detections, so you can still quarantine them. Use this only if you believe it is a false alarm.', confirm: 'Mark safe for now' }))) return false;
          await A.api.post('/devices/' + enc(String(d.root)[0]) + '/release'); C.toast({ level: 'ok', title: 'Drive ' + d.root + ' marked safe for now', message: 'To skip it next time too, use Always trust on the External drives page.' });
        } },
        { label: 'Open', kind: 'quiet', run: () => { location.hash = '#/tools/devices'; return false; } }] }),
    'device.scanning': (d) => C.toast({ key: 'dev:' + d.root, level: 'info', title: d.title || ('Scanning ' + d.root), message: d.message || '', action: { label: 'Open', run: go('#/tools/devices') } }),
    'device.clean': (d) => C.toast({ key: 'dev:' + d.root, level: 'ok', title: d.title || ('Drive ' + d.root + ' is clean'), message: d.message || '' }),
    'device.blocked': (d) => info('warn', d.title || 'Program on hold', d.message || '', '#/tools/devices', 'Open', d.exe),
    'device.connected': (d) => info('info', d.title || 'Drive connected', d.message || d.root, '#/tools/devices', 'Open'),
    'device.scan_stopped': (d) => info('warn', d.title || 'Drive scan stopped', d.message || '', '#/tools/devices', 'Open'),
    'device.removed': () => {},
    'web.blocked': (d) => info(d.level === 'bad' ? 'bad' : 'warn', d.title || 'Website blocked', d.message || d.host || d.url, '#/tools/browser', 'Open', d.path),
    'mail.threat': (d) => info('bad', 'Email threat found', d.reason || d.message || d.name, '#/tools/mail', 'Open', d.path),
    'vault.breach_found': (d) => info('bad', d.title || 'Password found in a leak', d.message || ((d.site || 'A saved login') + ' uses a leaked password. Change it.'), '#/tools/breach'),
    /* no toast: it switches by itself (full screen, busy CPU) and would keep popping up. The Overview chip shows it. */
    'performance.mode': (d) => { const on = d.quiet != null ? !!d.quiet : d.mode === 'quiet'; A.setQuiet && A.setQuiet({ quiet: on, reasons: d.reasons || [] }); }
  };

  A.topic = function (name, payload) {
    if (!TOPICS[name]) return false;
    TOPICS[name](payload);
    return true;
  };
})();
