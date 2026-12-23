/* Views: Setup (cards, group pages), Help and support, Account */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, clear, F } = A.U;
  const C = A.C;

  /* Project credit, shown on Account and in About. */
  const REPO = 'https://github.com/sabbirsam/Aegis';
  function openUrl(url) {
    const api = window.pywebview && window.pywebview.api;
    if (api && api.open_url) api.open_url(url); else window.open(url, '_blank', 'noopener');
  }
  const repoLink = () => h('a', { class: 'link repo', href: REPO, target: '_blank', rel: 'noopener', onclick: (e) => { e.preventDefault(); openUrl(REPO); } }, icon('repo', 18), h('span', {}, 'github.com/sabbirsam/Aegis'));
  const credit = (ver) => h('dl', { class: 'kv' },
    h('dt', {}, 'Credit'), h('dd', {}, 'Developed by sabbirsam'),
    h('dt', {}, 'Repository'), h('dd', {}, repoLink()),
    h('dt', {}, 'Version'), h('dd', { class: 'appver' }, ver || '1.0.0'));

  /* ================= Setup ================= */
  const GROUPS = {
    computer: { title: 'Computer protection', noun: 'computer protection', icon: 'pcShield', items: [
      { kind: 'module', id: 'realtime' }, { kind: 'module', id: 'ai' }, { kind: 'module', id: 'behavior', optional: true, name: 'Behaviour monitor', desc: 'Watches what programs do and stops harmful sequences.' },
      { kind: 'module', id: 'ransomware' },
      { kind: 'link', name: 'Behaviour protection', desc: 'Contain programs that suddenly do things they normally do not.', href: '#/setup/behavior', icon: 'eye' },
      { kind: 'link', name: 'AI protection', desc: 'Second opinions from the AI service you choose.', href: '#/setup/ai', icon: 'cpu' },
      { kind: 'setting', key: 'scan.startup_scan', def: true, name: 'Startup scan', desc: 'Checks programs that start with Windows, shortly after it starts.', icon: 'power' },
      { kind: 'setting', key: 'scan.scan_removable', def: true, name: 'Removable media', desc: 'Scans USB drives and other removable disks when they are connected.', icon: 'folderOpen' }] },
    internet: { title: 'Internet protection', noun: 'internet protection', icon: 'webShield', items: [
      { kind: 'module', id: 'web' },
      { kind: 'link', name: 'Browser protection', desc: 'Extension for Chrome and Edge that blocks bad links and downloads.', href: '#/tools/browser', icon: 'webShield' },
      { kind: 'link', name: 'Email scanning', desc: 'Checks saved messages, attachments and links.', href: '#/tools/mail', icon: 'file' },
      { kind: 'link', name: 'Privacy connection', desc: 'Free IP and country change through Tor.', href: '#/tools/privacy', icon: 'globe' },
      { kind: 'setting', key: 'scan.scan_on_download', def: true, name: 'Download checks', desc: 'Checks files as they finish downloading.', icon: 'download' },
      { kind: 'setting', key: 'web.phishing', def: true, name: 'Phishing protection', desc: 'Warns about look-alike login pages and bare IP address links.', icon: 'alert' }] },
    network: { title: 'Network protection', noun: 'network protection', icon: 'netShield', items: [
      { kind: 'module', id: 'firewall' },
      { kind: 'setting', key: 'network.monitor', def: true, name: 'Network monitor', desc: 'Shows which programs use the network.', icon: 'connections' },
      { kind: 'link', name: 'Restricted apps', desc: 'Network and file limits for programs you choose.', href: '#/tools/apps', icon: 'lock' },
      { kind: 'link', name: 'Network inspector', desc: 'Lists devices on your network and the ports open on this PC.', href: '#/tools/netinspector', icon: 'netinspector' }] },
    tools: { title: 'Security tools', noun: 'security tools', icon: 'toolsShield', items: [
      { kind: 'link', name: 'Scheduler', desc: 'Run scans automatically.', href: '#/tools/scheduler', icon: 'clock' },
      { kind: 'link', name: 'System cleaner', desc: 'Check Windows settings that malware often changes.', href: '#/tools/cleaner', icon: 'cleaner' },
      { kind: 'link', name: 'Quarantine', desc: 'Safe storage of infected files.', href: '#/tools/quarantine', icon: 'quarantine' }] }
  };
  A.ICONS_EXTRA = true;
  const modOf = (id) => A.MODULES.find((m) => m.id === id);
  const requiredOf = (g, st) => g.items.filter((i) => i.kind === 'module' && (modOf(i.id) || (st.modules || {})[i.id] !== undefined) && (!i.optional || (st.modules || {})[i.id] !== undefined));

  A.views.setup = function (root) {
    const host = h('div');
    root.append(C.pageHead('Setup'), host);
    C.load(host, () => A.api.get('/status'), (st) => {
      A.setStatus(st);
      Object.keys(GROUPS).forEach((k) => {
        const g = GROUPS[k]; const mods = st.modules || {};
        const ok = requiredOf(g, st).every((i) => C.norm.mod(mods[i.id]));
        host.append(h('a', { class: 'scard' + (ok ? '' : ' bad'), href: '#/setup/group/' + k },
          icon(g.icon, 40), h('div', {}, h('div', { class: 'st' }, g.title), h('div', { class: 'ss' }, (ok ? 'All required ' : 'Not all required ') + g.noun + ' features are active.')), icon('chevR', 22)));
      });
      const extra = (ico, title, text, href) => h('a', { class: 'scard neutral', href }, icon(ico, 40), h('div', {}, h('div', { class: 'st' }, title), h('div', { class: 'ss' }, text)), icon('chevR', 22));
      host.append(extra('cpu', 'AI protection', 'Keys, strategy and what gets analysed.', '#/setup/ai'), extra('eye', 'Behaviour protection', 'Containment mode, learning and app profiles.', '#/setup/behavior'));
      host.append(h('div', { class: 'setup-links' },
        h('a', { class: 'link', href: '#/setup/advanced' }, 'Advanced setup'),
        h('button', { class: 'link', type: 'button', onclick: () => A.portDialog() }, 'Import/export settings')));
    });
  };

  A.views['setup/group'] = function (root, args) {
    const key = GROUPS[args[0]] ? args[0] : 'computer'; const g = GROUPS[key];
    const host = h('section', { class: 'card' });
    root.append(C.pageHead(g.title, null, null, { back: ['Setup', '#/setup'] }), host);
    const status = (st, id) => {
      const m = (st.modules || {})[id];
      if (C.norm.mod(m)) return ['Enabled', false];
      const until = m && m.paused_until;
      if (until === 'restart') return ['Paused until restart', true];
      if (until) { const d = new Date(until); return [isNaN(d) ? 'Paused' : 'Paused until ' + d.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' }), true]; }
      return ['Disabled', true];
    };
    C.load(host, async () => ({ st: await A.api.get('/status'), settings: await A.api.get('/settings').catch(() => ({})) }), ({ st, settings }) => {
      g.items.forEach((it) => {
        if (it.kind === 'module') {
          const m = modOf(it.id);
          if (!m && (st.modules || {})[it.id] === undefined) return;
          const name = it.name || m.name; const desc = it.desc || m.desc;
          const on = C.norm.mod((st.modules || {})[it.id]);
          const [txt, off] = status(st, it.id);
          const stEl = h('span', { class: 'ms' + (off ? ' off' : '') }, txt);
          const sw = C.switchEl(name, on, async (next) => { const r = await A.setModule(it.id, next, name); const s2 = await A.api.get('/status'); const [t2, o2] = status(s2, it.id); stEl.textContent = t2; stEl.className = 'ms' + (o2 ? ' off' : ''); return r; });
          host.append(h('div', { class: 'mrow' }, icon(m ? m.icon : 'shield', 28), h('div', {}, h('div', { class: 'mn' }, name), h('div', { class: 'md' }, desc)), stEl, sw,
            m ? h('a', { class: 'gear', href: '#/setup/module/' + it.id, 'aria-label': name + ' settings' }, icon('setup', 22)) : h('span')));
        } else if (it.kind === 'setting') {
          const on = A.getp(settings, it.key, it.def);
          const sw = C.switchEl(it.name, on, async (v) => { await A.settings.set(it.key, v); return v; });
          host.append(h('div', { class: 'mrow' }, icon(it.icon, 28), h('div', {}, h('div', { class: 'mn' }, it.name), h('div', { class: 'md' }, it.desc)), h('span'), sw,
            h('a', { class: 'gear', href: '#/setup/advanced', 'aria-label': it.name + ' settings' }, icon('setup', 22))));
        } else {
          host.append(h('div', { class: 'mrow' }, icon(it.icon, 28), h('div', {}, h('div', { class: 'mn' }, it.name), h('div', { class: 'md' }, it.desc)), h('span'), h('span'),
            h('a', { class: 'gear', href: it.href, 'aria-label': 'Open ' + it.name }, icon('chevR', 22))));
        }
      });
    });
  };

  /* ================= Help and support ================= */
  const CHANGES = [
    ['1.0.0', 'First release: real-time protection, ransomware shield, web checks, firewall rules, local AI scoring, scheduled scans, quarantine, and the new Tools section.']
  ];
  const TIPS = [
    ['Real-time protection keeps turning off', 'Check Setup > Computer protection. If it was paused until restart it comes back by itself. If it is paused permanently, switch it back on there or use the link on Overview.'],
    ['A file I trust was flagged', 'Open the detection, read why it was flagged, then use Add exclusion. Exclusions are skipped by every scan, so add only files you are sure about.'],
    ['Firewall rules cannot be added', 'Changing Windows Firewall needs administrator rights. Close Aegis Shield and start it again with Run as administrator.'],
    ['Updates fail', 'Check your internet connection, then try Check for updates. Failed updates never change your current protection. You can also import an offline bundle.'],
    ['The window says the service is not reachable', 'The background service may still be starting. Wait a few seconds and choose Try again. If it keeps failing, create a diagnostics file under Technical support.']
  ];
  const DOCS = [
    ['Getting started', 'Overview shows whether this PC is protected. Use Computer scan for a full or quick scan. Everything runs on this PC.'],
    ['Detections', 'A detection can be quarantined, ignored once, or excluded. Suspicious files are never removed without your decision.'],
    ['Quarantine', 'Quarantined files are isolated and cannot run. Restore puts the original back. Delete removes it permanently after a confirmation.'],
    ['Pausing protection', 'Use the toggle in Setup. You choose 10 minutes, 1 hour, until restart or permanently.'],
    ['Privacy', 'File contents never leave this PC unless you click Send file to AI on one detection. If you add an AI key in Setup, AI protection, file metadata is sent to that provider for analysis.']
  ];

  A.views.help = function (root) {
    const host = h('div');
    root.append(C.pageHead('Help and support'), host);
    C.load(host, async () => {
      let up = {}; try { up = await A.api.get('/update'); } catch (e) { /* optional */ }
      const st = A.lastStatus || await A.api.get('/status').catch(() => ({}));
      return { up, st };
    }, ({ up, st }) => {
      const ver = up.app_version || st.version || '1.0.0';
      const acc = (list) => h('div', { class: 'acc' }, list.map((t) => h('details', {}, h('summary', {}, t[0]), h('p', {}, t[1]))));
      const diag = async () => {
        try {
          const r = await A.api.post('/support/diagnostics');
          await C.dialog({ title: 'Diagnostics file created', body: [h('p', { class: 't2' }, 'It contains logs and settings only, never the contents of your files. Share it with whoever is helping you.'), h('div', { class: 'dlg-facts mono' }, (r && r.path) || 'Saved locally'), r && r.size ? h('p', { class: 'hint' }, F.bytes(r.size)) : null], actions: [{ label: 'Close', value: null, autofocus: true }] });
        } catch (e) { C.errorToast(e); }
      };
      host.append(
        h('div', { class: 'helpcard' },
          h('div', {}, h('div', { class: 'hh' }, icon('shieldCheck', 40), h('div', {}, h('div', { class: 'hl' }, 'License'), h('div', { class: 'ht' }, 'Free (no subscription, no activation)'))),
            h('div', { class: 'hbody' }, h('div', {}, 'Edition: ', h('b', {}, 'Free')), h('div', {}, 'Valid until: ', h('b', {}, 'No expiry')), h('div', {}, 'Detection rules: ', h('b', {}, up.signature_version || '–')), h('div', {}, 'AI model: ', h('b', {}, up.model_version || '–')))),
          h('div', {}, h('div', { class: 'hh' }, icon('protection', 40), h('div', {}, h('div', { class: 'hl' }, 'Installed application'), h('div', { class: 'ht' }, 'Aegis Shield'))),
            h('div', { class: 'hbody' }, h('div', {}, 'Application version: ', h('b', {}, ver)),
              h('button', { class: 'link', type: 'button', onclick: () => C.dialog({ title: 'What’s new', body: CHANGES.map((c) => h('div', {}, h('b', {}, 'Version ' + c[0]), h('p', { class: 't2' }, c[1]))), actions: [{ label: 'Close', value: null, autofocus: true }] }) }, 'What’s new'),
              h('button', { class: 'link', type: 'button', onclick: () => C.dialog({ title: 'About Aegis Shield', body: [h('p', {}, 'Aegis Shield ' + ver + ' is a free antivirus for Windows. There is no subscription, no activation and no account.'), credit(ver), h('p', { class: 't2' }, 'Scanning, the local model and the blocklists run on this PC. If you add an AI key, file metadata is sent to that provider. File contents are only sent when you ask for it on one file.')], actions: [{ label: 'Close', value: null, autofocus: true }] }) }, 'About Aegis Shield'),
              h('button', { class: 'link', type: 'button', onclick: () => C.openDrawer('Application troubleshooting', null, acc(TIPS)) }, 'Application troubleshooting', icon('ext', 14)))) ),
        h('div', { class: 'hitems' },
          C.linkItem('help', 'Help page', 'Get to know the application', () => C.openDrawer('Help page', null, acc(DOCS)), { ext: true }),
          C.linkItem('bulb', 'Knowledge base', 'Find solutions to problems', () => C.openDrawer('Knowledge base', null, acc(TIPS)), { ext: true }),
          C.linkItem('lifebuoy', 'Technical support', 'Create a diagnostics file to share with support', diag)));
    });
  };

  /* ================= Account ================= */
  const DEFAULTS = {
    scan: { archives: true, archive_depth: 3, max_file_mb: 200, on_detect: 'ask', scan_removable: true, scan_on_download: true },
    realtime: { on_create: true, on_modify: true, on_execute: true },
    notifications: { toasts: true, detections: true, updates: true, protection_changes: true },
    cloud: { enabled: false, ask_before_upload: true }
  };
  A.views.account = function (root) {
    let name = ''; try { name = localStorage.getItem('aegis.profile') || ''; } catch (e) { /* ignore */ }
    const host = h('div', { class: 'stack' });
    root.append(C.pageHead('Account'), host);
    const input = h('input', { class: 'input', id: 'pname', value: name, placeholder: 'Your name', maxlength: '40', style: 'max-width:320px' });
    const avatar = h('div', { class: 'avatar', 'aria-hidden': 'true' }, (name || 'A').charAt(0).toUpperCase());
    input.addEventListener('input', () => { avatar.textContent = (input.value || 'A').charAt(0).toUpperCase(); });
    const save = () => { try { localStorage.setItem('aegis.profile', input.value.trim()); } catch (e) { /* ignore */ } C.toast({ level: 'ok', title: 'Profile saved' }); };
    host.append(
      h('section', { class: 'card' }, h('div', { class: 'card-body' }, h('div', { class: 'row', style: 'gap:24px;align-items:flex-start' }, avatar,
        h('div', { class: 'stack-sm grow' }, h('div', { class: 'field' }, h('label', { for: 'pname' }, 'Profile name'), input),
          h('p', { class: 'hint' }, 'This profile exists only on this PC. There is no sign-in and nothing is uploaded.'),
          h('div', {}, h('button', { class: 'btn primary', type: 'button', onclick: save }, 'Save')))))),
      h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Project')), h('div', { class: 'card-body stack-sm' },
        credit((A.lastStatus || {}).version),
        h('p', { class: 't2' }, 'Team members are welcome to report issues or contribute on GitHub.'))),
      h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Data folder')), h('div', { class: 'card-body' }, h('div', { class: 'mono', id: 'datadir' }, 'Loading'))),
      h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Import and export settings')), h('div', { class: 'card-body' }, A.portControls())),
      h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Reset')), h('div', { class: 'card-body stack-sm' },
        h('p', { class: 't2' }, 'Put scan, notification and cloud settings back to their defaults. Exclusions, schedules and quarantined files are kept.'),
        h('div', {}, h('button', { class: 'btn danger', type: 'button', onclick: async () => {
          if (!(await C.confirm({ title: 'Reset settings?', message: 'Your scan, notification and cloud settings return to their defaults. This cannot be undone.', confirm: 'Reset settings', danger: true }))) return;
          try { const cur = await A.api.get('/settings'); await A.api.put('/settings', Object.assign({}, cur, JSON.parse(JSON.stringify(DEFAULTS)))); C.toast({ level: 'ok', title: 'Settings reset' }); } catch (e) { C.errorToast(e); }
        } }, 'Reset settings')))));
    (A.lastStatus ? Promise.resolve(A.lastStatus) : A.api.get('/status')).then((st) => { const el = document.getElementById('datadir'); if (el) el.textContent = st.data_dir || 'Reported by the service when it is available'; }).catch(() => { const el = document.getElementById('datadir'); if (el) el.textContent = 'Unavailable'; });
  };
})();
