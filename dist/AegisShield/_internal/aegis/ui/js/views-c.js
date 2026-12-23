/* Views: Protection, Updates. Also the settings read-modify-write helper. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, clear, F } = A.U;
  const C = A.C;

  /* Settings are one JSON object. Read, change one path, write the whole thing back. */
  A.settings = {
    async get() { return A.api.get('/settings'); },
    async set(path, value) {
      const s = await A.api.get('/settings');
      let o = s; const parts = path.split('.');
      parts.slice(0, -1).forEach((k) => { if (typeof o[k] !== 'object' || o[k] === null) o[k] = {}; o = o[k]; });
      o[parts[parts.length - 1]] = value;
      await A.api.put('/settings', s);
      return s;
    }
  };
  const getp = (s, path, d) => { let o = s; for (const k of path.split('.')) { if (o == null) return d; o = o[k]; } return o === undefined ? d : o; };
  A.getp = getp;

  /* A list editor: items of strings with add/remove, persisted to a settings path. */
  function listEditor(o) {
    const host = h('div', { class: 'stack-sm' });
    let items = o.items.slice();
    const draw = () => {
      clear(host);
      const input = h('input', { class: 'input mono', placeholder: o.placeholder, 'aria-label': o.label });
      const add = async () => {
        const v = input.value.trim(); if (!v || items.includes(v)) return;
        try { const next = items.concat(v); await A.settings.set(o.path, next); items = next; draw(); } catch (e) { C.errorToast(e); }
      };
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); add(); } });
      host.append(h('div', { class: 'row' }, input, h('button', { class: 'btn', onclick: add }, icon('plus'), 'Add')),
        items.length ? h('div', { class: 'paths', role: 'list' }, items.map((p) => h('div', { class: 'path-item', role: 'listitem' }, h('span', { title: p }, p),
          h('button', { class: 'btn quiet icon sm', 'aria-label': 'Remove ' + p, onclick: async () => { try { const next = items.filter((x) => x !== p); await A.settings.set(o.path, next); items = next; draw(); } catch (e) { C.errorToast(e); } } }, icon('x', 14))))) :
          h('p', { class: 'hint' }, o.empty));
    };
    draw();
    return host;
  }

  /* Turn a module on, or ask how long to pause it. Resolves to the new state of the switch. */
  A.setModule = async function (id, next, name) {
    if (next) {
      const r = await A.api.post('/protection/' + id + '/toggle', { enabled: true });
      if (A.refreshStatus) A.refreshStatus();
      return r && typeof r.enabled === 'boolean' ? r.enabled : true;
    }
    const opts = [['10', 'For 10 minutes'], ['60', 'For 1 hour'], ['restart', 'Until restart'], ['forever', 'Permanently']];
    const choice = await C.dialog({
      title: 'Pause ' + name,
      body: [h('p', { class: 't2' }, 'Your computer is less protected while this is off. Choose how long to pause it.'),
        h('div', { class: 'opts', role: 'radiogroup', 'aria-label': 'Pause duration' }, opts.map((o, i) => h('label', {}, h('input', { type: 'radio', name: 'pz', value: o[0], checked: i === 0 }), o[1])))],
      actions: [{ label: 'Cancel', value: null, autofocus: true }, { label: 'Pause', kind: 'primary', value: (d) => d.querySelector('input[name=pz]:checked').value }]
    });
    if (!choice) return true;
    try {
      if (choice === 'forever') await A.api.post('/protection/' + id + '/toggle', { enabled: false });
      else if (choice === 'restart') await A.api.post('/protection/' + id + '/pause', { minutes: null, until_restart: true });
      else await A.api.post('/protection/' + id + '/pause', { minutes: +choice });
    } catch (e) { C.errorToast(e); return true; }
    if (A.refreshStatus) A.refreshStatus();
    return false;
  };

  A.views['setup/module'] = function (root, args) {
    const cur = A.MODULES.some((m) => m.id === args[0]) ? args[0] : 'realtime';
    const mod = A.MODULES.find((x) => x.id === cur);
    const body = h('div');
    root.append(C.pageHead(mod.name, null, null, { back: ['Setup', '#/setup'] }), body);
    render();
    return null;
    async function render() {
      clear(body);
      await C.load(body, async () => ({ status: await A.api.get('/status'), settings: await A.api.get('/settings') }), ({ status, settings }) => {
        const m = mod;
        const on = C.norm.mod((status.modules || {})[cur]);
        const head = h('section', { class: 'card' }, h('div', { class: 'card-body' }, h('div', { class: 'setting' },
          h('div', {}, h('div', { class: 'name', style: 'font-size:18px' }, m.name), h('div', { class: 'desc' }, m.desc)),
          C.switchEl(m.name, on, (next) => A.setModule(cur, next, m.name)))));
        const extra = ({ realtime: rtPanel, ransomware: ransomPanel, web: webPanel, firewall: fwPanel, ai: aiPanel })[cur](settings, status);
        body.append(h('div', { class: 'stack' }, head, extra));
      });
    }

    function toggleSetting(label, desc, path, settings, dflt) {
      return h('div', { class: 'setting' }, h('div', {}, h('div', { class: 'name' }, label), h('div', { class: 'desc' }, desc)),
        C.switchEl(label, getp(settings, path, dflt), async (next) => { await A.settings.set(path, next); return next; }));
    }
    function rtPanel(s) {
      return h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'What to check')), h('div', { class: 'card-body' },
        toggleSetting('Files being created', 'New files, including browser downloads and extracted archives.', 'realtime.on_create', s, true),
        toggleSetting('Files being changed', 'Existing files that are written to. Turning this off lowers CPU use and protection.', 'realtime.on_modify', s, true),
        toggleSetting('Programs being started', 'Check an executable before it runs.', 'realtime.on_execute', s, true),
        h('p', { class: 'hint', style: 'margin-top:12px' }, 'Real-time protection skips items under Settings > Exclusions and never acts on Windows system files by itself.')));
    }
    function ransomPanel(s) {
      return h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Protected folders'), h('span', { class: 'sub' }, 'Watched for mass rename and encryption')),
        h('div', { class: 'card-body stack-sm' }, listEditor({ items: getp(s, 'ransomware.protected_folders', []), path: 'ransomware.protected_folders', placeholder: 'C:\\Users\\Alex\\Documents', label: 'Folder to protect', empty: 'No folders are protected yet. Add the folders that hold files you cannot replace.' }),
          h('p', { class: 'hint' }, 'Aegis Shield places hidden canary files in each folder. If something changes them or renames many files quickly, you are asked before anything is blocked.')));
    }
    function webPanel(s) {
      const input = h('input', { class: 'input mono', id: 'url-in', placeholder: 'https://example.com/login', 'aria-label': 'Address to check' });
      const out = h('div', { 'aria-live': 'polite' });
      const check = async () => {
        const url = input.value.trim(); if (!url) return;
        clear(out); out.append(h('p', { class: 'muted' }, 'Checking'));
        try {
          const r = await A.api.post('/web/check', { url });
          clear(out);
          out.append(h('div', { class: 'stack-sm' }, h('div', { class: 'row' }, C.verdictChip(r.verdict), h('span', { class: 't2' }, 'Score ' + (r.score ?? '–') + ' of 100')),
            (r.reasons && r.reasons.length) ? h('ul', { class: 't2', style: 'margin:0;padding-left:20px' }, r.reasons.map((x) => h('li', {}, x))) : null,
            h('p', { class: 'hint' }, 'Checked on this PC against the local blocklist and address patterns. Nothing was sent anywhere.')));
        } catch (e) { clear(out); out.append(C.errorBox(e)); }
      };
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter') check(); });
      return h('div', { class: 'stack' },
        h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Check an address')), h('div', { class: 'card-body stack-sm' },
          h('div', { class: 'row' }, input, h('button', { class: 'btn primary', onclick: check }, 'Check')), out)),
        h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Allowed sites'), h('span', { class: 'sub' }, 'Never blocked by web protection')),
          h('div', { class: 'card-body' }, listEditor({ items: getp(s, 'web.allowlist', []), path: 'web.allowlist', placeholder: 'intranet.example.org', label: 'Site to allow', empty: 'No sites are allowed by hand.' }))));
    }
    function aiPanel() {
      return h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'How AI detection works')), h('div', { class: 'card-body stack-sm' },
        h('p', { class: 't2' }, 'A small model that runs on this PC scores each file from its structure: entropy, imports, resources and similar traits. It never uploads anything.'),
        h('p', { class: 't2' }, 'The model can only raise a file to Suspicious, and only when the heuristic layer agrees. It cannot quarantine or delete a file by itself. Every score shows its top reasons under Why flagged.'),
        h('p', { class: 'hint' }, 'The model version is on Overview and Updates.')));
    }
    function fwPanel(s, status) {
      const rulesHost = h('div'); const connHost = h('div');
      const form = h('form', { class: 'stack-sm', novalidate: true });
      const fld = (id, label, el, hint) => h('div', { class: 'field' }, h('label', { for: id }, label), el, hint ? h('div', { class: 'hint' }, hint) : null);
      const name = h('input', { class: 'input', id: 'fr-name', placeholder: 'Block updater' });
      const prog = h('input', { class: 'input mono', id: 'fr-prog', placeholder: 'C:\\Program Files\\Tool\\tool.exe' });
      const ip = h('input', { class: 'input mono', id: 'fr-ip', placeholder: '203.0.113.0/24' });
      const port = h('input', { class: 'input mono', id: 'fr-port', placeholder: '443' });
      const dir = h('select', { class: 'input', id: 'fr-dir' }, h('option', { value: 'out' }, 'Outbound'), h('option', { value: 'in' }, 'Inbound'));
      const proto = h('select', { class: 'input', id: 'fr-proto' }, ['any', 'tcp', 'udp'].map((p) => h('option', { value: p }, p.toUpperCase())));
      form.append(h('div', { class: 'grid g2' }, fld('fr-name', 'Rule name', name), fld('fr-dir', 'Direction', dir)),
        fld('fr-prog', 'Program (optional)', prog), h('div', { class: 'grid g3' }, fld('fr-ip', 'Remote address (optional)', ip), fld('fr-port', 'Port (optional)', port), fld('fr-proto', 'Protocol', proto)),
        h('div', {}, h('button', { class: 'btn primary', type: 'submit' }, icon('plus'), 'Add block rule')));
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (!name.value.trim()) { name.focus(); C.toast({ level: 'warn', title: 'Name the rule first' }); return; }
        if (!prog.value.trim() && !ip.value.trim() && !port.value.trim()) { C.toast({ level: 'warn', title: 'A rule needs a program, an address or a port', message: 'An empty rule would block everything.' }); return; }
        try { await A.api.post('/firewall/rules', { name: name.value.trim(), direction: dir.value, action: 'block', program: prog.value.trim(), remote_ip: ip.value.trim(), port: port.value.trim(), protocol: proto.value }); C.toast({ level: 'ok', title: 'Block rule added' }); form.reset(); loadRules(); } catch (err) { C.errorToast(err); }
      });
      async function loadRules() {
        clear(rulesHost);
        await C.load(rulesHost, () => A.api.list('/firewall/rules'), (rules) => {
          if (!rules.length) { rulesHost.append(C.empty('wall', 'No Aegis block rules', 'Rules you add here are created in Windows Defender Firewall with an "Aegis:" prefix.')); return; }
          rulesHost.append(C.table([
            { h: 'Rule', render: (r) => h('div', { class: 'cell-main' }, r.name) },
            { h: 'Direction', render: (r) => r.direction === 'in' ? 'Inbound' : 'Outbound' },
            { h: 'Matches', render: (r) => h('span', { class: 'mono t2', title: [r.program, r.remote_ip, r.port && ('port ' + r.port)].filter(Boolean).join(' ') }, F.mid([r.program, r.remote_ip, r.port && ('port ' + r.port)].filter(Boolean).join('  ') || 'all traffic', 48)) },
            { h: 'Action', render: (r) => h('span', { class: 'chip bad' }, F.cap(r.action || 'block')) },
            { h: '', cls: 'r', render: (r) => h('button', { class: 'btn sm', 'aria-label': 'Remove rule ' + r.name, onclick: async () => { if (!(await C.confirm({ title: 'Remove this rule?', message: r.name + ' will be deleted from Windows Firewall.', confirm: 'Remove rule' }))) return; try { await A.api.del('/firewall/rules/' + encodeURIComponent(r.id || r.name)); loadRules(); } catch (e) { C.errorToast(e); } } }, 'Remove') }
          ], rules, { caption: 'Firewall rules' }));
        });
      }
      async function loadConns() {
        clear(connHost);
        await C.load(connHost, () => A.api.list('/network/connections'), (rows) => {
          if (!rows.length) { connHost.append(C.empty('wall', 'No connections', 'No active TCP or UDP connections right now.')); return; }
          connHost.append(C.table([
            { h: 'Process', render: (r) => h('div', {}, h('div', { class: 'cell-main' }, r.process || '–'), h('div', { class: 'cell-sub num' }, 'PID ' + r.pid)) },
            { h: 'Local', render: (r) => h('span', { class: 'mono' }, r.local) },
            { h: 'Remote', render: (r) => h('span', { class: 'mono' }, r.remote) },
            { h: 'Proto', render: (r) => String(r.proto || '').toUpperCase() },
            { h: 'State', render: (r) => h('span', { class: 'chip neutral' }, F.cap(String(r.state).replace('_', ' '))) }
          ], rows, { caption: 'Network connections' }));
        });
      }
      loadRules(); loadConns();
      return h('div', { class: 'stack' },
        !status.is_admin ? h('div', { class: 'note warn' }, icon('alert'), h('span', {}, 'Adding or removing firewall rules needs administrator rights. You can still view rules and connections.')) : null,
        h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Block rules')), rulesHost),
        h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Add a block rule')), h('div', { class: 'card-body' }, form)),
        h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Connections'), h('button', { class: 'btn sm right', onclick: loadConns }, icon('updates', 14), 'Refresh')), connHost));
    }
  };

  /* ================= Update ================= */
  A.views.update = function (root) {
    const host = h('div', { class: 'stack' });
    root.append(C.pageHead('Update'), host);
    let pending = null; let msg = null;

    async function load() {
      clear(host);
      await C.load(host, async () => {
        let info = {};
        try { info = await A.api.get('/update'); } catch (e) { if (!e.unsupported) throw e; const d = await A.api.get('/dashboard'); info = { signature_version: d.signature_version, model_version: d.model_version }; }
        let st = A.lastStatus; if (!st) { try { st = await A.api.get('/status'); } catch (e) { st = {}; } }
        let channel = 'stable'; try { channel = getp(await A.api.get('/settings'), 'updates.channel', 'stable'); } catch (e) { /* ignore */ }
        return { info, st, channel };
      }, render);
    }
    function render({ info, st, channel }) {
      if (info.pending && !pending) pending = info.pending;
      /* With no update server there is nothing to be behind: the rules shipped with this version are current. */
      const noServer = info.update_server_configured === false;
      const stale = noServer ? false : info.last_success ? (Date.now() - new Date(info.last_success).getTime() > 3 * 86400e3) : true;
      const outdated = info.up_to_date === false || !!pending || stale;
      const result = h('div', { 'aria-live': 'polite' }, msg || null);
      const fileIn = h('input', { type: 'file', id: 'bundle', accept: '.zip,.aegis,.bundle', class: 'sr', tabindex: '-1', onchange: importBundle });
      const chan = h('select', { class: 'input', id: 'chan', style: 'width:220px', onchange: async (e) => { try { await A.settings.set('updates.channel', e.target.value); C.toast({ level: 'ok', title: 'Update channel changed', message: e.target.value === 'stable' ? 'Stable' : 'Pre-release' }); } catch (x) { C.errorToast(x); } } },
        [['stable', 'Stable (recommended)'], ['prerelease', 'Pre-release']].map((o) => h('option', { value: o[0], selected: channel === o[0] }, o[1])));
      host.append(
        h('section', { class: 'card edge ' + (outdated ? 'bad' : 'ok') }, h('div', { class: 'card-body' },
          h('div', { class: 'row', style: 'gap:18px;align-items:flex-start' },
            h('span', { style: 'color:' + (outdated ? 'var(--bad-line)' : 'var(--ok-line)') }, icon(outdated ? 'warn' : 'shieldCheck', 40)),
            h('div', { class: 'grow' },
              h('h2', { style: 'font:400 20px/1.3 var(--font)' }, outdated ? 'Detection engine and AI model are out of date' : 'Detection engine and AI model are up to date'),
              h('p', { class: 't2', style: 'margin-top:4px' }, noServer && !info.last_success
                ? 'You have the rules that came with Aegis ' + (info.app_version || (st && st.version) || '') + '. No online update server is set up, so new rules arrive with each new Aegis version or an offline update bundle.'
                : 'Last successful update: ' + (info.last_success ? F.date(info.last_success) : 'never')))),
          h('table', { class: 'tbl', style: 'margin:20px 0 4px' }, h('caption', { class: 'sr' }, 'Installed versions'),
            h('thead', {}, h('tr', {}, ['Component', 'Version'].map((t) => h('th', { scope: 'col', style: 'padding-left:0' }, t)))),
            h('tbody', {},
              [['Detection rules', info.signature_version], ['AI model', info.model_version], ['Application', info.app_version || (st && st.version) || '1.0.0']].map((r) => h('tr', {}, h('td', { style: 'padding-left:0;height:40px' }, r[0]), h('td', { class: 'num', style: 'height:40px' }, r[1] || '–'))))),
          h('dl', { class: 'kv', style: 'margin:16px 0' },
            h('dt', {}, 'Last check'), h('dd', {}, info.last_check ? F.date(info.last_check) + ' (' + F.ago(info.last_check) + ')' : 'Never')),
          h('div', { class: 'row wrap' },
            h('button', { class: 'btn big primary', type: 'button', onclick: check }, icon('update', 18), 'Check for updates'),
            h('button', { class: 'btn big', type: 'button', id: 'apply-btn', disabled: !pending, onclick: apply }, icon('download', 18), 'Apply update')),
          h('div', { style: 'margin-top:12px' }, result))),
        h('div', { class: 'stack', style: 'padding:8px 0 0 6px' },
          h('div', {}, h('button', { class: 'link', type: 'button', style: 'font-size:18px', onclick: () => fileIn.click() }, 'Import offline update'), fileIn,
            h('div', { class: 't2', style: 'font-size:15px;margin-top:2px' }, 'For PCs without internet access. The bundle signature is checked before anything is applied.')),
          h('div', {}, h('button', { class: 'link', type: 'button', style: 'font-size:18px', disabled: info.rollback_available === false, onclick: rollback }, 'Roll back'),
            h('div', { class: 't2', style: 'font-size:15px;margin-top:2px' }, info.rollback_available === false ? 'No earlier detection rules are stored.' : 'Return to the previous detection rules if a new set causes problems. Protection against the newest threats may drop until you update again.')),
          h('div', { class: 'field', style: 'max-width:240px' }, h('label', { for: 'chan' }, 'Update channel'), chan)));
    }
    function show(level, text) { const el = document.querySelector('[aria-live="polite"]'); msg = h('div', { class: 'note' + (level === 'bad' ? ' warn' : '') }, icon(level === 'ok' ? 'check' : 'info', 16), text); if (el) { clear(el); el.append(msg); } }
    async function check() {
      show('info', 'Checking');
      try {
        const r = await A.api.post('/update/check');
        pending = r.available ? r.latest || {} : null;
        show(r.available ? 'ok' : 'info', r.available ? 'Update available: signatures ' + ((r.latest && r.latest.signatures) || 'new') + (r.latest && r.latest.size ? ' (' + F.bytes(r.latest.size) + ')' : '') + '. Signature verified.' : r.skipped ? 'No online update server is set up. You have the rules that came with this version of Aegis.' : 'Everything is up to date.');
        const b = document.getElementById('apply-btn'); if (b) b.disabled = !pending;
      } catch (e) { show('bad', e.offline ? 'Could not reach the update server. Current protection is unchanged.' : C.errorMessage(e)[1]); }
    }
    async function apply() {
      try { const r = await A.api.post('/update/apply'); pending = null; msg = null; C.toast({ level: 'ok', title: 'Update applied', message: 'Signatures ' + (r.version || '') }); A.refreshStatus(); load(); } catch (e) { show('bad', e.message || 'Update failed. Nothing was changed.'); }
    }
    async function rollback() {
      if (!(await C.confirm({ title: 'Roll back to the previous update?', message: 'Signatures and model return to the previous version. Protection against newer threats may drop until you update again.', confirm: 'Roll back' }))) return;
      try { const r = await A.api.post('/update/rollback'); msg = null; C.toast({ level: 'ok', title: 'Rolled back', message: r.version || '' }); load(); } catch (e) { C.errorToast(e); }
    }
    async function importBundle(ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const fd = new FormData(); fd.append('file', file);
      try { await A.api.post('/update/import', fd); C.toast({ level: 'ok', title: 'Bundle imported' }); load(); } catch (e) { show('bad', e.message || 'Import failed. Nothing was applied.'); }
    }
    load();
  };
})();
