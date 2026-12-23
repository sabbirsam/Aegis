/* Tools > Restricted apps, and the restrict editor used by toasts, drawers and incidents. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, F } = A.U;
  const C = A.C;
  const V = A.V;

  const WARNING = 'Restricting reduces risk but does not make a malicious program safe. Information stealers can act on first run. Keep Microsoft Defender on.';
  const NET = { block: 'Block all', allowlist: 'Only listed hosts', allow: 'Allow' };
  const FILES = { normal: 'Normal', low_integrity: 'Protect my files' };
  const base = (p) => String(p || '').split(/[\\/]/).pop();

  /* restrictDialog(prefill, {title, confirm}) -> rule fields or null */
  A.restrictDialog = function (p, o) {
    p = p || {}; o = o || {};
    const path = p.path ? null : V.input({ class: 'input mono', placeholder: 'C:\\Program Files\\Tool\\tool.exe' });
    const net = V.radios('Network', 'rnet', [['block', 'Block all', 'No outbound connections.'], ['allowlist', 'Allow only these hosts'], ['allow', 'Allow', 'Network is not limited.']], p.network || 'block');
    const hosts = V.textarea(p.allow_hosts, { placeholder: 'update.vendor.com' });
    const ports = V.input({ class: 'input mono', value: (p.allow_ports || []).join(', '), placeholder: '443, 80' });
    const hostF = h('div', { class: 'formgrid' }, V.field('Allowed hosts, one per line', hosts), V.field('Allowed ports (optional)', ports));
    const file = V.radios('File access', 'rfile', [['normal', 'Normal'], ['low_integrity', 'Protect my files (low integrity)', 'The program cannot write to your documents or most of your profile. Some programs stop working.']], p.file_access || 'normal');
    const watch = V.textarea(p.watched_folders, { placeholder: 'C:\\Users\\You\\Documents' });
    const notes = V.input({ value: p.notes || '' });
    const val = (n) => (document.querySelector('dialog[open] input[name=' + n + ']:checked') || {}).value;
    const sync = () => { hostF.hidden = !net.querySelector('input[value=allowlist]').checked; };
    net.addEventListener('change', sync); sync();
    return C.dialog({
      cls: 'wide', title: o.title || 'Restrict this program',
      body: [V.note(WARNING, true), path ? V.field('Program', path) : h('div', { class: 'dlg-facts mono', style: 'overflow-wrap:anywhere' }, p.path), net, hostF, file, V.field('Watched folders, one per line (optional)', watch, 'Leave empty to use the usual folders.'), V.field('Notes', notes)],
      actions: [{ label: 'Cancel', value: null }, { label: o.confirm || 'Apply restriction', kind: 'primary', validate: () => {
        if (path && !path.value.trim()) { path.focus(); return false; }
        if (val('rnet') === 'allowlist' && !V.lines(hosts).length) { hosts.focus(); return false; }
        return true;
      }, value: () => {
        const out = {
          path: p.path || path.value.trim(), network: val('rnet'), allow_hosts: V.lines(hosts),
          allow_ports: ports.value.split(/[\s,]+/).map(Number).filter((n) => n > 0 && n < 65536),
          file_access: val('rfile'), notes: notes.value.trim()
        };
        const wf = V.lines(watch);
        if (wf.length || (p.watched_folders || []).length) out.watched_folders = wf;
        return out;
      } }]
    });
  };

  /* Restrict from a detection (the backend restores it from quarantine if needed). Resolves true when applied. */
  C.restrictDetection = async function (id, path) {
    const rule = await A.restrictDialog({ path, file_access: 'low_integrity' });
    if (!rule) return false;
    await A.api.post('/detections/' + encodeURIComponent(id) + '/restrict', rule);
    C.toast({ level: 'ok', title: 'Restriction applied', message: base(path) });
    return true;
  };

  A.views['tools/apps'] = function (root) {
    let open = null;
    V.page(root, 'Restricted apps', V.back.back, async () => ({ rules: V.rows(await A.api.get('/appcontrol/rules')), act: V.rows(await A.api.get('/appcontrol/activity')) }), (host, { rules, act }, reload) => {
      const edit = async (r) => {
        const b = await A.restrictDialog(r || {}, { title: r ? 'Edit restriction' : 'Restrict a program', confirm: r ? 'Save changes' : 'Apply restriction' });
        if (!b) return;
        if (r) await A.api.put('/appcontrol/rules/' + encodeURIComponent(r.id), Object.assign({}, r, b)); else await A.api.post('/appcontrol/rules', b);
        reload();
      };
      const remove = async (r) => { if (!(await C.confirm({ title: 'Remove this restriction?', message: base(r.path) + ' gets its normal network and file access back.', confirm: 'Remove restriction' }))) return; await A.api.del('/appcontrol/rules/' + encodeURIComponent(r.id)); reload(); };
      const log = (r) => {
        const rows = act.filter((x) => String(x.rule_id) === String(r.id));
        return rows.length ? C.table([
          { h: 'Time', render: (x) => F.date(x.time || x.timestamp) }, { h: 'Kind', render: (x) => F.cap(x.kind) },
          { h: 'Target', cls: 'wrapcell', render: (x) => h('span', { class: 'mono' }, x.target) },
          { h: 'Result', render: (x) => V.chip(x.action === 'blocked' || x.violation ? 'bad' : x.action === 'allowed' ? 'ok' : 'neutral', F.cap(x.action || (x.violation ? 'outside rule' : 'logged'))) }
        ], rows, { caption: 'Activity for ' + base(r.path) }) : h('p', { class: 'hint' }, 'No activity recorded yet.');
      };
      const rule = (r) => {
        const d = h('div', { hidden: open !== r.id }, log(r));
        const t = h('button', { class: 'btn sm', type: 'button', 'aria-expanded': String(open === r.id), onclick: () => { d.hidden = !d.hidden; open = d.hidden ? null : r.id; t.setAttribute('aria-expanded', String(!d.hidden)); } }, 'Activity log');
        return h('div', { class: 'layer' },
          h('div', { class: 'row wrap' }, h('h4', { style: 'font-size:16px' }, base(r.path)), V.chip(r.network === 'allow' ? 'neutral' : 'warn', 'Network: ' + NET[r.network]), V.chip(r.file_access === 'low_integrity' ? 'warn' : 'neutral', 'Files: ' + FILES[r.file_access]),
            h('div', { class: 'right row' }, t, V.button('Edit', () => edit(r), 'sm'), V.button('Remove', () => remove(r), 'sm'))),
          h('div', { class: 'mono t2', style: 'overflow-wrap:anywhere' }, r.path),
          (r.allow_hosts || []).length && r.network === 'allowlist' ? h('div', { class: 'hint' }, 'Allowed: ' + r.allow_hosts.join(', ')) : null,
          (r.watched_folders || []).length ? h('div', { class: 'hint' }, 'Watched: ' + r.watched_folders.join(', ')) : null, d);
      };
      host.append(V.note(WARNING, true),
        V.card('Rules', rules.length ? rules.map(rule) : C.empty('lock', 'Nothing is restricted', 'Restrict a program from a detection, or add one here.'), V.button('Restrict a program', () => edit(null), 'primary', 'plus')),
        h('p', { class: 'hint' }, 'Firewall rules need administrator rights. Limits apply to what Windows allows a normal program to enforce.'));
    });
  };
})();
