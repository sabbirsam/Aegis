/* Shared pieces for the v3 pages: cards, fields, routes titles/help. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, clear } = A.U;
  const C = A.C;
  const V = (A.V = {});

  V.rows = (d) => Array.isArray(d) ? d : (d && Array.isArray(d.items) ? d.items : []);
  V.card = (title, body, right, sub) => h('section', { class: 'card' },
    title ? h('div', { class: 'card-head' }, h('h2', {}, title), sub ? h('span', { class: 'sub' }, sub) : null, right ? h('div', { class: 'right row wrap' }, right) : null) : null,
    h('div', { class: 'card-body stack-sm' }, body));
  let uid = 0;
  V.field = (label, el, hint) => { if (!el.id) el.id = 'fld' + (++uid); return h('div', { class: 'field' }, h('label', { for: el.id }, label), el, hint ? h('div', { class: 'hint' }, hint) : null); };
  V.input = (attrs) => h('input', Object.assign({ class: 'input', autocomplete: 'off', spellcheck: 'false' }, attrs || {}));
  V.select = (opts, value, attrs) => h('select', Object.assign({ class: 'input' }, attrs || {}), opts.map((o) => h('option', { value: o[0], selected: String(value) === String(o[0]) }, o[1])));
  V.textarea = (lines, attrs) => { const t = h('textarea', Object.assign({ class: 'input mono', rows: 3, spellcheck: 'false' }, attrs || {})); t.value = (lines || []).join('\n'); return t; };
  V.lines = (el) => el.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  V.radios = (legend, name, opts, value) => h('fieldset', { class: 'radios' }, h('legend', {}, legend), opts.map((o) => h('label', { class: 'check' }, h('input', { type: 'radio', name, value: o[0], checked: o[0] === value }), h('span', {}, o[1], o[2] ? h('div', { class: 'hint' }, o[2]) : null))));
  V.check = (label, checked, hint) => { const i = h('input', { type: 'checkbox', checked: !!checked }); const el = h('label', { class: 'check' }, i, h('span', {}, label, hint ? h('div', { class: 'hint' }, hint) : null)); el.box = i; return el; };
  V.setting = (name, desc, control) => h('div', { class: 'setting' }, h('div', {}, h('div', { class: 'name' }, name), desc ? h('div', { class: 'desc' }, desc) : null), control);
  V.note = (text, warn) => h('div', { class: 'note' + (warn ? ' warn' : ''), role: 'note' }, icon(warn ? 'warn' : 'info', 18), h('span', {}, text));
  V.chip = (tone, text) => h('span', { class: 'chip ' + tone }, text);
  V.button = (label, fn, cls, ico) => h('button', { class: 'btn ' + (cls || ''), type: 'button', onclick: async (e) => {
    const b = e.currentTarget; b.disabled = true;
    try { await fn(b); } catch (x) { C.errorToast(x); }
    b.disabled = false;
  } }, ico ? icon(ico, 14) : null, label);
  V.back = { back: ['Tools', '#/tools'] };
  /* page(root, title, fetcher, render, help): standard page with reload() */
  const NOT_YET = [];
  V.page = function (root, title, back, fetcher, render) {
    const host = h('div', { class: 'stack' });
    root.append(C.pageHead(title, null, null, { back }), host);
    if (!A.api.mock && NOT_YET.includes(A.currentRoute)) { host.append(C.nextPhase()); return () => {}; }
    const reload = () => { const y = window.scrollY; host.style.minHeight = host.offsetHeight + 'px'; clear(host); return C.load(host, fetcher, (d) => { render(host, d, reload); host.style.minHeight = ''; window.scrollTo(0, y); }); };
    reload();
    A.redraw = reload;  // live changes (events, actions elsewhere) refresh this page
    return reload;
  };

  const pages = [
    ['setup/ai', 'AI protection', 'Keys for the AI services that give a second opinion. The AI only advises: it never deletes or quarantines on its own.'],
    ['setup/behavior', 'Behaviour protection', 'Aegis learns what each program normally does and contains it when it suddenly does something else.'],
    ['tools/apps', 'Restricted apps', 'Limit the network and file access of a program you want to keep.'],
    ['tools/incidents', 'Incidents', 'Each incident shows which program acted, what it tried to do and what Aegis did about it.'],
    ['tools/browser', 'Browser protection', 'The extension checks addresses and downloads with Aegis on this PC.'],
    ['tools/privacy', 'Privacy connection', 'Sends traffic of proxy-aware programs through the Tor network. It does not stop malware.'],
    ['tools/mail', 'Email scanning', 'Checks saved .eml messages, their attachments and links.'],
    ['tools/vault', 'Password vault', 'Logins are encrypted on this PC. A forgotten master password cannot be recovered.'],
    ['tools/breach', 'Breach check', 'Only the first five characters of a password hash leave this PC.'],
    ['tools/cleanup', 'Junk cleanup', 'Nothing is removed until you have seen the preview and confirmed.'],
    ['tools/drives', 'Drive health', 'Warnings reported by your drives, and free space.'],
    ['tools/vuln', 'Vulnerability check', 'Outdated applications and settings that make attacks easier.'],
    ['tools/quiet', 'Quiet and gaming mode', 'Delays background work while you play or present. Signature checks still run.'],
    ['tools/backup', 'Backup', 'Copies your chosen folders to another folder or drive and keeps earlier versions.']
  ];
  pages.forEach((p) => { A.titles[p[0]] = p[1]; A.HELP[p[0]] = [p[1], [p[2]]]; });
})();
