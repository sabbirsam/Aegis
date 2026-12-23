/* Shared components: toast, dialog, drawer, chips, switch, empty/error states, finding detail. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, $, clear, F } = A.U;
  const C = (A.C = {});

  /* ---------- Toast ---------- */
  /* opts: {level,title,message,path,action:{label,run}, actions:[{label,kind,run}], ai, key, sticky}
     An action's run() may return (or resolve to) false to keep the toast open. A toast with actions never
     auto-dismisses. Toasts with the same key replace each other in place. */
  C.toast = function (opts) {
    if (typeof opts === 'string') opts = { message: opts };
    const level = opts.level || 'info';
    const host = $('#toasts');
    const ico = { ok: 'shieldCheck', warn: 'warn', bad: 'warn', info: 'info' }[level] || 'info';
    const acts = opts.actions || (opts.action ? [opts.action] : []);
    const sticky = opts.sticky || !!opts.actions;
    const el = h('div', { class: 'toast ' + level, role: 'group', tabindex: '-1', 'aria-label': (opts.title || opts.message || 'Notification') + (opts.actions ? ', action needed' : ''), 'data-key': opts.key || null, 'data-sticky': sticky ? '1' : null },
      icon(ico, 24),
      h('div', { class: 't' }, opts.title || ''),
      h('button', { class: 'btn quiet icon sm x', type: 'button', 'aria-label': 'Dismiss notification', onclick: () => el.remove() }, icon('x', 14)),
      opts.message ? h('div', { class: 'm' }, opts.message) : null,
      opts.path ? h('div', { class: 'm mono', title: opts.path }, F.mid(opts.path, 52)) : null,
      opts.ai ? C.aiSummary(opts.ai, opts.message) : null,
      acts.length ? h('div', { class: 'a' + (opts.actions ? ' btns' : '') }, acts.map((a) => h('button', { class: opts.actions ? 'btn sm ' + (a.kind || '') : 'link', type: 'button', onclick: async (e) => {
        const b = e.currentTarget; b.disabled = true;
        try { if ((await a.run()) !== false) { el.remove(); if (opts.actions && A.changed) A.changed(); } } catch (x) { C.errorToast(x); }
        b.disabled = false;
      } }, a.label))) : null
    );
    if (!opts.title) el.querySelector('.t').remove();
    el.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.stopPropagation(); el.remove(); } });
    const old = opts.key ? Array.from(host.children).find((c) => c.dataset.key === opts.key) : null;
    if (old) {
      const had = old.contains(document.activeElement);
      old.replaceWith(el); if (had) el.focus();
    } else {
      /* only passing notices are trimmed; a pending decision is never pushed out */
      const passing = Array.from(host.children).filter((c) => !c.dataset.sticky);
      while (passing.length >= 3) passing.shift().remove();
      /* serious pending alerts stay at the bottom, where they are always in view */
      const bad = level !== 'bad' && Array.from(host.children).find((c) => c.dataset.sticky && c.classList.contains('bad'));
      if (bad) host.insertBefore(el, bad); else host.appendChild(el);
      host.scrollTop = host.scrollHeight;
    }
    if (!sticky) setTimeout(() => el.remove(), level === 'bad' ? 12000 : 8000);
    return el;
  };

  /* Advisory AI verdict block, used by toasts and the detection drawer. */
  C.aiSummary = function (ai, said) {
    const v = String(ai.verdict || ai.risk || 'unknown').toLowerCase();
    const tone = ({ malicious: 'bad', high: 'bad', critical: 'bad', suspicious: 'warn', medium: 'warn', clean: 'ok', low: 'ok' })[v] || 'neutral';
    const conf = typeof ai.confidence === 'number' ? Math.round(ai.confidence * 100) + '% confidence' : null;
    return h('div', { class: 'aibox' },
      h('div', { class: 'row' }, h('span', { class: 'chip ' + tone }, 'AI: ' + F.cap(v)), conf ? h('span', { class: 't2' }, conf) : null, ai.provider ? h('span', { class: 'muted' }, 'via ' + ai.provider) : null),
      (ai.summary || ai.purpose) && (ai.summary || ai.purpose) !== said ? h('div', {}, ai.summary || ai.purpose) : null);
  };

  /* ---------- Dialog ---------- */
  /* dialog({title, body, actions:[{label, value, kind, autofocus}], onOpen}) -> Promise<value|null> */
  C.dialog = function (o) {
    return new Promise((resolve) => {
      const dlg = h('dialog', { class: 'dlg ' + (o.cls || ''), 'aria-labelledby': 'dlg-title' });
      const foot = h('div', { class: 'dlg-foot' });
      let done = false;
      const finish = (v) => { if (done) return; done = true; dlg.close(); dlg.remove(); resolve(v); };
      (o.actions || []).forEach((a) => {
        const b = h('button', { class: 'btn ' + (a.kind || ''), type: 'button', autofocus: a.autofocus || null, onclick: () => {
          if (a.validate && !a.validate(dlg)) return;
          finish(typeof a.value === 'function' ? a.value(dlg) : a.value);
        } }, a.label);
        foot.appendChild(b);
      });
      dlg.append(h('div', { class: 'dlg-head', id: 'dlg-title' }, o.title), h('div', { class: 'dlg-body' }, o.body), foot);
      dlg.addEventListener('cancel', (e) => { e.preventDefault(); finish(null); });
      document.body.appendChild(dlg);
      dlg.showModal();
      if (o.onOpen) o.onOpen(dlg);
    });
  };
  C.confirm = function (o) {
    return C.dialog({
      title: o.title, body: [h('p', { class: 't2' }, o.message), o.facts || null],
      actions: [{ label: o.cancel || 'Cancel', value: false, autofocus: true }, { label: o.confirm, value: true, kind: o.danger ? 'danger' : 'primary' }]
    }).then((v) => v === true);
  };
  C.fileFacts = function (path, hash, extra) {
    return h('dl', { class: 'kv dlg-facts' },
      h('dt', {}, 'Path'), h('dd', { class: 'mono' }, path || '–'),
      h('dt', {}, 'SHA-256'), h('dd', { class: 'mono' }, hash || '–'),
      extra || null);
  };

  /* ---------- Chips and switch ---------- */
  C.verdictChip = function (v) {
    v = String(v || '').toUpperCase();
    const map = { MALICIOUS: ['bad', 'Malicious'], SUSPICIOUS: ['warn', 'Suspicious'], CLEAN: ['ok', 'Clean'], ERROR: ['neutral', 'Error'] };
    const m = map[v] || ['neutral', F.cap(v) || 'Unknown'];
    return h('span', { class: 'chip ' + m[0] }, m[1]);
  };
  C.statusChip = function (s) {
    const map = { open: ['warn', 'Needs review'], quarantined: ['info', 'Quarantined'], ignored: ['neutral', 'Ignored'], restored: ['neutral', 'Restored'], gone: ['neutral', 'File gone'], defender: ['info', 'Quarantined by Defender'], defender_allowed: ['neutral', 'Allowed in Defender'] };
    const m = map[s] || ['neutral', F.cap(s)];
    return h('span', { class: 'chip ' + m[0] }, m[1]);
  };
  C.switchEl = function (label, on, onChange) {
    const b = h('button', { class: 'switch', type: 'button', role: 'switch', 'aria-checked': String(!!on), 'aria-label': label });
    b.addEventListener('click', async () => {
      const next = b.getAttribute('aria-checked') !== 'true';
      b.disabled = true;
      try { const res = await onChange(next); b.setAttribute('aria-checked', String(res === undefined ? next : !!res)); }
      catch (e) { C.errorToast(e); }
      b.disabled = false;
    });
    b.set = (v) => b.setAttribute('aria-checked', String(!!v));
    return b;
  };

  /* ---------- Empty and error ---------- */
  C.empty = function (ico, title, text, action) {
    return h('div', { class: 'empty' }, icon(ico, 32), h('h3', {}, title), text ? h('p', {}, text) : null,
      action ? h('button', { class: 'btn', onclick: action.run }, action.label) : null);
  };
  C.errorMessage = function (e) {
    if (e && e.offline) return ['Backend not reachable', 'The Aegis Shield service is not answering. It may still be starting, or it has stopped. Nothing on this screen is current.'];
    if (e && e.status === 401) return ['Session token rejected', 'The window and the service no longer share a token. Close and reopen Aegis Shield.'];
    if (e && e.needsAdmin) return ['Needs administrator rights', 'This action changes Windows settings. Restart Aegis Shield as administrator and try again.'];
    return ['Something went wrong', (e && e.message) || 'The request failed.'];
  };
  C.errorBox = function (e, retry) {
    const [t, m] = C.errorMessage(e);
    return h('div', { class: 'errorbox', role: 'alert' }, h('h3', {}, t), h('p', {}, m),
      retry ? h('button', { class: 'btn', onclick: retry }, 'Try again') : null);
  };
  C.errorToast = function (e) {
    if (e && e.status === 501) return C.toast({ level: 'info', title: 'Available in the next update', message: 'This feature is not part of this version yet.' });
    if (e && e.unsupported) return C.toast({ level: 'warn', title: 'Not available', message: 'This build of the backend does not offer that action yet.' });
    const [t, m] = C.errorMessage(e);
    C.toast({ level: 'bad', title: t, message: m });
  };

  /* ---------- Page scaffolding ---------- */
  const HELP = {
    overview: ['Overview', ['This page shows whether this PC is protected. A red or amber banner means something needs you.', 'Each problem card has a link that fixes it. Tiles below open the protection features; SET UP marks a feature you have not configured yet.']],
    scan: ['Computer scan', ['Scan your computer checks every local disk. Advanced scans offers quick, custom, removable media, startup and no-exclusion scans.', 'Drop files or folders on the white box to scan them straight away. Dismiss hides a finished scan from this list; the log stays in Tools.']],
    update: ['Update', ['Detection rules and the AI model are signed. An update that fails verification is never applied.', 'Roll back returns to the previous rules if a new set causes trouble.']],
    tools: ['Tools', ['Extra tools that look at what is running and how this PC is configured. Nothing here changes settings without asking you first.']],
    setup: ['Setup', ['Each card groups related protection features. Green means every required feature is on, red means one is off.', 'Use the toggle to turn a feature off for 10 minutes, 1 hour, until restart, or permanently.']],
    help: ['Help and support', ['Version information, the bundled help, troubleshooting tips and a diagnostics file you can share with support. The diagnostics file contains logs only, never file contents.']],
    account: ['Account', ['A local profile only. There is no sign-in and nothing is sent anywhere.']]
  };
  A.HELP = HELP;
  C.help = function (key) {
    const d = HELP[key] || HELP[String(key).split('/')[0]] || ['Help', ['Use the left menu to move between sections.']];
    C.openDrawer(d[0], null, h('div', { class: 'stack-sm' }, d[1].map((t) => h('p', { class: 't2' }, t))));
  };
  /* pageHead(title, sub, actions, {back: ['Tools', '#/tools'], bare: bool}) */
  C.pageHead = function (title, sub, actions, o) {
    o = o || {};
    const key = A.currentRoute || 'overview';
    const help = h('button', { class: 'helpbtn right', type: 'button', 'aria-label': 'Help for this page', onclick: () => C.help(key) }, '?');
    if (!title) return h('div', { class: 'page-head bare' }, help);
    return h('div', { class: 'page-head' },
      o.back ? h('a', { class: 'back', href: o.back[1], 'aria-label': 'Back to ' + o.back[0] }, icon('chevL', 20)) : null,
      h('div', { class: 'grow' }, h('h1', {}, title), sub ? h('span', { class: 'sub' }, sub) : null),
      actions ? h('div', { class: 'page-actions' }, actions) : null, help);
  };
  C.nextPhase = function () {
    return h('div', { class: 'note', role: 'status' }, icon('info', 18), h('span', {}, 'Available in the next update'));
  };
  /* Load data then render into root; handles loading and error state.
     opt.empty: data to render when the endpoint answers 501 (next phase); a calm notice is shown above. */
  C.load = async function (root, fetcher, render, opt) {
    const holder = h('div', { class: 'loading', role: 'status' }, 'Loading');
    root.appendChild(holder);
    try {
      const data = await fetcher();
      if (!holder.isConnected) return;
      holder.remove(); render(data);
    } catch (e) {
      if (!holder.isConnected) return;
      if (e && e.status === 501 && opt && opt.empty !== undefined) {
        holder.replaceWith(C.nextPhase()); render(opt.empty); return;
      }
      if (e && e.unsupported) { holder.replaceWith(C.nextPhase()); return; }
      holder.replaceWith(C.errorBox(e, () => { clear(root); C.load(root, fetcher, render, opt); }));
    }
  };

  /* ---------- Table ---------- */
  /* cols: [{h, cls, render(row)}] */
  C.table = function (cols, rows, o) {
    o = o || {};
    const tbody = h('tbody');
    rows.forEach((r) => {
      const tr = h('tr', o.onRow ? { class: 'click', tabindex: '0' } : {});
      cols.forEach((c) => tr.appendChild(h('td', { class: c.cls || '' }, c.render(r))));
      if (o.onRow) {
        tr.addEventListener('click', (e) => { if (!e.target.closest('button, a, input')) o.onRow(r, tr); });
        tr.addEventListener('keydown', (e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target === tr) { e.preventDefault(); o.onRow(r, tr); } });
      }
      tbody.appendChild(tr);
    });
    return h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },
      o.caption ? h('caption', { class: 'sr' }, o.caption) : null,
      h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.cls || '', scope: 'col' }, c.h)))), tbody));
  };

  /* ---------- Drawer ---------- */
  let drawerState = null;
  C.closeDrawer = function () {
    if (!drawerState) return;
    const { scrim, panel, opener, onKey } = drawerState;
    document.removeEventListener('keydown', onKey);
    scrim.remove(); panel.remove(); drawerState = null; document.body.classList.remove('has-drawer');
    if (opener && opener.isConnected) opener.focus();
  };
  C.openDrawer = function (title, chip, body, foot) {
    C.closeDrawer();
    const host = $('#drawer-host');
    const opener = document.activeElement;
    const scrim = h('div', { class: 'drawer-scrim', onclick: C.closeDrawer });
    const closeBtn = h('button', { class: 'btn quiet icon', 'aria-label': 'Close details', onclick: C.closeDrawer }, icon('x'));
    const panel = h('aside', { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'drawer-title' },
      h('div', { class: 'drawer-head' }, h('div', { class: 'grow stack-sm' }, chip || null, h('h2', { id: 'drawer-title' }, title)), closeBtn),
      h('div', { class: 'drawer-body' }, body), foot ? h('div', { class: 'drawer-foot' }, foot) : null);
    const onKey = (e) => {
      if (e.key === 'Escape' && !document.querySelector('dialog[open]')) { C.closeDrawer(); return; }
      if (e.key === 'Tab') { // keep focus inside
        const f = Array.from(panel.querySelectorAll('button:not([disabled]), a[href], input, select, [tabindex="0"]'));
        if (!f.length) return;
        const first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    };
    document.addEventListener('keydown', onKey);
    host.append(scrim, panel); document.body.classList.add('has-drawer');
    drawerState = { scrim, panel, opener, onKey };
    closeBtn.focus();
    return panel;
  };

  /* ---------- Finding detail (layer breakdown) ---------- */
  const LAYER_NAMES = { signature: 'Signatures', signatures: 'Signatures', heuristic: 'Heuristics', heuristics: 'Heuristics', ml: 'ML model', allowlist: 'Allowlist', behavior: 'Behavior', archive: 'Inside the archive', yara: 'YARA rules', documents: 'Document analysis', hashstore: 'Hash list' };
  function layerFlagged(l) {
    if (!l || typeof l !== 'object') return false;
    if (l.hit === true || l.matched === true) return true;
    const v = String(l.verdict || '').toUpperCase();
    if (v === 'MALICIOUS' || v === 'SUSPICIOUS') return true;
    if (typeof l.probability === 'number') return l.probability >= 0.5;
    if (typeof l.score === 'number') return l.score >= 50;
    return false;
  }
  C.layerFlagged = layerFlagged;
  function explain(f) {
    const L = f.layers || {};
    const sig = L.signature || L.signatures;
    const v = String(f.verdict).toUpperCase();
    if (v === 'CLEAN') return 'No layer found a reason to flag this file.';
    if (layerFlagged(sig)) return 'A signature matched. A signature hit is enough to decide the verdict on its own.';
    const flagged = Object.keys(L).filter((k) => layerFlagged(L[k]));
    if (flagged.length >= 2) return 'Heuristics and the ML model agreed on this file. Agreement is required before anything above Suspicious is reported.';
    if (flagged.length === 1) return 'Only one layer flagged this file. A single layer is capped at Suspicious and never triggers an automatic action.';
    return 'The layers did not produce a clear reason. Review the details below.';
  }
  function layerCard(key, l) {
    const flagged = layerFlagged(l);
    let stat = 'No result';
    if (l && typeof l === 'object') {
      if (typeof l.hit === 'boolean') stat = l.hit ? 'Match' : 'No match';
      else if (typeof l.probability === 'number') stat = 'Probability ' + Math.round(l.probability * 100) + '%';
      else if (typeof l.score === 'number') stat = 'Score ' + l.score + ' of 100';
      else if (l.verdict) stat = F.cap(l.verdict);
    }
    const reasons = (l && (l.reasons || l.reason || l.details)) || [];
    const list = Array.isArray(reasons) ? reasons : [String(reasons)];
    return h('div', { class: 'layer' },
      h('div', { class: 'layer-head' }, h('h4', {}, LAYER_NAMES[key] || F.cap(key)), h('span', { class: 'right chip ' + (flagged ? 'warn' : 'neutral') }, flagged ? 'Flagged' : 'Not flagged')),
      h('div', { class: 'muted' }, stat),
      list.length ? h('ul', {}, list.map((r) => h('li', {}, typeof r === 'string' ? r : JSON.stringify(r)))) : h('div', { class: 'hint' }, 'No reasons recorded for this layer'));
  }
  C.layerBreakdown = function (f) {
    const L = f.layers || {};
    const order = ['signature', 'signatures', 'heuristic', 'heuristics', 'ml'];
    const keys = Object.keys(L).sort((a, b) => (order.indexOf(a) < 0 ? 9 : order.indexOf(a)) - (order.indexOf(b) < 0 ? 9 : order.indexOf(b)));
    const score = Math.max(0, Math.min(100, Number(f.score) || 0));
    const tone = String(f.verdict).toUpperCase() === 'MALICIOUS' ? 'bad' : String(f.verdict).toUpperCase() === 'SUSPICIOUS' ? 'warn' : 'ok';
    return h('div', { class: 'stack-sm' },
      h('div', { class: 'score' }, h('div', { class: 'stack-sm' }, h('div', { class: 't2' }, 'Combined score'), h('div', { class: 'meter ' + tone, role: 'img', 'aria-label': 'Score ' + score + ' of 100' }, h('i', { style: 'width:' + score + '%' }))), h('b', {}, score)),
      h('p', { class: 'note' }, icon('info'), explain(f)),
      h('h3', { class: 'section-title' }, 'Why it was flagged'),
      keys.length ? keys.map((k) => layerCard(k, L[k])) : h('p', { class: 'muted' }, 'This record has no per-layer detail.'),
      (f.reasons && f.reasons.length) ? h('div', {}, h('div', { class: 't2', style: 'margin-bottom:4px' }, 'Verdict reasons'), h('ul', { class: 't2', style: 'margin:0;padding-left:20px' }, f.reasons.map((r) => h('li', {}, r)))) : null);
  };

  /* Exclusion dialog: path, hash or extension */
  C.addExclusionDialog = async function (f) {
    const path = f.path || ''; const ext = (path.match(/\.[A-Za-z0-9]+$/) || [''])[0];
    const dir = path.replace(/[\\/][^\\/]*$/, '');
    const opts = [['path', 'This file path', path], ['hash', 'This exact file (SHA-256)', f.sha256]];
    if (dir && dir !== path) opts.push(['folder', 'This whole folder (for example your project or build folder)', dir]);
    if (ext) opts.push(['extension', 'All ' + ext + ' files', ext]);
    const val = await C.dialog({
      title: 'Add exclusion',
      body: [h('p', { class: 't2' }, 'Excluded items are skipped by every scan and by all protection. Add exclusions only for files you trust. To exclude a whole drive, use Setup, Advanced setup, Exclusions.'),
        h('div', { class: 'stack-sm' }, opts.map((o, i) => h('label', { class: 'check' }, h('input', { type: 'radio', name: 'exk', value: o[0], checked: i === 0 }), h('span', {}, o[1], h('div', { class: 'mono muted' }, F.mid(o[2], 60))))))],
      actions: [{ label: 'Cancel', value: null, autofocus: true }, { label: 'Add exclusion', kind: 'primary', value: (d) => d.querySelector('input[name=exk]:checked').value }]
    });
    if (!val) return null;
    const o = opts.find((x) => x[0] === val);
    await A.api.post('/exclusions', { kind: o[0] === 'folder' ? 'path' : o[0], value: o[2] });
    C.toast({ level: 'ok', title: 'Exclusion added', message: o[1] });
    return o;
  };

  /* Show a file in Windows Explorer; when it is gone, its folder (or the nearest folder that still exists). */
  C.reveal = async function (path) {
    try {
      const r = await A.api.post('/files/reveal', { path });
      if (!r.selected) C.toast({ level: 'info', title: r.exact ? 'Folder opened' : 'The file no longer exists', message: r.exact ? '' : 'Opened the nearest folder that still exists: ' + r.opened });
    } catch (e) { C.errorToast(e); }
  };

  /* Drawer for one finding. ctx.onChange called after an action. */
  C.openFinding = function (f, onChange) {
    const status = f.status || 'open';
    const act = async (fn, okMsg) => {
      try { await fn(); C.toast({ level: 'ok', title: okMsg }); C.closeDrawer(); onChange && onChange(); }
      catch (e) { C.errorToast(e); }
    };
    const body = h('div', { class: 'stack' },
      h('dl', { class: 'kv' },
        h('dt', {}, 'Path'), h('dd', {}, h('div', { class: 'mono' }, f.path), f.path ? h('button', { class: 'btn sm', type: 'button', style: 'margin-top:6px', onclick: () => C.reveal(f.path) }, icon('folder', 14), 'Open in Explorer') : null),
        h('dt', {}, 'SHA-256'), h('dd', {}, h('span', { class: 'hash' }, f.sha256 || '–'), ' ', f.sha256 ? h('button', { class: 'btn quiet sm icon', 'aria-label': 'Copy SHA-256', onclick: () => { navigator.clipboard && navigator.clipboard.writeText(f.sha256).then(() => C.toast({ title: 'Hash copied' })).catch(() => {}); } }, icon('copy', 14)) : null),
        h('dt', {}, 'Threat'), h('dd', {}, f.threat_name || '–', f.category ? h('span', { class: 'muted' }, ' · ' + f.category) : null),
        h('dt', {}, 'Detected'), h('dd', {}, F.date(f.timestamp)),
        h('dt', {}, 'Status'), h('dd', {}, C.statusChip(status))),
      f.ai ? h('div', {}, h('h3', { class: 'section-title' }, 'AI second opinion'), C.aiSummary(f.ai)) : null,
      C.aiActions ? C.aiActions(f) : null,
      C.layerBreakdown(f));
    const foot = [];
    const fid = encodeURIComponent(f.id);
    if (status === 'open' || status === 'ignored') {
      foot.push(h('button', { class: 'btn primary', onclick: () => act(() => A.api.post('/detections/' + fid + '/quarantine'), 'Moved to quarantine') }, icon('quarantine'), 'Quarantine'));
    }
    if (status === 'quarantined') {
      foot.push(h('a', { class: 'btn', href: '#/tools/quarantine', onclick: () => C.closeDrawer() }, icon('quarantine'), 'Open in quarantine'));
    }
    if (status === 'open') {
      foot.push(h('button', { class: 'btn', onclick: () => act(() => A.api.post('/detections/' + fid + '/ignore'), 'Ignored this time. It will be flagged again if it changes') }, 'Ignore once'));
    }
    if (status !== 'restored' && C.restrictDetection) foot.push(h('button', { class: 'btn', onclick: async () => { try { if (await C.restrictDetection(f.id, f.path)) { C.closeDrawer(); onChange && onChange(); } } catch (e) { C.errorToast(e); } } }, status === 'quarantined' ? 'Restore and restrict' : 'Restrict'));
    foot.push(h('button', { class: 'btn', onclick: async () => { try { const r = await C.addExclusionDialog(f); if (r) { C.closeDrawer(); onChange && onChange(); } } catch (e) { C.errorToast(e); } } }, 'Add exclusion'));
    C.openDrawer(f.threat_name || F.mid(f.path, 40), C.verdictChip(f.verdict), body, foot);
  };

  /* Icon + link title + description. href or onclick. */
  C.linkItem = function (ico, title, desc, target, o) {
    o = o || {};
    const body = [icon(ico, 40), h('div', {}, h('div', { class: 'lt' }, title, o.ext ? icon('ext', 14) : null), desc ? h('div', { class: 'ld' }, desc) : null)];
    if (typeof target === 'string') return h('a', { class: 'litem', href: target }, body);
    return h('button', { class: 'litem', type: 'button', onclick: target }, body);
  };
  C.logTabs = function (cur) {
    return h('nav', { class: 'seg', 'aria-label': 'Log views', style: 'margin-bottom:16px' },
      [['tools/logs', 'Events', '#/tools/logs'], ['tools/threats', 'Detections', '#/tools/threats'], ['tools/reports', 'Scan reports', '#/tools/reports']]
        .map((t) => h('a', { href: t[2], 'aria-current': cur === t[0] ? 'page' : null }, t[1])));
  };

  /* Normalise things the backend might send in slightly different shapes. */
  C.norm = {
    verdict: (v) => String(v || '').toUpperCase(),
    state(s) {
      s = String(s || '').toLowerCase();
      return ({ green: 'protected', ok: 'protected', protected: 'protected', amber: 'attention', yellow: 'attention', orange: 'attention', warning: 'attention', attention: 'attention', red: 'threat', critical: 'threat', threat: 'threat', alert: 'threat' })[s] || 'attention';
    },
    cause(c) { return typeof c === 'string' ? { text: c } : c; },
    mod(v) { return typeof v === 'boolean' ? v : !!(v && (v.enabled !== undefined ? v.enabled : v.on)); }
  };
})();
