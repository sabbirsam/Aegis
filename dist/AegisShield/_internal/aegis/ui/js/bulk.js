/* Bulk actions: act on many detections or quarantined files at once (toasts, Detections page, Quarantine page).
   Each item still goes through its normal single-item endpoint, so every safety check stays the same. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, F } = A.U;
  const C = A.C;
  const enc = encodeURIComponent;
  const dirOf = (p) => String(p || '').replace(/[\\/][^\\/]*$/, '');
  const base = (p) => String(p || '').split(/[\\/]/).pop();

  /* Run fn over items one by one with a live progress toast; summary at the end. */
  async function run(items, verb, fn) {
    const key = 'bulk:' + Date.now();
    const failed = [];
    for (let i = 0; i < items.length; i++) {
      C.toast({ key, level: 'info', sticky: true, title: verb + '...', message: (i + 1) + ' of ' + items.length });
      try { await fn(items[i]); } catch (e) { failed.push({ item: items[i], error: (e && e.message) || String(e) }); }
    }
    const ok = items.length - failed.length;
    C.toast({ key, level: failed.length ? 'warn' : 'ok', title: verb + ': ' + ok + ' of ' + items.length + ' done',
      message: failed.length ? failed.slice(0, 3).map((f) => base(f.item.path || f.item.original_path) + ': ' + f.error).join('\n') + (failed.length > 3 ? '\n(and ' + (failed.length - 3) + ' more)' : '') : '' });
    if (A.refreshStatus) A.refreshStatus();
    if (A.redraw) A.redraw();
    return { ok, failed };
  }

  const fileList = (items, pathOf) => h('div', { class: 'dlg-facts mono', style: 'max-height:160px;overflow:auto;overflow-wrap:anywhere' },
    items.slice(0, 50).map((r) => h('div', {}, pathOf(r))), items.length > 50 ? h('div', { class: 'muted' }, '... and ' + (items.length - 50) + ' more') : null);

  /* How to exclude many items: exact files, their paths, or their folders. Returns 'hash' | 'path' | 'folder' | null. */
  async function excludeChoice(items, pathOf, title) {
    const dirs = [...new Set(items.map((r) => dirOf(pathOf(r))).filter(Boolean))];
    const radios = A.V && A.V.radios ? A.V.radios('Exclude', 'bex', [
      ['hash', 'These exact files', 'Matched by content (SHA-256). A changed file is checked again. Safest.'],
      ['path', 'These file paths', 'Anything saved at these paths is skipped, even if it changes.'],
      ['folder', dirs.length === 1 ? 'Their folder' : 'Their ' + dirs.length + ' folders', 'Everything inside is skipped: scans, real-time, behaviour protection and the ransomware guard. Good for your own project or build folders.']
    ], 'hash') : null;
    const v = await C.dialog({ title,
      body: [h('p', { class: 't2' }, 'Excluded items are not checked at all. Only exclude things you trust.'), fileList(items, pathOf), radios,
        h('details', {}, h('summary', {}, 'Folders that would be excluded'), h('div', { class: 'mono t2', style: 'overflow-wrap:anywhere' }, dirs.map((d) => h('div', {}, d))))],
      actions: [{ label: 'Cancel', value: null, autofocus: true }, { label: 'Exclude ' + items.length, kind: 'primary', value: (d) => d.querySelector('input[name=bex]:checked').value }] });
    return v ? { kind: v, dirs } : null;
  }

  async function addFolderExclusions(dirs) {
    for (const d of dirs) {
      try { await A.api.post('/exclusions', { kind: 'path', value: d }); } catch (e) { if (!/exists|already/i.test(e.message || '')) throw e; }
    }
  }

  A.bulk = {
    /* actions on open detections: quarantine | restrict | allow_once | exclude */
    async detections(items, action) {
      items = (items || []).filter((r) => r && r.id != null);
      if (!items.length) { C.toast({ level: 'info', title: 'Nothing selected' }); return false; }
      const n = items.length; const pathOf = (r) => r.path || '';
      if (action === 'quarantine') {
        if (!(await C.dialog({ title: 'Quarantine ' + n + ' file' + (n === 1 ? '' : 's') + '?', body: [h('p', { class: 't2' }, 'They are moved to quarantine, where nothing can run. You can restore them later.'), fileList(items, pathOf)],
          actions: [{ label: 'Cancel', value: false, autofocus: true }, { label: 'Quarantine all', kind: 'primary', value: true }] }))) return false;
        await run(items, 'Quarantining', (r) => A.api.post('/detections/' + enc(r.id) + '/quarantine'));
        return true;
      }
      if (action === 'allow_once') {
        if (!(await C.dialog({ title: 'Allow ' + n + ' file' + (n === 1 ? '' : 's') + ' once?', body: [h('p', { class: 't2' }, 'They may run until Aegis restarts. After that they are checked again.'), fileList(items, pathOf)],
          actions: [{ label: 'Cancel', value: false, autofocus: true }, { label: 'Allow all once', kind: 'primary', value: true }] }))) return false;
        await run(items, 'Allowing once', (r) => A.api.post('/detections/' + enc(r.id) + '/allow-once'));
        return true;
      }
      if (action === 'restrict') {
        const net = A.V.radios('Network', 'bnet', [['block', 'Block all network', 'Recommended.'], ['allow', 'Allow network']], 'block');
        const file = A.V.radios('Your files', 'bfile', [['low_integrity', 'Protect my files', 'They cannot write to your documents or most of your profile. Some programs stop working.'], ['normal', 'Normal']], 'low_integrity');
        const rule = await C.dialog({ title: 'Restrict ' + n + ' program' + (n === 1 ? '' : 's') + '?',
          body: [h('p', { class: 't2' }, 'They can still run, with these limits. Everything they do is logged under Restricted apps. Restricting reduces risk; it does not make a harmful program safe.'), fileList(items, pathOf), net, file],
          actions: [{ label: 'Cancel', value: null, autofocus: true }, { label: 'Restrict all', kind: 'primary', value: (d) => ({ network: d.querySelector('input[name=bnet]:checked').value, file_access: d.querySelector('input[name=bfile]:checked').value }) }] });
        if (!rule) return false;
        await run(items, 'Restricting', (r) => A.api.post('/detections/' + enc(r.id) + '/restrict', rule));
        return true;
      }
      if (action === 'exclude') {
        const c = await excludeChoice(items, pathOf, 'Exclude ' + n + ' detection' + (n === 1 ? '' : 's') + '?');
        if (!c) return false;
        if (c.kind === 'folder') {
          await addFolderExclusions(c.dirs);
          await run(items, 'Excluding', (r) => A.api.post('/detections/' + enc(r.id) + '/ignore'));
        } else {
          await run(items, 'Excluding', (r) => A.api.post('/detections/' + enc(r.id) + '/exclude', { kind: c.kind }));
        }
        return true;
      }
      return false;
    },

    /* actions on quarantined files: restore | restore_exclude | delete */
    async quarantine(items, action) {
      items = (items || []).filter((r) => r && r.id != null);
      if (!items.length) { C.toast({ level: 'info', title: 'Nothing selected' }); return false; }
      const n = items.length; const pathOf = (r) => r.original_path || r.path || '';
      const s = n === 1 ? '' : 's';
      if (action === 'delete') {
        if (!(await C.dialog({ title: 'Delete ' + n + ' file' + s + ' permanently?', body: [h('p', { class: 't2' }, 'The isolated copies are removed from this PC. This cannot be undone.'), fileList(items, pathOf)],
          actions: [{ label: 'Keep them', value: false, autofocus: true }, { label: 'Delete permanently', kind: 'danger', value: true }] }))) return false;
        await run(items, 'Deleting', (r) => A.api.post('/quarantine/' + enc(r.id) + '/delete', {}));
        return true;
      }
      if (action === 'restore') {
        if (!(await C.dialog({ title: 'Restore ' + n + ' file' + s + '?', body: [h('p', { class: 't2' }, 'They go back to their original locations and can run again. Real-time protection checks them again when they are written, so they may be flagged again. To stop that, use "Restore and exclude".'), fileList(items, pathOf)],
          actions: [{ label: 'Cancel', value: false, autofocus: true }, { label: 'Restore all', kind: 'primary', value: true }] }))) return false;
        await run(items, 'Restoring', (r) => A.api.post('/quarantine/' + enc(r.id) + '/restore', {}));
        return true;
      }
      if (action === 'restore_exclude') {
        const c = await excludeChoice(items, pathOf, 'Restore and exclude ' + n + ' file' + s + '?');
        if (!c) return false;
        if (c.kind === 'folder') await addFolderExclusions(c.dirs);
        await run(items, 'Restoring and excluding', async (r) => {
          if (c.kind === 'path') await A.api.post('/exclusions', { kind: 'path', value: pathOf(r) }).catch((e) => { if (!/exists|already/i.test(e.message || '')) throw e; });
          await A.api.post('/quarantine/' + enc(r.id) + '/restore', { exclude: c.kind === 'hash' });
        });
        return true;
      }
      return false;
    },

    /* all detections that still wait for a decision */
    async openDetections() {
      return (await A.api.list('/detections?status=open&limit=500')).filter((d) => (d.status || 'open') === 'open');
    },

    /* a selection checkbox column + header "select all" for C.table */
    selection(items, onChange) {
      const picked = new Set();
      const all = h('input', { type: 'checkbox', 'aria-label': 'Select all', onclick: (e) => e.stopPropagation(), onchange: () => {
        picked.clear(); if (all.checked) items.forEach((r) => picked.add(r));
        document.querySelectorAll('input[data-bulk-row]').forEach((cb) => { cb.checked = all.checked; });
        onChange(picked);
      } });
      const col = { h: all, cls: 'col-sel', render: (r) => h('input', { type: 'checkbox', 'data-bulk-row': '1', 'aria-label': 'Select ' + base(r.path || r.original_path),
        onclick: (e) => e.stopPropagation(), onchange: (e) => { if (e.target.checked) picked.add(r); else picked.delete(r); all.checked = picked.size === items.length; onChange(picked); } }) };
      return { col, picked };
    }
  };

  /* Toast summary: one sticky toast with "do it for all" buttons when 2 or more detections wait. */
  let groupTimer = null;
  A.bulk.refreshGroupToast = function () {
    clearTimeout(groupTimer);
    groupTimer = setTimeout(async () => {
      let open = [];
      try { open = await A.bulk.openDetections(); } catch (e) { return; }
      const host = document.getElementById('toasts');
      if (!host) return;
      const old = Array.from(host.querySelectorAll('[data-key="det:all"]'));
      if (open.length < 2) { old.forEach((el) => el.remove()); return; }
      const done = () => { document.querySelectorAll('[data-key^="det:"]').forEach((el) => el.remove()); A.bulk.refreshGroupToast(); };
      const act = (a) => async () => { const list = await A.bulk.openDetections(); if (await A.bulk.detections(list, a)) done(); return false; };
      C.toast({ key: 'det:all', level: 'warn', sticky: true, title: open.length + ' detections need a decision',
        message: 'Act on all of them at once, or review them one by one.',
        actions: [{ label: 'Quarantine all', kind: 'primary', run: act('quarantine') }, { label: 'Restrict all', run: act('restrict') },
          { label: 'Allow all once', run: act('allow_once') }, { label: 'Exclude all', run: act('exclude') },
          { label: 'Review', kind: 'quiet', run: () => { location.hash = '#/tools/threats'; return false; } }] });
      const el = host.querySelector('[data-key="det:all"]');
      if (el && host.firstChild !== el) host.prepend(el);  // the "for all" bar stays on top of the single toasts
    }, 400);
  };
  /* Clean up history: counts first (nothing changes), then removes only what the user ticks. */
  A.cleanupHistory = async function (preset) {
    const opts = [
      ['missing', 'Detections of files that no longer exist', 'The file was deleted or moved, so there is nothing left to decide. Most old test or download leftovers are here.'],
      ['resolved', 'Detections you already handled', 'Ignored, excluded, restored or allowed once. Only the history line is removed; your exclusions stay.'],
      ['quarantine_gone', 'Quarantined files whose original folder is gone', 'The quarantined copies are deleted for good. Use this for leftovers from deleted test or temporary folders.'],
      ['incidents', 'Finished incidents', 'Allowed, restored or removed incidents, and open ones whose program no longer exists. A program that is still contained is never touched.']];
    const flags = Object.assign({ missing: true, resolved: false, quarantine_gone: false, incidents: false }, preset || {});
    const all = { missing: true, resolved: true, quarantine_gone: true, incidents: true };
    let counts;
    try { counts = (await A.api.post('/maintenance/cleanup', Object.assign({}, all, { apply: false }))).counts; }
    catch (e) { C.errorToast(e); return false; }
    const n = { missing: counts.detections_missing, resolved: counts.detections_resolved, quarantine_gone: counts.quarantine, incidents: counts.incidents };
    const boxes = opts.map((o) => { const c = A.V.check(o[1] + ' (' + F.num(n[o[0]] || 0) + ')', flags[o[0]] && n[o[0]] > 0, o[2]); c.box.disabled = !n[o[0]]; c.key = o[0]; return c; });
    const total = Object.values(n).reduce((a, b) => a + (b || 0), 0);
    const ok = await C.dialog({
      title: 'Clean up history',
      body: total ? [h('p', {}, 'Choose what to remove. Nothing is removed until you click Clean up.'), h('div', { class: 'stack-sm' }, boxes)]
        : [h('p', {}, 'Nothing to clean up. Every record points to a file that still exists.')],
      actions: total ? [{ label: 'Cancel', value: null }, { label: 'Clean up', kind: 'primary', value: () => boxes.filter((b) => b.box.checked).map((b) => b.key) }] : [{ label: 'Close', value: null }]
    });
    if (!ok || !ok.length) return false;
    const body = { missing: false, resolved: false, quarantine_gone: false, incidents: false, apply: true };
    ok.forEach((k) => { body[k] = true; });
    try {
      const r = await A.api.post('/maintenance/cleanup', body);
      const c = r.counts || {};
      const removed = (c.detections_missing || 0) + (c.detections_resolved || 0) + (c.quarantine || 0) + (c.incidents || 0) - (c.quarantine_failed || 0);
      C.toast({ level: 'ok', title: 'History cleaned up', message: F.num(removed) + ' record' + (removed === 1 ? '' : 's') + ' removed.' });
      if (A.changed) A.changed(); A.bulk.refreshGroupToast();
      return true;
    } catch (e) { C.errorToast(e); return false; }
  };

  /* on start: if detections are already waiting, offer the "for all" bar once the shell is up */
  setTimeout(() => { if (A.api && !A.api.mock) A.bulk.refreshGroupToast(); }, 2500);
})();
