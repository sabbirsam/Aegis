/* Tools: password vault, breach check, junk cleanup, drive health, vulnerability check, quiet mode, backup.
   Shapes match docs/EXTRAS.md. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, clear, F } = A.U;
  const C = A.C;
  const V = A.V;
  const enter = (el, fn) => el.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); fn().catch(C.errorToast); } });
  const pw = (attrs) => V.input(Object.assign({ type: 'password', autocomplete: 'new-password' }, attrs || {}));
  const q = encodeURIComponent;
  const MINLEN = 10;
  const TONE = { ok: 'ok', warning: 'warn', critical: 'bad', risk: 'bad', unknown: 'neutral' };

  /* ---------- Vault ---------- */
  A.views['tools/vault'] = function (root) {
    let timer = null;
    const reload = V.page(root, 'Password vault', V.back.back, async () => {
      const s = await A.api.get('/vault/status');
      return { s, entries: s.unlocked ? V.rows(await A.api.get('/vault/entries')) : [] };
    }, (host, { s, entries }, again) => {
      clearTimeout(timer);
      const minLen = s.min_password_length || MINLEN;
      if (!s.unlocked) {
        const m = pw(); const rep = s.exists ? null : pw();
        const wait = s.retry_after_s > 0;
        const go = async () => {
          if (!m.value) { m.focus(); return; }
          if (rep && (rep.value !== m.value || m.value.length < minLen)) { C.toast({ level: 'warn', title: 'Check the password', message: 'Use at least ' + minLen + ' characters and type it the same twice.' }); return; }
          try { await A.api.post(s.exists ? '/vault/unlock' : '/vault/create', { password: m.value }); } catch (e) { m.value = ''; if (rep) rep.value = ''; again(); throw e; }
          m.value = ''; if (rep) rep.value = ''; again();
        };
        enter(m, go); if (rep) enter(rep, go);
        if (wait) timer = setTimeout(again, Math.min(s.retry_after_s, 30) * 1000 + 300);
        host.append(V.card(s.exists ? 'Vault is locked' : 'Create your vault', [
          wait ? V.note('Too many wrong passwords. Try again in ' + F.dur(s.retry_after_s) + '.', true) : null,
          h('div', { class: 'stack-sm', style: 'max-width:360px' }, V.field('Master password', m, s.exists ? null : 'At least ' + minLen + ' characters.'), rep ? V.field('Repeat master password', rep) : null, h('div', {}, V.button(s.exists ? 'Unlock' : 'Create vault', go, 'primary', 'lock'))),
          h('p', { class: 'hint' }, 'Your logins are protected by the master password and tied to this Windows account. They open only here, for this account. The master password is never stored and cannot be recovered. If you reinstall Windows or delete this account, the vault is lost.')]));
        return;
      }
      const add = async () => {
        const site = V.input({ placeholder: 'example.com' }), user = V.input(), pass = pw({ class: 'input mono' }), notes = V.input();
        const gen = V.button('Generate', async () => { pass.value = (await A.api.post('/vault/generate', { length: 20, symbols: true })).password; pass.type = 'text'; }, 'sm');
        const b = await C.dialog({ title: 'Add login', body: [V.field('Site', site), V.field('User name', user), V.field('Password', pass), h('div', {}, gen), V.field('Notes', notes)],
          actions: [{ label: 'Cancel', value: null }, { label: 'Save', kind: 'primary', validate: () => { if (!site.value.trim()) { site.focus(); return false; } return true; }, value: () => ({ site: site.value.trim(), username: user.value.trim(), password: pass.value, notes: notes.value.trim() }) }], onOpen: () => site.focus() });
        pass.value = '';
        if (b) { await A.api.post('/vault/entries', b); again(); }
      };
      const view = async (e) => {
        const d = await A.api.get('/vault/entries/' + q(e.id));
        const field = (v, secret) => V.input({ class: 'input mono', readonly: true, value: v || '', type: secret ? 'password' : 'text' });
        const p = field(d.password, true);
        const show = V.button('Show', async (b) => { const on = p.type === 'password'; p.type = on ? 'text' : 'password'; b.lastChild.textContent = on ? 'Hide' : 'Show'; }, 'sm');
        await C.dialog({ title: d.site, body: [V.field('User name', field(d.username)), V.field('Password', p), h('div', {}, show), d.notes ? V.field('Notes', field(d.notes)) : null], actions: [{ label: 'Close', kind: 'primary', value: true }] });
        p.value = '';
      };
      const copy = async (e) => { const r = await A.api.post('/vault/entries/' + q(e.id) + '/copy', { field: 'password' }); C.toast({ level: 'ok', title: 'Password copied', message: 'The clipboard clears in ' + (r.clears_in_s || 30) + ' seconds.' }); };
      const remove = async (e) => { if (!(await C.confirm({ title: 'Delete this login?', message: e.site + ' is removed from the vault. This cannot be undone.', confirm: 'Delete login', danger: true }))) return; await A.api.del('/vault/entries/' + q(e.id) + '?confirm=true'); again(); };
      const out = V.input({ class: 'input mono', readonly: true, 'aria-label': 'Generated password', placeholder: 'No password generated yet' });
      const len = V.input({ type: 'number', min: 8, max: 128, value: 20, style: 'width:96px' });
      const lock = V.input({ type: 'number', min: 1, max: 120, value: s.auto_lock_minutes || 10, style: 'width:96px' });
      const clip = V.input({ type: 'number', min: 5, max: 300, value: s.clipboard_clear_s || 30, style: 'width:96px' });
      const changePw = async () => {
        const o = pw(), n = pw(), n2 = pw();
        const b = await C.dialog({ title: 'Change master password', body: [V.field('Current password', o), V.field('New password', n, 'At least ' + minLen + ' characters.'), V.field('Repeat new password', n2)],
          actions: [{ label: 'Cancel', value: null }, { label: 'Change password', kind: 'primary', validate: () => { if (!o.value) { o.focus(); return false; } if (n.value.length < minLen || n.value !== n2.value) { n.focus(); C.toast({ level: 'warn', title: 'Check the new password', message: 'Use at least ' + minLen + ' characters and type it the same twice.' }); return false; } return true; }, value: () => ({ old_password: o.value, new_password: n.value }) }], onOpen: () => o.focus() });
        o.value = n.value = n2.value = '';
        if (b) { await A.api.post('/vault/change-password', b); C.toast({ level: 'ok', title: 'Master password changed' }); again(); }
      };
      host.append(
        V.card('Logins', entries.length ? C.table([
          { h: 'Site', render: (e) => h('div', { class: 'cell-main' }, e.site) }, { h: 'User name', render: (e) => e.username || '' }, { h: 'Notes', render: (e) => e.has_notes ? 'Yes' : '' }, { h: 'Changed', render: (e) => F.date(e.updated) },
          { h: '', cls: 'r', render: (e) => h('div', { class: 'acts' }, V.button('View', () => view(e), 'sm'), V.button('Copy password', () => copy(e), 'sm'), V.button('Delete', () => remove(e), 'sm')) }
        ], entries, { caption: 'Saved logins' }) : h('p', { class: 'hint' }, 'No logins saved yet.'),
          [V.button('Lock', async () => { await A.api.post('/vault/lock'); again(); }, '', 'lock'), V.button('Add login', add, 'primary', 'plus')],
          'Protected by your master password and tied to this Windows account. Locks after ' + (s.auto_lock_minutes || 10) + ' minutes.'),
        V.card('Password generator', [V.field('Length', len), out, h('div', { class: 'row' },
          V.button('Generate', async () => { out.value = (await A.api.post('/vault/generate', { length: Math.max(8, Math.min(128, +len.value || 20)), symbols: true })).password; }, 'primary'),
          V.button('Copy', async () => { if (!out.value) return; await navigator.clipboard.writeText(out.value); C.toast({ level: 'ok', title: 'Copied', message: 'Clear your clipboard after pasting.' }); }, '', 'copy'))]),
        V.card('Vault settings', [h('div', { class: 'formgrid' }, V.field('Lock after (minutes)', lock), V.field('Clear copied password after (seconds)', clip)),
          h('div', { class: 'row wrap' }, V.button('Save settings', async () => { await A.api.put('/vault/settings', { auto_lock_minutes: +lock.value, clipboard_clear_s: +clip.value }); C.toast({ level: 'ok', title: 'Vault settings saved' }); again(); }), V.button('Change master password', changePw))]));
    });
    return () => clearTimeout(timer);
  };

  /* ---------- Breach check ---------- */
  A.views['tools/breach'] = function (root) {
    let vaultRes = null;
    V.page(root, 'Breach check', V.back.back, () => A.api.get('/breach/status'), (host, s, reload) => {
      const p = pw(); const out = h('div', { 'aria-live': 'polite' });
      const check = async () => { if (!p.value) { p.focus(); return; } const r = await A.api.post('/breach/password', { password: p.value }); p.value = ''; clear(out); out.append(V.note(r.breached ? 'Found ' + F.num(r.count) + ' times in data leaks. Do not use this password.' : (r.advice || 'Not found in the known leaks. That does not prove it is strong.'), r.breached)); };
      enter(p, check);
      const mail = V.input({ type: 'email', placeholder: 'you@example.com' }); const key = pw({ placeholder: s.has_key ? 'A key is saved (' + (s.key_masked || '') + ')' : 'Your HIBP API key' }); const mout = h('div', { 'aria-live': 'polite' });
      const last = s.last_vault_check;
      host.append(
        V.card('Check a password', [h('div', { style: 'max-width:360px' }, V.field('Password', p)), h('div', {}, V.button('Check', check, 'primary')), out, h('p', { class: 'hint' }, 'Only the first 5 characters of its SHA-1 hash are sent to Have I Been Pwned.')]),
        V.card('Check vault passwords', [h('div', {}, V.button('Check all saved passwords', async () => { vaultRes = await A.api.post('/breach/vault'); reload(); })),
          vaultRes ? (vaultRes.results || []).length
            ? [V.note(F.num(vaultRes.breached) + ' of ' + F.num(vaultRes.checked) + ' saved passwords were found in leaks. Change them.', true),
              C.table([{ h: 'Site', render: (r) => r.site }, { h: 'User name', render: (r) => r.username || '' }, { h: 'Result', render: (r) => V.chip('bad', 'Seen ' + F.num(r.count) + ' times') }], vaultRes.results, { caption: 'Vault breach results' })]
            : V.note('None of the ' + F.num(vaultRes.checked) + ' saved passwords were found in known leaks.')
            : h('p', { class: 'hint' }, last ? 'Last check ' + F.date(last.ts) + ': ' + F.num(last.breached) + ' of ' + F.num(last.checked) + ' found in leaks. The vault must be unlocked to check again.' : 'The vault must be unlocked.')]),
        V.card('Check an email address (optional)', [
          h('p', { class: 't2' }, 'Needs your own Have I Been Pwned API key. The address is sent to haveibeenpwned.com.'),
          h('div', { class: 'formgrid' }, V.field('API key', key), V.field('Email address', mail)),
          h('div', { class: 'row wrap' }, V.button('Save key', async () => { await A.api.put('/breach/settings', { hibp_api_key: key.value.trim() }); key.value = ''; reload(); }),
            s.has_key ? V.button('Remove key', async () => { await A.api.put('/breach/settings', { hibp_api_key: '' }); reload(); }) : null,
            V.button('Check address', async () => { if (!mail.value) { mail.focus(); return; } const r = await A.api.post('/breach/email', { email: mail.value.trim() }); clear(mout); mout.append((r.breaches || []).length ? h('ul', { class: 'plain' }, r.breaches.map((b) => h('li', {}, b.name + ' (' + b.date + '): ' + (b.data || []).join(', ')))) : V.note('No known breaches for this address.')); }, 'primary')), mout]));
    });
  };

  /* ---------- Junk cleanup ---------- */
  A.views['tools/cleanup'] = function (root) {
    let result = null;
    V.page(root, 'Junk cleanup', V.back.back, () => A.api.get('/cleanup/preview'), (host, d, reload) => {
      const cats = d.categories || [];
      const reason = (c) => c.blocked_reason === 'browser_open' ? 'Close the browser first' : c.blocked_reason === 'needs_admin' || c.requires_admin ? 'Needs administrator rights' : '';
      const boxes = cats.map((c) => {
        const ok = c.deletable && !c.blocked_reason;
        const hint = [reason(c), c.permanent ? 'Deleted for good' : '', c.truncated ? 'Size is a minimum' : '', F.num(c.file_count) + ' files'].filter(Boolean).join('. ');
        const b = V.check(c.label + ' (' + F.bytes(c.size_bytes) + ')', ok && c.size_bytes > 0, hint);
        if (!ok) b.box.disabled = true;
        b.box.value = c.id; return b;
      });
      const run = async () => {
        const ids = boxes.filter((b) => b.box.checked && !b.box.disabled).map((b) => b.box.value);
        if (!ids.length) { C.toast({ level: 'warn', title: 'Nothing selected' }); return; }
        const size = cats.filter((i) => ids.includes(i.id)).reduce((a, i) => a + i.size_bytes, 0);
        if (!(await C.confirm({ title: 'Delete about ' + F.bytes(size) + ' of junk?', message: 'The selected files are permanently deleted and cannot be restored. Files in use are skipped.', confirm: 'Delete files', danger: true }))) return;
        result = await A.api.post('/cleanup/run', { preview_id: d.preview_id, categories: ids, confirm: true }); reload();
      };
      const shown = result; result = null;
      host.append(shown ? V.note('Freed ' + F.bytes(shown.freed_bytes) + ' (' + F.num(shown.deleted) + ' files deleted' + (shown.skipped ? ', ' + F.num(shown.skipped) + ' skipped' : '') + ').') : '',
        V.card('Preview', [h('p', { class: 't2' }, 'Total found: ' + F.bytes(d.total_bytes)), boxes.length ? boxes : h('p', { class: 'hint' }, 'Nothing to clean.'),
          h('div', { class: 'row' }, V.button('Refresh preview', async () => { reload(); }), V.button('Clean selected', run, 'primary', 'trash'))]),
        V.note('Close your browsers before cleaning their caches. Passwords, cookies and history are not touched. Files newer than a day are left alone.'));
    });
  };

  /* ---------- Drive health ---------- */
  const LABEL = { ok: 'Healthy', warning: 'Warning', critical: 'Failing', unknown: 'Unknown' };
  A.views['tools/drives'] = function (root) {
    V.page(root, 'Drive health', V.back.back, () => A.api.get('/health/drives'), (host, d) => {
      if (d.failure_predicted) host.append(V.note('A drive predicts a failure. Back up your files now.', true));
      (d.notes || []).forEach((n) => host.append(V.note(n)));
      (d.disks || []).forEach((dr) => {
        host.append(V.card(dr.name, [
          h('div', { class: 'row wrap' }, V.chip(TONE[dr.status] || 'neutral', LABEL[dr.status] || F.cap(dr.status)), h('span', { class: 't2' }, [dr.media_type, F.bytes(dr.size_bytes), dr.operational_status].filter(Boolean).join(', '))),
          dr.advice ? h('p', { class: 't2' }, dr.advice) : null]));
      });
      if ((d.volumes || []).length) host.append(V.card('Free space', d.volumes.map((v) => { const used = Math.round(100 - (v.free_pct != null ? v.free_pct : v.free_bytes / v.total_bytes * 100)); return h('div', { class: 'stack-sm' }, h('div', { class: 't2' }, v.mount + ' ' + F.bytes(v.free_bytes) + ' free of ' + F.bytes(v.total_bytes) + (v.fstype ? ' (' + v.fstype + ')' : '')), h('div', { class: 'meter ' + (v.status === 'ok' ? '' : 'bad'), role: 'img', 'aria-label': used + ' percent used' }, h('i', { style: 'width:' + used + '%' }))); }), null, 'Checked ' + F.ago(d.checked_at)));
      if (!(d.disks || []).length && !(d.volumes || []).length) host.append(C.empty('info', 'No drive information', 'Windows did not report any drives.'));
    });
  };

  /* ---------- Vulnerability check ---------- */
  A.views['tools/vuln'] = function (root) {
    V.page(root, 'Vulnerability check', V.back.back, async () => (await A.api.get('/vuln/status')).result, (host, r, reload) => {
      const scan = V.button(r ? 'Check again' : 'Check now', async (b) => { b.lastChild.textContent = 'Checking, this can take a minute'; await A.api.post('/vuln/scan'); reload(); }, 'primary right', 'search');
      if (!r) { host.append(h('div', { class: 'row wrap' }, h('span', { class: 't2' }, 'Last check: never'), scan), C.empty('info', 'No check yet', 'Aegis reads your settings and installed apps. It changes nothing.')); return; }
      const w = r.windows || {}; const apps = r.apps || {};
      host.append(
        h('div', { class: 'row wrap' }, h('span', { class: 't2' }, 'Last check: ' + F.date(r.checked_at) + (r.summary ? ' - ' + F.num(r.summary.issues) + ' issues, ' + F.num(r.summary.outdated_apps) + ' outdated apps' : '')), scan),
        V.card('Windows settings', (r.checks || []).map((x) => h('div', { class: 'layer' }, h('div', { class: 'row wrap' }, h('h4', {}, x.title), V.chip(TONE[x.status] || 'neutral', x.status === 'ok' ? 'OK' : x.status === 'risk' ? 'Risk' : x.status === 'warning' ? 'Warning' : 'Unknown')), h('div', { class: 't2' }, x.detail), x.status !== 'ok' && x.recommendation ? h('div', { class: 'hint' }, x.recommendation) : null))),
        V.card('Applications with updates', apps.available === false ? h('p', { class: 'hint' }, apps.message || 'The app list is not available on this PC.') : (apps.items || []).length ? C.table([{ h: 'Application', render: (a) => a.name }, { h: 'Installed', render: (a) => a.current }, { h: 'Available', render: (a) => a.available }, { h: 'Update with', cls: 'wrapcell', render: (a) => a.update_command ? h('code', {}, a.update_command) : '' }], apps.items, { caption: 'Outdated applications' }) : h('p', { class: 'hint' }, apps.message || 'No outdated applications were reported.'), null, 'Reported by winget. Aegis never accepts license agreements for you.'),
        V.card('Windows', h('dl', { class: 'kv' }, h('dt', {}, 'Product'), h('dd', {}, w.product || '–'), h('dt', {}, 'Build'), h('dd', {}, w.build || '–'), h('dt', {}, 'Pending updates'), h('dd', {}, w.pending_updates != null ? String(w.pending_updates) : 'Unknown'), h('dt', {}, 'Restart needed'), h('dd', {}, w.reboot_required ? 'Yes' : 'No'))));
    });
  };

  /* ---------- Quiet mode ---------- */
  const REASON = { manual: 'Turned on by you', fullscreen: 'A full-screen app is running', high_cpu: 'The processor is busy' };
  A.views['tools/quiet'] = function (root) {
    let timer = null;
    V.page(root, 'Quiet and gaming mode', V.back.back, () => A.api.get('/performance/status'), (host, s, again) => {
      clearTimeout(timer);
      if (s.manual_remaining_s) timer = setTimeout(again, 30000);
      const cfg = s.settings || {};
      const sw = (key, name, desc) => V.setting(name, desc, C.switchEl(name, cfg[key], async (v) => { await A.api.put('/performance/settings', { [key]: v }); cfg[key] = v; return v; }));
      const mins = V.select([['', 'Until I turn it off'], ['30', '30 minutes'], ['60', '1 hour'], ['180', '3 hours']], '', { 'aria-label': 'How long' });
      const setq = async (enabled, minutes) => { await A.api.post('/performance/quiet', { enabled, minutes }); again(); };
      const forced = s.manual !== null && s.manual !== undefined;
      host.append(
        h('section', { class: 'card edge ' + (s.quiet ? 'warn' : 'ok') }, h('div', { class: 'card-body stack-sm' },
          h('h2', { style: 'font:400 20px var(--font)' }, s.quiet ? 'Quiet mode is on' : 'Normal mode'),
          h('p', { class: 't2' }, s.quiet ? (s.reasons || []).map((r) => REASON[r] || r).join(', ') + '. ' + F.num(s.deferred || 0) + ' checks waiting.' + (s.manual_remaining_s ? ' Ends in ' + F.dur(s.manual_remaining_s) + '.' : '') : 'Background work runs as usual.' + (s.manual === false ? ' Quiet mode is forced off.' : '')),
          h('div', { class: 'row wrap' }, s.manual === true ? null : mins,
            s.manual === true ? null : V.button('Turn on quiet mode', () => setq(true, mins.value ? +mins.value : undefined), 'primary'),
            forced ? V.button('Back to automatic', () => setq(null)) : V.button('Keep it off', () => setq(false))))),
        V.card('Automatic behaviour', [sw('fullscreen_detect', 'Full-screen apps', 'Games, videos and presentations.'), sw('cpu_detect', 'High processor use', 'For example while compiling.'), sw('lower_priority', 'Lower Aegis priority', 'Aegis runs at below-normal priority while quiet.'),
          V.setting('Automatic mode', 'Turn off to never switch on quiet mode by itself.', C.switchEl('Automatic mode', cfg.mode !== 'off', async (v) => { await A.api.put('/performance/settings', { mode: v ? 'auto' : 'off' }); cfg.mode = v ? 'auto' : 'off'; return v; })),
          h('p', { class: 'hint' }, 'Signature checks keep running in quiet mode.')]));
    });
    return () => clearTimeout(timer);
  };

  /* ---------- Backup ---------- */
  A.views['tools/backup'] = function (root) {
    let timer = null, alive = true;
    const reload = V.page(root, 'Backup', V.back.back, async () => ({ s: await A.api.get('/backup/status'), files: await A.api.get('/backup/files?limit=100').catch(() => ({ total: 0, items: [] })) }), (host, { s, files }) => {
      clearTimeout(timer);
      const cfg = s.settings || {}, pr = s.progress || {}, last = s.last;
      if (pr.running && alive) timer = setTimeout(reload, 1500);
      const dest = V.input({ class: 'input mono', value: cfg.destination || '', placeholder: 'E:\\' });
      const src = V.textarea(cfg.sources, { placeholder: 'C:\\Users\\You\\Documents' });
      const keep = V.input({ type: 'number', min: 1, max: 100, value: cfg.max_versions || 10, style: 'width:96px' });
      const fmb = V.input({ type: 'number', min: 1, value: cfg.max_file_mb || 200, style: 'width:120px' });
      const tmb = V.input({ type: 'number', min: 1, value: cfg.max_total_mb || 5120, style: 'width:120px' });
      const save = () => A.api.put('/backup/settings', { destination: dest.value.trim(), sources: V.lines(src), max_versions: +keep.value || 10, max_file_mb: +fmb.value || 200, max_total_mb: +tmb.value || 5120 });
      const restore = async (f) => {
        const d = await A.api.get('/backup/files/' + q(f.id));
        const ver = V.select(d.versions.map((v) => [v.version, F.date(v.ts) + ' (' + F.bytes(v.size_bytes) + ')']), d.versions[0] && d.versions[0].version, { 'aria-label': 'Version' });
        const folder = V.input({ class: 'input mono', placeholder: 'Leave empty for the original folder' });
        const over = V.check('Replace the file if it exists', false, 'The current file is saved as a new version first. Otherwise the copy gets a new name.');
        const b = await C.dialog({ title: 'Restore ' + f.path.split(/[\\/]/).pop(), body: [V.field('Version', ver), V.field('Restore into folder', folder, 'Needed when the original folder is not one of your backup folders.'), over],
          actions: [{ label: 'Cancel', value: null }, { label: 'Restore', kind: 'primary', value: () => ({ id: f.id, version: ver.value, target_dir: folder.value.trim() || undefined, overwrite: over.box.checked, confirm: over.box.checked }) }] });
        if (!b) return;
        const r = await A.api.post('/backup/restore', b);
        C.toast({ level: 'ok', title: 'File restored', message: r.restored_to });
      };
      const lines = last ? [F.num(last.copied) + ' files copied (' + F.bytes(last.copied_bytes) + '), ' + F.num(last.unchanged) + ' unchanged', last.too_large ? F.num(last.too_large) + ' too large' : '', last.over_cap ? F.num(last.over_cap) + ' over the size limit' : '', last.errors ? F.num(last.errors) + ' errors' : '', last.cancelled ? 'Cancelled' : '', (last.missing_sources || []).length ? 'Missing folders: ' + last.missing_sources.join(', ') : ''].filter(Boolean).join('. ') + '.' : null;
      host.append(
        h('section', { class: 'card edge ' + (last && !last.errors ? 'ok' : 'warn') }, h('div', { class: 'card-body stack-sm' },
          h('h2', { style: 'font:400 20px var(--font)' }, pr.running ? 'Backup running' : last ? 'Last backup ' + F.ago(last.finished_at) : 'No backup yet'),
          pr.running ? h('p', { class: 't2' }, F.num(pr.copied) + ' files copied. ' + F.mid(pr.current, 60)) : lines ? h('p', { class: 't2' }, lines) : null,
          pr.running ? h('div', { class: 'meter', role: 'progressbar', 'aria-label': 'Backup progress' }, h('i', { style: 'width:100%' })) : null,
          !cfg.destination || !(cfg.sources || []).length ? V.note('Choose a destination and at least one folder, then save.', true) : !s.destination_available ? V.note('The destination is not available. Connect the drive.', true) : null,
          h('div', { class: 'row wrap' }, pr.running ? V.button('Cancel', async () => { await A.api.post('/backup/cancel'); reload(); }) : V.button('Back up now', async () => { await save(); await A.api.post('/backup/run'); reload(); }, 'primary', 'download')))),
        V.card('What and where', [V.field('Destination folder or external drive', dest), V.field('Folders to back up, one per line', src), h('div', { class: 'formgrid' }, V.field('Versions to keep per file', keep), V.field('Largest file (MB)', fmb), V.field('Total size limit (MB)', tmb)), h('div', {}, V.button('Save', async () => { await save(); C.toast({ level: 'ok', title: 'Backup settings saved' }); reload(); })),
          h('p', { class: 'hint' }, 'Copies are not encrypted. Backups run only when you start them.')]),
        V.card('Backed up files', (files.items || []).length ? C.table([{ h: 'File', cls: 'wrapcell', render: (f) => F.mid(f.path, 70) }, { h: 'Versions', cls: 'r', render: (f) => F.num(f.versions) }, { h: 'Latest', render: (f) => F.date(f.latest_ts) }, { h: 'Size', cls: 'r', render: (f) => F.bytes(f.size_bytes) }, { h: '', cls: 'r', render: (f) => V.button('Restore', () => restore(f), 'sm') }], files.items, { caption: 'Backed up files' }) : h('p', { class: 'hint' }, 'No files backed up yet.'), null, files.total > (files.items || []).length ? 'Showing ' + files.items.length + ' of ' + F.num(files.total) : null),
        V.note('A drive that stays plugged in can be reached by ransomware too. Unplug it after backing up.'));
    });
    return () => { alive = false; clearTimeout(timer); };
  };
})();
