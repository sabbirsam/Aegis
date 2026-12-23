/* Views: Reports, Schedules, Settings */
(function () {
  'use strict';

  /* Exclude a folder (typed or picked with the Windows folder picker in the app window) or a whole drive. */
  window.Aegis.excludeLocation = async function () {
    const A = window.Aegis; const { h } = A.U; const C = A.C;
    const KIND = { fixed: 'Local disk', removable: 'USB or pen drive', network: 'Network drive', optical: 'CD or DVD drive' };
    const gb = (n) => n ? (n / 1e9 >= 1000 ? (n / 1e12).toFixed(1) + ' TB' : Math.round(n / 1e9) + ' GB') : '';
    let drives = [];
    try { drives = (await A.api.get('/exclusions/drives')).items || []; } catch (e) { drives = []; }
    const pathIn = h('input', { class: 'input mono', placeholder: 'C:\\Users\\you\\projects\\my-plugin', 'aria-label': 'Folder to exclude', style: 'flex:1' });
    const api = window.pywebview && window.pywebview.api;
    const browse = api && api.pick_paths ? h('button', { class: 'btn', type: 'button', onclick: async () => {
      const got = await api.pick_paths(); if (got && got.length) { pathIn.value = got[0]; folderRadio.checked = true; }
    } }, 'Browse...') : null;
    const folderRadio = h('input', { type: 'radio', name: 'exloc', value: 'folder', checked: true });
    pathIn.addEventListener('focus', () => { folderRadio.checked = true; });
    const driveRows = drives.map((d) => h('label', { class: 'check' },
      h('input', { type: 'radio', name: 'exloc', value: d.root, disabled: d.excluded }),
      h('span', {}, h('b', {}, d.root + (d.label ? ' ' + d.label : '')),
        h('div', { class: 'hint' }, [KIND[d.kind] || 'Drive', gb(d.total), d.system ? 'Windows drive' : null, d.excluded ? 'already excluded' : null].filter(Boolean).join(' · ')))));
    const val = await C.dialog({ title: 'Exclude a folder or drive',
      body: [h('p', { class: 't2' }, 'Aegis will not check anything inside it: no scans, no real-time or behaviour protection, no ransomware guard, and nothing in it is quarantined.'),
        h('fieldset', { class: 'radios' }, h('legend', {}, 'Folder'),
          h('label', { class: 'check' }, folderRadio, h('span', {}, 'A folder and everything in it')),
          h('div', { class: 'row', style: 'margin-left:28px' }, pathIn, browse),
          browse ? null : h('p', { class: 'hint', style: 'margin-left:28px' }, 'Type or paste the full folder path. In the Aegis window, Browse opens the Windows folder picker.')),
        drives.length ? h('fieldset', { class: 'radios' }, h('legend', {}, 'Whole drive'), driveRows) : null],
      actions: [{ label: 'Cancel', value: null, autofocus: true }, { label: 'Exclude', kind: 'primary', value: (d) => {
        const c = d.querySelector('input[name=exloc]:checked'); if (!c) return null;
        return c.value === 'folder' ? { path: pathIn.value.trim() } : { drive: drives.find((x) => x.root === c.value) };
      } }] });
    if (!val) return false;
    if (val.path === '') { C.toast({ level: 'warn', title: 'No folder chosen', message: 'Type a folder path or use Browse.' }); return false; }
    const d = val.drive; const value = d ? d.root : val.path;
    if (d && d.system) {
      if (!(await C.confirm({ title: 'Exclude the Windows drive ' + d.root + '?', danger: true, confirm: 'Exclude anyway',
        message: 'Aegis will stop checking almost every program, download and document on this PC. Malware on this drive will not be detected or stopped. Only do this for a short test, then remove the exclusion. Excluding your project folders is much safer.' }))) return false;
    } else if (d && !(await C.confirm({ title: 'Exclude drive ' + d.root + '?', confirm: 'Exclude drive',
        message: 'Nothing on ' + d.root + ' is checked from now on.' + (d.kind === 'removable' ? ' This follows the drive letter: if Windows gives the pen drive another letter, it is checked again.' : '') }))) return false;
    try { await A.api.post('/exclusions', { kind: 'path', value }); }
    catch (e) { C.errorToast(e); return false; }
    C.toast({ level: 'ok', title: 'Excluded', message: value });
    return true;
  };
  const A = window.Aegis;
  const { h, icon, clear, F } = A.U;
  const C = A.C;
  const getp = (s, p, d) => A.getp(s, p, d);

  /* Export / import all settings. Both need the backend; until then a calm notice is shown. */
  A.portControls = function () {
    const note = h('div', { 'aria-live': 'polite' });
    const file = h('input', { type: 'file', accept: '.json,application/json', class: 'sr', tabindex: '-1', 'aria-label': 'Settings file to import' });
    file.addEventListener('change', async () => {
      const f = file.files && file.files[0]; if (!f) return;
      try {
        const data = JSON.parse(await f.text());
        if (!(await C.confirm({ title: 'Import these settings?', message: 'Your current settings will be replaced by the contents of ' + f.name + '.', confirm: 'Import settings' }))) return;
        await A.api.post('/settings/import', data); C.toast({ level: 'ok', title: 'Settings imported' });
      } catch (e) { if (e instanceof SyntaxError) C.toast({ level: 'warn', title: 'Not a settings file', message: 'The file is not valid JSON.' }); else C.errorToast(e); }
      file.value = '';
    });
    return h('div', { class: 'stack-sm' },
      h('p', { class: 't2' }, 'Save all settings to a file, or load them from one. Exclusions and schedules are included. Nothing is sent anywhere.'),
      h('div', { class: 'row wrap' },
        h('button', { class: 'btn', type: 'button', onclick: async () => { try { await A.api.download('/settings/export', 'aegis-settings.json'); C.toast({ level: 'ok', title: 'Settings exported' }); } catch (e) { C.errorToast(e); } } }, icon('download'), 'Export settings'),
        h('button', { class: 'btn', type: 'button', onclick: () => file.click() }, icon('upload'), 'Import settings'), file), note);
  };
  A.portDialog = function () {
    return C.dialog({ title: 'Import and export settings', body: [A.portControls()], actions: [{ label: 'Close', value: null, autofocus: true }] });
  };

  /* ================= Reports ================= */
  A.views['tools/reports'] = function (root) {
    const host = h('div');
    root.append(C.pageHead('Log files', null, null, { back: ['Tools', '#/tools'] }), C.logTabs('tools/reports'), host);
    C.load(host, () => A.api.list('/reports'), (rows) => {
      if (!rows.length) { host.append(h('div', { class: 'card' }, C.empty('reports', 'No reports yet', 'A report is written when a scan finishes or is cancelled.', { label: 'Start a scan', run: () => { location.hash = '#/scan'; } }))); return; }
      const exp = (r, fmt) => h('button', { class: 'btn sm', 'aria-label': 'Export ' + F.cap(r.kind) + ' scan from ' + F.date(r.started_at) + ' as ' + fmt.toUpperCase(), onclick: async () => {
        try { await A.api.download('/reports/' + encodeURIComponent(r.id) + '?fmt=' + fmt, 'aegis-report-' + r.id + '.' + fmt); C.toast({ level: 'ok', title: 'Report exported', message: fmt.toUpperCase() }); } catch (e) { C.errorToast(e); }
      } }, fmt.toUpperCase());
      host.append(h('section', { class: 'card' }, C.table([
        { h: 'Started', render: (r) => h('span', { class: 'num' }, F.date(r.started_at)) },
        { h: 'Type', render: (r) => F.cap(r.kind) },
        { h: 'Result', render: (r) => r.state === 'cancelled' ? h('span', { class: 'chip neutral' }, 'Cancelled') : r.threats ? h('span', { class: 'chip warn' }, r.threats + ' flagged') : h('span', { class: 'chip ok' }, 'Clean') },
        { h: 'Files', cls: 'r', render: (r) => F.num(r.files_scanned) },
        { h: 'Duration', cls: 'r', render: (r) => F.dur(r.duration_s) },
        { h: 'Export', cls: 'r', render: (r) => h('div', { class: 'acts' }, exp(r, 'json'), exp(r, 'csv'), exp(r, 'html')) }
      ], rows, { caption: 'Scan reports' })));
    });
  };

  /* ================= Schedules ================= */
  const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  function describe(s) {
    if (s.frequency === 'daily') return 'Every day at ' + s.time;
    if (s.frequency === 'weekly') return 'Every ' + ((s.days || []).map((d) => DAYS[d]).join(', ') || '–') + ' at ' + s.time;
    return 'Every ' + (s.interval_hours || 1) + (s.interval_hours === 1 ? ' hour' : ' hours');
  }
  A.views['tools/scheduler'] = function (root) {
    const host = h('div');
    let items = [];
    root.append(C.pageHead('Scheduler', 'Run scans automatically. Missed runs start when the PC is next on.', h('button', { class: 'btn primary', onclick: () => edit(null) }, icon('plus'), 'New schedule'), { back: ['Tools', '#/tools'] }), host);

    async function save(next) { const r = await A.api.put('/schedules', { items: next }); items = Array.isArray(r) ? r : (r && r.items) || next; }
    function load() { clear(host); C.load(host, () => A.api.list('/schedules'), (rows) => { items = rows; render(); }); }
    function render() {
      clear(host);
      if (!items.length) { host.append(h('div', { class: 'card' }, C.empty('schedules', 'No schedules', 'Nothing runs unless you start it. A nightly quick scan is a reasonable start.', { label: 'New schedule', run: () => edit(null) }))); return; }
      host.append(h('section', { class: 'card' }, C.table([
        { h: 'Name', render: (s) => h('div', {}, h('div', { class: 'cell-main' }, s.name), h('div', { class: 'cell-sub' }, F.cap(s.kind) + ' scan')) },
        { h: 'Runs', render: (s) => describe(s) },
        { h: 'Next run', render: (s) => s.enabled ? h('span', { class: 'num' }, F.next(s)) : h('span', { class: 'muted' }, 'Off') },
        { h: 'On', render: (s) => C.switchEl('Enable ' + s.name, s.enabled, async (v) => { const next = items.map((x) => x === s ? Object.assign({}, x, { enabled: v }) : x); await save(next); render(); return v; }) },
        { h: '', cls: 'r', render: (s) => h('div', { class: 'acts' }, h('button', { class: 'btn sm', onclick: () => edit(s) }, icon('edit', 14), 'Edit'), h('button', { class: 'btn sm', 'aria-label': 'Delete ' + s.name, onclick: () => remove(s) }, icon('trash', 14))) }
      ], items, { caption: 'Scan schedules' })));
    }
    async function remove(s) {
      if (!(await C.confirm({ title: 'Delete this schedule?', message: s.name + ' will stop running.', confirm: 'Delete schedule' }))) return;
      try { await save(items.filter((x) => x !== s)); render(); } catch (e) { C.errorToast(e); }
    }
    async function edit(s) {
      const d = Object.assign({ name: '', kind: 'quick', frequency: 'daily', time: '02:30', days: [1], interval_hours: 6, paths: [], enabled: true }, s || {});
      const name = h('input', { class: 'input', id: 'sc-name', value: d.name, placeholder: 'Nightly quick scan' });
      const kind = h('select', { class: 'input', id: 'sc-kind' }, [['quick', 'Quick'], ['full', 'Full'], ['custom', 'Custom']].map((o) => h('option', { value: o[0], selected: d.kind === o[0] }, o[1])));
      const paths = h('textarea', { class: 'input mono', id: 'sc-paths', rows: 3, placeholder: 'One path per line' }); paths.value = (d.paths || []).join('\n');
      const freq = h('select', { class: 'input', id: 'sc-freq' }, [['daily', 'Daily'], ['weekly', 'Weekly'], ['interval', 'Every few hours']].map((o) => h('option', { value: o[0], selected: d.frequency === o[0] }, o[1])));
      const time = h('input', { class: 'input', id: 'sc-time', type: 'time', value: d.time || '02:30' });
      const hours = h('input', { class: 'input', id: 'sc-hours', type: 'number', min: '1', max: '168', value: d.interval_hours || 6 });
      const days = DAYS.map((n, i) => h('label', { class: 'check' }, h('input', { type: 'checkbox', value: String(i), checked: (d.days || []).includes(i) }), n));
      const pathsF = h('div', { class: 'field' }, h('label', { for: 'sc-paths' }, 'Paths'), paths);
      const timeF = h('div', { class: 'field' }, h('label', { for: 'sc-time' }, 'Time'), time);
      const hoursF = h('div', { class: 'field' }, h('label', { for: 'sc-hours' }, 'Hours between runs'), hours);
      const daysF = h('div', { class: 'field' }, h('div', { class: 'lbl' }, 'Days'), h('div', { class: 'row wrap' }, days));
      const next = h('p', { class: 'hint', 'aria-live': 'polite' });
      const sync = () => {
        pathsF.hidden = kind.value !== 'custom'; timeF.hidden = freq.value === 'interval'; hoursF.hidden = freq.value !== 'interval'; daysF.hidden = freq.value !== 'weekly';
        const tmp = collect(); next.textContent = tmp.enabled ? 'Next run: ' + estimate(tmp) : '';
      };
      const collect = () => ({ id: d.id, name: name.value.trim(), kind: kind.value, frequency: freq.value, time: time.value, days: days.map((l) => l.firstChild).filter((c) => c.checked).map((c) => +c.value), interval_hours: +hours.value || 1, paths: paths.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean), enabled: d.enabled });
      [kind, freq, time, hours].forEach((el) => el.addEventListener('input', sync)); days.forEach((l) => l.firstChild.addEventListener('change', sync));
      const res = await C.dialog({
        title: s ? 'Edit schedule' : 'New schedule',
        body: [h('div', { class: 'field' }, h('label', { for: 'sc-name' }, 'Name'), name), h('div', { class: 'grid g2' }, h('div', { class: 'field' }, h('label', { for: 'sc-kind' }, 'Scan type'), kind), h('div', { class: 'field' }, h('label', { for: 'sc-freq' }, 'Repeats'), freq)), pathsF, timeF, hoursF, daysF, next],
        actions: [{ label: 'Cancel', value: null }, { label: 'Save schedule', kind: 'primary', value: collect, validate: () => {
          if (!name.value.trim()) { name.focus(); return false; }
          if (kind.value === 'custom' && !paths.value.trim()) { paths.focus(); return false; }
          if (freq.value === 'weekly' && !days.some((l) => l.firstChild.checked)) { C.toast({ level: 'warn', title: 'Pick at least one day' }); return false; }
          return true;
        } }],
        onOpen: () => { sync(); name.focus(); }
      });
      if (!res) return;
      try { await save(s ? items.map((x) => x === s ? res : x) : items.concat(res)); load(); } catch (e) { C.errorToast(e); }
    }
    function estimate(s) {
      const n = new Date();
      if (s.frequency === 'interval') return 'in about ' + s.interval_hours + (s.interval_hours === 1 ? ' hour' : ' hours') + ', then repeating';
      const [hh, mm] = (s.time || '00:00').split(':').map(Number);
      let w = new Date(n.getFullYear(), n.getMonth(), n.getDate(), hh, mm);
      for (let i = 0; i < 9; i++) { if (w > n && (s.frequency === 'daily' || (s.days || []).includes(w.getDay()))) return F.date(w); w = new Date(w.getTime() + 86400000); }
      return '–';
    }
    load();
  };

  /* ================= Settings ================= */
  A.views['setup/advanced'] = function (root) {
    const host = h('div', { class: 'stack' });
    root.append(C.pageHead('Advanced setup', 'Changes save as you make them.', null, { back: ['Setup', '#/setup'] }), host);
    const saved = h('span', { class: 'hint', role: 'status' });
    let st;
    const flash = () => { saved.textContent = 'Saved'; clearTimeout(st); st = setTimeout(() => { saved.textContent = ''; }, 2000); };
    const setPath = async (p, v) => { await A.settings.set(p, v); flash(); return v; };

    C.load(host, async () => ({ s: await A.api.get('/settings'), ex: await A.api.list('/exclusions') }), ({ s, ex }) => {
      const row = (name, desc, control) => h('div', { class: 'setting' }, h('div', {}, h('div', { class: 'name' }, name), desc ? h('div', { class: 'desc' }, desc) : null), control);
      const tog = (name, desc, path, d) => row(name, desc, C.switchEl(name, getp(s, path, d), (v) => setPath(path, v)));
      const num = (label, path, d, min, max) => { const i = h('input', { class: 'input', type: 'number', min, max, value: getp(s, path, d), 'aria-label': label, style: 'width:96px' }); i.addEventListener('change', async () => { const v = Math.max(min, Math.min(max, +i.value || d)); i.value = v; try { await setPath(path, v); } catch (e) { C.errorToast(e); } }); return i; };

      /* scan */
      const onDetect = h('select', { class: 'input', 'aria-label': 'When a threat is found', style: 'width:280px' },
        [['ask', 'Ask me (recommended)'], ['quarantine_signature', 'Quarantine signature matches automatically']].map((o) => h('option', { value: o[0], selected: getp(s, 'scan.on_detect', 'ask') === o[0] }, o[1])));
      onDetect.addEventListener('change', async () => { try { await setPath('scan.on_detect', onDetect.value); } catch (e) { C.errorToast(e); } });
      const scanCard = h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Scan preferences'), h('div', { class: 'right' }, saved)), h('div', { class: 'card-body' },
        row('When a threat is found', 'Only a signature or EICAR match can be quarantined automatically. Suspicious files are always your call. Nothing is deleted without confirmation.', onDetect),
        tog('Scan inside archives', 'ZIP, RAR and similar. Slower but catches payloads in downloads.', 'scan.archives', true),
        row('Archive depth', 'How many nested archives to open.', num('Archive depth', 'scan.archive_depth', 3, 1, 10)),
        row('Skip files larger than (MB)', 'Larger files are listed as skipped, not as clean.', num('Maximum file size in MB', 'scan.max_file_mb', 200, 1, 4096)),
        tog('Scan removable drives when connected', '', 'scan.scan_removable', true)));

      /* exclusions */
      let exItems = ex.slice(); let exKind = 'path';
      const exHost = h('div', { class: 'stack-sm' });
      const kinds = [['path', 'Path', 'D:\\Builds\\cache'], ['extension', 'Extension', '.vmdk'], ['hash', 'SHA-256 hash', '64 hex characters']];
      const drawEx = () => {
        clear(exHost);
        const input = h('input', { class: 'input mono', id: 'ex-in', placeholder: kinds.find((k) => k[0] === exKind)[2], 'aria-label': 'Exclusion value' });
        const add = async () => {
          let v = input.value.trim(); if (!v) return;
          if (exKind === 'extension' && !v.startsWith('.')) v = '.' + v;
          if (exKind === 'hash' && !/^[0-9a-fA-F]{64}$/.test(v)) { C.toast({ level: 'warn', title: 'Not a SHA-256 hash', message: 'Expected 64 hexadecimal characters.' }); return; }
          try { await A.api.post('/exclusions', { kind: exKind, value: v }); exItems = await A.api.list('/exclusions'); drawEx(); } catch (e) { C.errorToast(e); }
        };
        input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); add(); } });
        exHost.append(
          h('div', { class: 'seg', role: 'group', 'aria-label': 'Exclusion type' }, kinds.map((k) => h('button', { type: 'button', 'aria-pressed': String(exKind === k[0]), onclick: () => { exKind = k[0]; drawEx(); } }, k[1]))),
          h('div', { class: 'row' }, input, h('button', { class: 'btn', onclick: add }, icon('plus'), 'Add')),
          h('div', { class: 'row wrap' }, h('button', { class: 'btn primary', type: 'button', onclick: async () => { if (await A.excludeLocation()) { exItems = await A.api.list('/exclusions'); drawEx(); } } }, icon('plus'), 'Exclude a folder or drive...'),
            h('span', { class: 'hint' }, 'For example your development or build folders, a data drive or a USB pen drive.')),
          exItems.length ? C.table([
            { h: 'Type', render: (x) => x.kind === 'path' ? (/^[A-Za-z]:\\?$/.test(x.value) ? 'Drive' : /[*?[]/.test(x.value) ? 'Pattern' : 'Folder or file') : F.cap(x.kind) },
            { h: 'Value', render: (x) => h('span', { class: 'mono', title: x.value }, F.mid(x.value, 40)) },
            { h: 'Added', render: (x) => h('span', { class: 't2 num' }, F.date(x.created_at)) },
            { h: '', cls: 'r', render: (x) => h('button', { class: 'btn sm', 'aria-label': 'Remove exclusion ' + x.value, onclick: async () => { try { await A.api.del('/exclusions/' + encodeURIComponent(x.id)); exItems = exItems.filter((y) => y !== x); drawEx(); } catch (e) { C.errorToast(e); } } }, 'Remove') }
          ], exItems, { caption: 'Exclusions' }) : h('p', { class: 'hint' }, 'No exclusions. Everything is scanned.'));
      };
      drawEx();
      const exCard = h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Exclusions'), h('span', { class: 'sub' }, 'Skipped by scans and all protection')), h('div', { class: 'card-body stack-sm' },
        h('p', { class: 't2' }, 'Excluded folders, drives and files are not checked at all: not by scans, real-time protection, behaviour protection or the ransomware guard, and nothing in them is quarantined. Use this for things you trust, such as your own code.'), exHost));

      /* notifications */
      const nCard = h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Notifications')), h('div', { class: 'card-body' },
        tog('Show pop-up notifications', 'Toasts for real-time events while the window is open.', 'notifications.toasts', true),
        tog('Detections', 'A file was blocked or flagged.', 'notifications.detections', true),
        tog('Updates', 'Signatures or the model were updated or failed to update.', 'notifications.updates', true),
        tog('Protection changes', 'A module was turned off.', 'notifications.protection_changes', true)));

      /* cloud */
      const cloudOn = getp(s, 'cloud.enabled', false);
      let askSw;
      const cloudSw = C.switchEl('Cloud analysis', cloudOn, async (v) => { await setPath('cloud.enabled', v); if (askSw) { askSw.disabled = !v; } return v; });
      askSw = C.switchEl('Ask before each upload', getp(s, 'cloud.ask_before_upload', true), (v) => setPath('cloud.ask_before_upload', v)); askSw.disabled = !cloudOn;
      const cCard = h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Cloud analysis'), h('span', { class: 'chip neutral right' }, 'Off by default')), h('div', { class: 'card-body' },
        h('div', { class: 'note', style: 'margin-bottom:12px' }, icon('info'), 'Separate from AI protection. AI second opinions are set up under Setup, AI protection, and send file metadata only.'),
        row('Allow cloud analysis', 'When on, you can send a file you are unsure about to an online analysis service. The service sees the whole file. Aegis never sends files in the background.', cloudSw),
        row('Ask before each upload', 'Show the file name and size and wait for your click every time. Recommended.', askSw)));

      /* appearance */
      const cur = A.theme();
      const themeSel = h('select', { class: 'input', 'aria-label': 'Theme', style: 'width:160px' }, [['light', 'Light'], ['dark', 'Dark']].map((o) => h('option', { value: o[0], selected: cur === o[0] }, o[1])));
      themeSel.addEventListener('change', () => A.setTheme(themeSel.value));
      const aCard = h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Appearance')), h('div', { class: 'card-body' }, row('Theme', 'Stored in this window only. You can also use the half-filled circle in the top bar.', themeSel)));
      const pCard = h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Import and export')), h('div', { class: 'card-body' }, A.portControls()));

      const rHost = h('div', { class: 'card-body' });
      const rCard = h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', {}, 'Response mode')), rHost);
      C.load(rHost, () => A.api.get('/response/settings'), (r) => {
        const sel = h('select', { class: 'input', 'aria-label': 'Response mode', style: 'width:360px;max-width:100%' },
          [['signature', 'Quarantine confirmed signature matches'], ['never', 'Always wait for my decision']].map((o) => h('option', { value: o[0], selected: r.auto_quarantine === o[0] }, o[1])));
        sel.addEventListener('change', async () => { try { await A.api.put('/response/settings', { auto_quarantine: sel.value }); flash(); } catch (e) { C.errorToast(e); } });
        rHost.append(row('What happens on a detection', 'Only a signature match can be quarantined without asking, and you are always told. An AI verdict on its own never quarantines or deletes anything.', sel));
        const sw = C.switchEl('Suspend a restricted program that breaks its rule', !!r.suspend_on_violation, async (v) => { await A.api.put('/response/settings', { suspend_on_violation: v }); flash(); return v; });
        rHost.append(row('Restricted apps', 'Off by default. Applies to every restricted program. Windows system processes are never suspended.', sw));
      });
      host.append(rCard, scanCard, exCard, nCard, cCard, aCard, pCard);
    });
  };
})();
