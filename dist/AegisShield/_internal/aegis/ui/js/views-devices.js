/* Tools > External drives: USB sticks and external disks are scanned when connected; their programs wait for it. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, F } = A.U;
  const C = A.C;
  const V = A.V;
  const enc = encodeURIComponent;

  const STATUS = {
    scanning: ['warn', 'Scanning'], clean: ['ok', 'Clean'], threats: ['bad', 'Threats found'], not_scanned: ['neutral', 'Not scanned'],
    trusted: ['ok', 'Trusted'], excluded: ['neutral', 'Excluded'], error: ['warn', 'Scan failed']
  };
  const KIND = { removable: 'USB stick or card', fixed: 'External disk', optical: 'CD or DVD' };
  const gb = (n) => (n ? (n / 1e9 >= 1000 ? (n / 1e12).toFixed(1) + ' TB' : Math.round(n / 1e9) + ' GB') : '');
  const act = (root, action) => A.api.post('/devices/' + enc(root[0]) + '/' + action);

  A.views['tools/devices'] = function (root) {
    let timer = null;
    const reload = V.page(root, 'External drives', V.back.back, () => A.api.get('/devices'), (host, d, again) => {
      clearTimeout(timer);
      const s = d.settings || {};
      const drives = (d.drives || []).filter((x) => x.watched);
      const blocked = d.blocked || [];
      const busy = drives.some((x) => x.status === 'scanning');
      if (busy || blocked.length) timer = setTimeout(again, 3000);
      const set = (k) => async (v) => { await A.api.put('/devices/settings', { [k]: v }); again(); return v; };
      const run = (fn, ok) => async () => { try { await fn(); if (ok) C.toast({ level: 'ok', title: ok }); } catch (e) { C.errorToast(e); } again(); };

      host.append(
        V.card('Protection for external drives', [
          V.setting('Scan drives when they are connected', 'USB sticks, memory cards and external disks are checked as soon as you plug them in.',
            C.switchEl('Scan drives when they are connected', !!s.autoscan, set('autoscan'))),
          V.setting('Hold programs on a new drive until it is scanned', 'A program started from the drive is paused until the scan is finished. Clean: it continues. Threats: it stays paused and you decide.',
            C.switchEl('Hold programs on a new drive until it is scanned', !!s.block_programs, set('block_programs'))),
          V.setting('Also scan CDs and DVDs', '', C.switchEl('Also scan CDs and DVDs', !!s.include_optical, set('include_optical'))),
          V.note(d.note || 'Without a kernel driver Aegis cannot stop other programs from opening files on the drive during the scan.')]),
        blocked.length ? V.card('Programs on hold', [
          C.table([
            { h: 'Program', render: (b) => h('div', {}, h('div', { class: 'cell-main' }, b.name), h('div', { class: 'cell-path', title: b.exe }, b.exe)) },
            { h: 'Drive', render: (b) => b.root },
            { h: 'Since', render: (b) => h('span', { class: 't2 num' }, F.ago ? F.ago(b.ts * 1000) : '') }
          ], blocked, { caption: 'Programs on hold' }),
          h('p', { class: 'hint' }, 'Use the buttons on the drive below to let them run or stop them.')]) : '',
        V.card('Connected drives', drives.length ? C.table([
          { h: 'Drive', render: (x) => h('div', {}, h('div', { class: 'cell-main' }, x.root + (x.label ? ' ' + x.label : '')), h('div', { class: 'hint' }, [KIND[x.kind] || 'Drive', x.bus, gb(x.total), x.fs].filter(Boolean).join(' · '))) },
          { h: 'Status', render: (x) => { const c = STATUS[x.status] || ['neutral', F.cap(x.status)]; return h('div', {}, V.chip(c[0], c[1]), x.status === 'threats' ? h('div', { class: 'hint' }, x.threats + ' flagged') : x.scanned_at ? h('div', { class: 'hint' }, x.files + ' files checked') : null); } },
          { h: '', cls: 'r', render: (x) => {
            const held = blocked.filter((b) => b.root === x.root).length;
            return h('div', { class: 'acts row wrap', style: 'justify-content:flex-end;gap:6px' },
              x.status === 'threats' ? h('button', { class: 'btn sm primary', type: 'button', onclick: () => { location.hash = '#/tools/threats'; } }, 'Review threats') : null,
              x.status === 'scanning' ? h('button', { class: 'btn sm', type: 'button', onclick: run(() => act(x.root, 'cancel-scan'), 'Scan stopped') }, 'Stop scan') : null,
              x.status !== 'scanning' ? h('button', { class: 'btn sm' + (x.status === 'threats' ? '' : ' primary'), type: 'button', onclick: run(() => act(x.root, 'scan'), 'Scan started') }, x.scanned_at ? 'Scan again' : 'Scan now') : null,
              held ? h('button', { class: 'btn sm', type: 'button', onclick: async () => {
                if (x.status === 'threats' && !(await C.confirm({ title: 'Let ' + held + ' program' + (held === 1 ? '' : 's') + ' run?', message: 'Threats were found on this drive. Only continue if you know these programs.', confirm: 'Let them run', danger: true }))) return;
                run(() => act(x.root, 'release'), 'Programs released')();
              } }, x.status === 'threats' ? 'Mark safe for now' : 'Let held programs run') : null,
              held ? h('button', { class: 'btn sm danger', type: 'button', onclick: run(() => act(x.root, 'stop-programs'), 'Programs stopped') }, 'Stop held programs') : null,
              h('button', { class: 'btn sm', type: 'button', onclick: run(() => act(x.root, 'eject'), 'Drive ejected') }, 'Eject'),
              x.serial ? (x.status === 'trusted'
                ? h('button', { class: 'btn sm quiet', type: 'button', onclick: run(() => act(x.root, 'untrust'), 'No longer trusted') }, 'Stop trusting')
                : h('button', { class: 'btn sm quiet', type: 'button', onclick: async () => {
                  if (!(await C.confirm({ title: 'Always trust ' + x.root + (x.label ? ' ' + x.label : '') + '?', message: 'This drive is recognised by its serial number and is not scanned when connected again, even with another letter. Scans you start yourself still work.', confirm: 'Always trust' }))) return;
                  run(() => act(x.root, 'trust'), 'Drive trusted')();
                } }, 'Always trust')) : null);
          } }
        ], drives, { caption: 'External drives' }) : C.empty('chart', 'No external drive connected', 'Plug in a USB stick or external disk. It is checked automatically when "Scan drives when they are connected" is on.')),
        h('p', { class: 'hint' }, 'To skip a drive entirely, add it under Setup, Advanced setup, Exclusions.'));
    });
    return () => clearTimeout(timer);
  };
  A.titles['tools/devices'] = 'External drives';
  A.HELP['tools/devices'] = ['External drives', ['USB sticks, memory cards and external disks are scanned when connected. Programs on them wait for the scan.']];
})();
