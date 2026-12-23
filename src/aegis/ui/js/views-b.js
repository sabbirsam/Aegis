/* Views: Threats & history, Quarantine */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, clear, F } = A.U;
  const C = A.C;

  A.views['tools/threats'] = function (root) {
    const f = { verdict: '', status: '', q: '' };
    const listHost = h('div');
    const sel = (id, label, opts, key) => h('div', { class: 'field' }, h('label', { for: id }, label),
      h('select', { class: 'input', id, onchange: (e) => { f[key] = e.target.value; load(); } }, opts.map((o) => h('option', { value: o[0], selected: f[key] === o[0] }, o[1]))));
    const search = h('input', { class: 'input', id: 'q', type: 'search', placeholder: 'Path, threat name or hash' });
    let t;
    search.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => { f.q = search.value.trim(); load(); }, 250); });

    root.append(C.pageHead('Log files', null, null, { back: ['Tools', '#/tools'] }), C.logTabs('tools/threats'),
      h('section', { class: 'card', 'aria-label': 'Detections' },
        h('div', { class: 'filters' },
          sel('f-v', 'Verdict', [['', 'All verdicts'], ['MALICIOUS', 'Malicious'], ['SUSPICIOUS', 'Suspicious']], 'verdict'),
          sel('f-s', 'Status', [['', 'Any status'], ['open', 'Needs review'], ['quarantined', 'Quarantined'], ['ignored', 'Ignored']], 'status'),
          h('div', { class: 'field search' }, h('label', { for: 'q' }, 'Search'), search),
          h('div', { class: 'field', style: 'align-self:end' }, A.V.button('Clean up history', async () => { if (await A.cleanupHistory({ missing: true })) load(); }, '', 'trash'))),
        listHost));

    async function load() {
      const qs = Object.keys(f).filter((k) => f[k]).map((k) => k + '=' + encodeURIComponent(f[k])).join('&');
      let items, openTotal = null;
      try { const res = await A.api.get('/detections' + (qs ? '?' + qs : '')); items = res.items || []; openTotal = res.open_total; }
      catch (e) { clear(listHost); listHost.append(h('div', { class: 'card-body' }, C.errorBox(e, load))); return; }
      clear(listHost);
      if (!items.length) {
        const filtered = f.verdict || f.status || f.q;
        listHost.append(C.empty(filtered ? 'search' : 'shieldCheck', filtered ? 'No matches' : 'No detections yet', filtered ? 'Nothing matches these filters. Clear them to see the whole history.' : 'Nothing has been flagged on this PC. New detections appear here.'));
        return;
      }
      items.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
      const openItems = items.filter((r) => (r.status || 'open') === 'open');
      const bar = h('div', { class: 'row wrap bulkbar', style: 'padding:12px 16px;gap:8px;align-items:center' });
      const sel = A.bulk.selection(openItems, (p) => drawBar(p));
      const drawBar = (picked) => {
        clear(bar);
        const total = openTotal != null ? openTotal : openItems.length;
        const what = picked.size ? picked.size + ' selected' : 'All ' + F.num(total) + ' that need review';
        /* "all" means every open detection, not just the rows loaded on this page */
        const go = (a) => async () => { const list = picked.size ? Array.from(picked) : await A.bulk.openDetections(); if (await A.bulk.detections(list, a)) load(); };
        if (!total) return;
        bar.append(h('b', {}, what), h('button', { class: 'btn sm primary', type: 'button', onclick: go('quarantine') }, 'Quarantine'),
          h('button', { class: 'btn sm', type: 'button', onclick: go('restrict') }, 'Restrict'),
          h('button', { class: 'btn sm', type: 'button', onclick: go('allow_once') }, 'Allow once'),
          h('button', { class: 'btn sm', type: 'button', onclick: go('exclude') }, 'Exclude'),
          h('span', { class: 'hint' }, picked.size ? '' : 'Tick rows to act on only some of them.'));
      };
      drawBar(sel.picked);
      listHost.append(bar);
      listHost.append(C.table([
        { h: sel.col.h, cls: 'col-sel', render: (r) => (r.status || 'open') === 'open' ? sel.col.render(r) : '' },
        { h: 'Time', render: (r) => h('span', { class: 't2 num' }, F.dshort(r.timestamp)) },
        { h: 'Verdict', render: (r) => C.verdictChip(r.verdict) },
        { h: 'Threat', render: (r) => h('div', {}, h('div', { class: 'cell-main' }, r.threat_name || 'Unnamed detection'), h('div', { class: 'cell-path', title: r.path }, r.path)) },
        { h: 'Score', cls: 'r', render: (r) => r.score },
        { h: 'Status', render: (r) => C.statusChip(r.status || 'open') },
        { h: '', cls: 'r col-act', render: (r) => h('button', { class: 'btn sm', 'aria-label': 'Details for ' + (r.threat_name || r.path), onclick: () => C.openFinding(r, load) }, 'Details') }
      ], items, { onRow: (r) => C.openFinding(r, load), caption: 'Detections' }));
    }
    load();
  };

  A.views['tools/quarantine'] = function (root) {
    const host = h('div');
    root.append(C.pageHead('Quarantine', 'Isolated copies of flagged files. Nothing here can run.', A.V.button('Clean up history', async () => { if (await A.cleanupHistory({ missing: false, quarantine_gone: true })) load(); }, '', 'trash'), { back: ['Tools', '#/tools'] }), host);

    async function load() {
      clear(host);
      await C.load(host, () => A.api.list('/quarantine'), render);
    }
    const f = { q: '', threat: '', when: '' };
    function render(all) {
      if (!all.length) { host.append(h('div', { class: 'card' }, C.empty('quarantine', 'Quarantine is empty', 'Files you quarantine, and files removed automatically on a signature match, are kept here until you decide.'))); return; }
      /* search and filters work on the loaded list, so typing "index.js" or a folder name narrows it at once */
      const threats = [...new Set(all.map((r) => r.threat_name || 'Unnamed detection'))].sort();
      const search = h('input', { class: 'input', id: 'qq', type: 'search', value: f.q, placeholder: 'File name, folder, threat or hash' });
      const tSel = h('select', { class: 'input', id: 'qt' }, [h('option', { value: '' }, 'All threats')].concat(threats.map((t) => h('option', { value: t, selected: f.threat === t }, t))));
      const wSel = h('select', { class: 'input', id: 'qw' }, [['', 'Any time'], ['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days']].map((o) => h('option', { value: o[0], selected: f.when === o[0] }, o[1])));
      const listHost = h('div');
      let tm;
      search.addEventListener('input', () => { clearTimeout(tm); tm = setTimeout(() => { f.q = search.value.trim(); draw(); }, 200); });
      tSel.addEventListener('change', () => { f.threat = tSel.value; draw(); });
      wSel.addEventListener('change', () => { f.when = wSel.value; draw(); });
      const filters = h('div', { class: 'filters' },
        h('div', { class: 'field search' }, h('label', { for: 'qq' }, 'Search'), search),
        h('div', { class: 'field' }, h('label', { for: 'qt' }, 'Threat'), tSel),
        h('div', { class: 'field' }, h('label', { for: 'qw' }, 'Quarantined'), wSel));
      host.append(h('section', { class: 'card', 'aria-label': 'Quarantined files' }, filters, listHost));

      function matches(r) {
        if (f.threat && (r.threat_name || 'Unnamed detection') !== f.threat) return false;
        if (f.when && Date.now() - new Date(r.quarantined_at || r.timestamp).getTime() > Number(f.when) * 86400e3) return false;
        if (!f.q) return true;
        const hay = (path(r) + ' ' + (r.threat_name || '') + ' ' + (r.sha256 || '')).toLowerCase();
        return f.q.toLowerCase().split(/\s+/).every((w) => hay.includes(w));
      }
      function draw() {
        clear(listHost);
        const items = all.filter(matches);
        const filtered = items.length !== all.length;
        if (!items.length) { listHost.append(C.empty('search', 'No matches', 'Nothing in quarantine matches. Clear the search or filters to see all ' + all.length + ' files.')); return; }
        const bar = h('div', { class: 'row wrap bulkbar', style: 'padding:12px 16px;gap:8px;align-items:center' });
        const sel = A.bulk.selection(items, (p) => drawBar(p));
        const drawBar = (picked) => {
          clear(bar);
          const list = picked.size ? Array.from(picked) : items;
          const go = (a) => async () => { if (await A.bulk.quarantine(list, a)) load(); };
          bar.append(h('b', {}, picked.size ? picked.size + ' selected' : filtered ? 'All ' + items.length + ' shown (of ' + all.length + ')' : 'All ' + items.length + ' files'),
            h('button', { class: 'btn sm', type: 'button', onclick: go('restore') }, 'Restore'),
            h('button', { class: 'btn sm primary', type: 'button', onclick: go('restore_exclude') }, 'Restore and exclude'),
            h('button', { class: 'btn sm danger', type: 'button', onclick: go('delete') }, 'Delete'),
            h('span', { class: 'hint' }, picked.size ? '' : filtered ? 'Acts only on the files shown.' : 'Tick rows to act on only some of them.'));
        };
        drawBar(sel.picked);
        listHost.append(bar, C.table([
          sel.col,
          { h: 'Original path', render: (r) => h('div', {}, h('div', { class: 'cell-main' }, r.threat_name || 'Unnamed detection'), h('div', { class: 'cell-path', title: path(r) }, path(r))) },
          { h: 'SHA-256', cls: 'col-hash', render: (r) => h('span', { class: 'mono t2', title: r.sha256 }, F.short(r.sha256)) },
          { h: 'Size', cls: 'r', render: (r) => F.bytes(r.size) },
          { h: 'Quarantined', render: (r) => h('span', { class: 't2 num' }, F.date(r.quarantined_at || r.timestamp)) },
          { h: '', cls: 'r', render: (r) => h('div', { class: 'acts' },
            h('button', { class: 'btn sm', title: 'Restore', 'aria-label': 'Restore ' + (r.threat_name || ''), onclick: () => restore(r) }, icon('restore', 14), h('span', { class: 'lbl' }, 'Restore')),
            h('button', { class: 'btn sm', title: 'Restore to', 'aria-label': 'Restore to another folder', onclick: () => restoreTo(r) }, icon('folder', 14), h('span', { class: 'lbl' }, 'Restore to…')),
            h('button', { class: 'btn sm', title: 'Open the original folder in Explorer', 'aria-label': 'Open original folder in Explorer', onclick: (e) => { e.stopPropagation(); C.reveal(path(r)); } }, icon('ext', 14), h('span', { class: 'lbl' }, 'Open folder')),
            h('button', { class: 'btn sm', title: 'Delete', 'aria-label': 'Delete ' + (r.threat_name || ''), onclick: () => del(r) }, icon('trash', 14), h('span', { class: 'lbl' }, 'Delete'))) }
        ], items, { caption: 'Quarantined files' }));
      }
      draw();
    }
    const path = (r) => r.original_path || r.path || '';
    const facts = (r) => C.fileFacts(path(r), r.sha256, [h('dt', {}, 'Threat'), h('dd', {}, r.threat_name || '–')]);

    async function restore(r) {
      const ok = await C.confirm({ title: 'Restore this file?', message: 'It goes back to its original location and can run again. Real-time protection will check it when it is written.', facts: facts(r), confirm: 'Restore' });
      if (!ok) return;
      try { const res = await A.api.post('/quarantine/' + encodeURIComponent(r.id) + '/restore', {}); C.toast({ level: 'ok', title: 'File restored', path: res.restored_to || path(r) }); load(); } catch (e) { C.errorToast(e); }
    }
    async function restoreTo(r) {
      const input = h('input', { class: 'input mono', id: 'dest', placeholder: 'D:\\Safe\\restored', 'aria-label': 'Destination folder' });
      const dest = await C.dialog({
        title: 'Restore to another folder',
        body: [h('p', { class: 't2' }, 'The file is copied out of quarantine into this folder. The isolated copy is removed.'), facts(r), h('div', { class: 'field' }, h('label', { for: 'dest' }, 'Destination folder'), input)],
        actions: [{ label: 'Cancel', value: null }, { label: 'Restore here', kind: 'primary', value: () => input.value.trim(), validate: () => { if (!input.value.trim()) { input.focus(); return false; } return true; } }],
        onOpen: () => input.focus()
      });
      if (!dest) return;
      try { const res = await A.api.post('/quarantine/' + encodeURIComponent(r.id) + '/restore', { dest }); C.toast({ level: 'ok', title: 'File restored', path: res.restored_to || dest }); load(); } catch (e) { C.errorToast(e); }
    }
    async function del(r) {
      const ok = await C.confirm({ title: 'Delete permanently?', message: 'The isolated copy is removed from this PC. This cannot be undone.', facts: facts(r), confirm: 'Delete permanently', cancel: 'Keep it', danger: true });
      if (!ok) return;
      try { await A.api.post('/quarantine/' + encodeURIComponent(r.id) + '/delete', {}); C.toast({ level: 'ok', title: 'Deleted from quarantine' }); load(); } catch (e) { C.errorToast(e); }
    }
    load();
  };
})();
