/* Tools > Incidents and Setup > Behaviour protection. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, F } = A.U;
  const C = A.C;
  const V = A.V;

  const NOTE = 'Aegis reduces risk but cannot guarantee a device is never hacked. Keep Microsoft Defender on.';
  const STATUS = { open: ['warn', 'Needs your decision'], killed: ['bad', 'Stopped'], tracked: ['warn', 'Track mode'], contained: ['bad', 'Contained'], kept_contained: ['warn', 'Kept contained'], allowed: ['ok', 'Allowed'], removed: ['neutral', 'Removed'], restored: ['neutral', 'Restored'] };
  const isOpen = (i) => ['open', 'contained', 'killed'].includes(i.state);
  const chip = (i) => { const s = STATUS[i.state] || ['neutral', F.cap(i.state)]; return V.chip(s[0], s[1]); };
  const signer = (s) => !s ? 'Not signed' : typeof s === 'string' ? s : (s.signed === false ? 'Not signed' : s.name || s.subject || 'Signed');

  /* Things waiting for the user. The status banner must never say "protected" while these exist. */
  A.incidentCount = 0; A.containedCount = 0; A.pendingCount = 0; A.pendingBad = false;
  A.refreshIncidents = async function () {
    const [inc, det] = await Promise.all([A.api.get('/incidents').catch(() => []), A.api.get('/detections?status=open&limit=200').catch(() => [])]);
    const openInc = V.rows(inc).filter(isOpen);
    A.incidentCount = openInc.length;
    A.containedCount = openInc.filter((i) => i.contained || i.state === 'contained').length;
    const open = V.rows(det).filter((d) => (d.status || 'open') === 'open');
    A.pendingCount = open.length;
    A.pendingBad = open.some((d) => String(d.verdict).toUpperCase() === 'MALICIOUS');
  };
  A.waiting = function () {
    const out = [];
    if (A.incidentCount) out.push({ id: 'incidents', level: A.containedCount ? 'bad' : 'warn',
      title: A.containedCount ? (A.containedCount === 1 ? 'A program was contained' : A.containedCount + ' programs were contained')
        : (A.incidentCount === 1 ? 'A program did something unusual' : A.incidentCount + ' programs did something unusual'),
      text: A.containedCount ? 'A program tried something outside its normal behaviour. Review what it did and decide what happens next.'
        : 'Nothing was stopped. Review what each program did and decide whether to allow it.', fix_label: 'Review incidents', fix_action: '#/tools/incidents' });
    if (A.pendingCount) out.push({ id: 'pending', level: A.pendingBad ? 'bad' : 'warn', title: A.pendingCount === 1 ? '1 detection is waiting for your decision' : A.pendingCount + ' detections are waiting for your decision', text: 'Nothing has been removed. Review each one and choose what to do.', fix_label: 'Review detections', fix_action: '#/tools/threats' });
    return out;
  };

  /* A server problem that repeats the client "detections waiting" card (same open detections, other wording). */
  A.dupOfWaiting = function (p) {
    if (!A.pendingCount || !p) return false;
    return p.id === 'open' || p.id === 'threat' || p.code === 'open' || p.code === 'threat' || p.fix_action === 'threats';
  };

  const post = async (id, op, body) => { const r = await A.api.post('/incidents/' + encodeURIComponent(id) + '/' + op, body); if (A.refreshStatus) A.refreshStatus(); return r; };

  /* The four decisions. Each resolves true when something was done, false when cancelled. */
  A.incident = {
    async keep(inc) {
      const rule = await A.restrictDialog({ path: inc.path, network: 'block', file_access: 'low_integrity', notes: 'From incident: ' + inc.app }, { title: 'Keep contained (track mode)', confirm: 'Keep contained' });
      if (!rule) return false;
      await post(inc.id, 'keep_contained', rule);
      C.toast({ level: 'ok', title: 'Kept contained', message: inc.app + ' runs with limits. Its activity is logged under Restricted apps.' });
      return true;
    },
    /* Allow, with a choice: keep watching (optionally contain on the next suspicious action), allow with limits
       (restrict rule + full activity log), or trust fully. The AI's view is shown to help tell real threats apart. */
    async allow(inc) {
      const canLimit = !inc.options || inc.options.includes('keep_contained');
      const trustedInstall = !!inc.never_contain;
      const aiBox = h('div', { class: 'dlg-facts', 'aria-live': 'polite' });
      const paintAi = (ai) => {
        aiBox.replaceChildren();
        if (!ai) { aiBox.append(h('p', { class: 'hint' }, 'No opinion yet. Click "Ask AI".')); return; }
        const risk = String(ai.risk || '').toLowerCase();
        const act = String(ai.recommended_action || '').replace(/_/g, ' ');
        const fromAi = ai.source === 'ai' && !!ai.provider;
        if (fromAi && (risk === 'high' || /remove|quarantine/.test(act))) aiBox.append(h('p', { class: 'bad', style: 'font-weight:600' }, 'The AI thinks this may be harmful. Consider "Allow with limits" or Remove instead.'));
        aiBox.append(h('p', {}, ai.purpose || ai.summary || ''), ai.purpose && ai.summary ? h('p', { class: 't2' }, ai.summary) : null,
          h('p', { class: 'hint' }, [ai.risk ? 'Risk: ' + ai.risk : null, act ? 'Suggests: ' + act : null, fromAi ? 'From AI (' + ai.provider + ')' : 'From Aegis rules, not AI. Add an AI key for a real opinion.'].filter(Boolean).join(' · ')));
      };
      paintAi(inc.ai || inc.explanation);
      const askBtn = h('button', { class: 'btn', type: 'button', onclick: async () => {
        askBtn.disabled = true; askBtn.textContent = 'Asking...';
        try { const r = await A.api.post('/incidents/' + encodeURIComponent(inc.id) + '/explain'); paintAi(r && (r.ai || (r.incident || {}).ai || (r.incident || {}).explanation)); }
        catch (e) { aiBox.append(h('p', { class: 'hint' }, 'The AI could not answer: ' + (e.message || e))); }
        askBtn.disabled = false; askBtn.textContent = 'Ask AI again';
      } }, (inc.ai || inc.explanation) ? 'Ask AI again' : 'Ask AI');
      const modes = [['watch', 'Allow and keep watching (recommended)', 'What it did so far is accepted. Aegis keeps learning it and alerts you if it does something new and suspicious.']];
      if (canLimit) modes.push(['limited', 'Allow with limits', 'Choose what it may not do (network, your files). It keeps running and everything it does is logged under Restricted apps.']);
      modes.push(['full', 'Trust fully', 'Never alert on this exact version again. Only for software you know and trust. A new version is checked again.']);
      const radios = V.radios('How should Aegis treat ' + inc.app + '?', 'amode', modes, 'watch');
      const reblock = h('input', { type: 'checkbox', checked: !trustedInstall, disabled: trustedInstall });
      const reblockRow = h('label', { class: 'check' }, reblock, h('span', {}, 'Stop it automatically if it does anything suspicious again',
        h('div', { class: 'hint' }, trustedInstall ? 'Not available: Aegis never suspends verified, installed programs (' + inc.never_contain + '). You still get an alert.' : 'Suspends it and blocks its network even when auto-contain is set to "Ask me".')));
      radios.addEventListener('change', () => { const m = radios.querySelector('input:checked').value; reblockRow.hidden = m === 'full'; });
      const choice = await C.dialog({ title: 'Allow ' + inc.app + '?',
        body: [h('p', { class: 't2' }, inc.summary || 'It did something outside its normal behaviour.'),
          h('h4', { style: 'margin-top:12px' }, 'Is it a real threat?'), aiBox, h('div', {}, askBtn),
          h('p', { class: 'hint' }, 'AI advice can be wrong. Only behaviour details and file metadata are sent, never file contents.'),
          radios, reblockRow],
        actions: [{ label: 'Cancel', value: null, autofocus: true }, { label: 'Continue', kind: 'primary', value: (dlg) => ({ mode: dlg.querySelector('input[name=amode]:checked').value, reblock: reblock.checked && !reblock.disabled }) }] });
      if (!choice) return false;
      if (choice.mode === 'limited') {
        const rule = await A.restrictDialog({ path: inc.path, network: 'block', file_access: 'low_integrity', notes: 'Allowed with limits from incident: ' + inc.app }, { title: 'Allow ' + inc.app + ' with limits', confirm: 'Allow with limits' });
        if (!rule) return false;
        await post(inc.id, 'keep_contained', Object.assign({}, rule, { reblock: choice.reblock }));
        C.toast({ level: 'ok', title: 'Allowed with limits', message: inc.app + ' runs with the limits you chose. Its activity is logged under Restricted apps.' + (choice.reblock ? ' It is stopped again if it does anything suspicious.' : '') });
        return true;
      }
      if (choice.mode === 'full' && !(await C.confirm({ title: 'Trust ' + inc.app + ' fully?', message: 'Aegis will not alert on this version\'s behaviour again. File scans still check it.', facts: C.fileFacts(inc.path, inc.sha256), confirm: 'Trust fully' }))) return false;
      await post(inc.id, 'allow', { mode: choice.mode, reblock: choice.reblock });
      C.toast({ level: 'ok', title: choice.mode === 'full' ? 'Trusted fully' : 'Allowed, still watched', message: inc.app + (choice.mode === 'full' ? '' : choice.reblock ? ': stopped automatically if it does anything suspicious again.' : ': you get an alert if it does something new and suspicious.') });
      return true;
    },
    async remove(inc) {
      if (!(await C.confirm({ title: 'Remove ' + inc.app + '?', message: 'The program file is moved to quarantine. You can restore it later.', facts: C.fileFacts(inc.path, inc.sha256), confirm: 'Move to quarantine', danger: true }))) return false;
      const rm = await post(inc.id, 'remove');
      C.toast({ level: 'ok', title: 'Moved to quarantine', message: inc.app });
      const o = inc.owner_software; const un = rm && rm.uninstall_string;
      if (o && o.name) {
        await C.dialog({ title: 'Uninstall ' + o.name + ' too?', body: [h('p', { class: 't2' }, 'The quarantined file belongs to ' + o.name + (o.publisher ? ' by ' + o.publisher : '') + '. Uninstalling it removes the rest. Windows does the uninstall, so you stay in control.'),
          o.install_location ? h('div', { class: 'dlg-facts mono', style: 'overflow-wrap:anywhere' }, o.install_location) : null,
          un ? h('div', {}, h('div', { class: 'hint' }, 'Uninstall command'), h('div', { class: 'dlg-facts mono', style: 'overflow-wrap:anywhere' }, un)) : null,
          h('a', { class: 'link', href: 'ms-settings:appsfeatures' }, 'Open Windows installed apps')], actions: [{ label: 'Close', value: null, autofocus: true }] });
      }
      return true;
    },
    async restore(inc) {
      if (!(await C.confirm({ title: 'Restore ' + inc.app + '?', message: 'The file is put back and the limits added by this incident are removed.', confirm: 'Restore' }))) return false;
      await post(inc.id, 'restore');
      C.toast({ level: 'ok', title: 'Restored', message: inc.app });
      return true;
    }
  };

  A.views['tools/incidents'] = function (root, args) {
    const id = args[0] ? decodeURIComponent(args[0]) : null;
    if (id) return detail(root, id);
    V.page(root, 'Incidents', V.back.back, async () => V.rows(await A.api.get('/incidents')), (host, list, reload) => {
      const cleanBtn = h('div', { class: 'row' }, V.button('Clean up finished incidents', async () => { if (await A.cleanupHistory({ missing: false, incidents: true })) reload(); }, '', 'trash'));
      if (!list.length) { host.append(V.note(NOTE), cleanBtn, h('div', { class: 'card' }, C.empty('shieldCheck', 'No incidents', 'No program has done anything outside its normal behaviour.'))); return; }
      const q = h('input', { class: 'input', id: 'iq', type: 'search', placeholder: 'Program, path or what it tried' });
      const stSel = h('select', { class: 'input', id: 'is' }, [['', 'Any state'], ['open', 'Needs a decision'], ['done', 'Handled']].map((o) => h('option', { value: o[0] }, o[1])));
      const out = h('div');
      const draw = () => {
        const words = q.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
        const rows = list.filter((r) => {
          if (stSel.value === 'open' && !isOpen(r)) return false;
          if (stSel.value === 'done' && isOpen(r)) return false;
          const hay = [r.app, r.path, r.summary, (r.owner_software || {}).name, (r.ai || r.explanation || {}).summary].join(' ').toLowerCase();
          return words.every((w) => hay.includes(w));
        });
        out.replaceChildren();
        out.append(rows.length ? C.table([
          { h: 'Program', render: (r) => h('div', {}, h('a', { class: 'link cell-main', href: '#/tools/incidents/' + encodeURIComponent(r.id) }, r.app), h('div', { class: 'cell-sub' }, (r.owner_software || {}).name || 'Unknown software')) },
          { h: 'What it tried', cls: 'wrapcell', render: (r) => r.summary || (r.ai || r.explanation || {}).summary || '' },
          { h: 'When', render: (r) => F.dshort(r.time) },
          { h: 'State', render: chip }
        ], rows, { caption: 'Incidents', onRow: (r) => { location.hash = '#/tools/incidents/' + encodeURIComponent(r.id); } })
          : C.empty('search', 'No matches', 'Clear the search or filter to see all ' + list.length + ' incidents.'));
      };
      let tm; q.addEventListener('input', () => { clearTimeout(tm); tm = setTimeout(draw, 200); });
      stSel.addEventListener('change', draw);
      host.append(V.note(NOTE), cleanBtn, V.card('Incidents', [h('div', { class: 'filters' },
        h('div', { class: 'field search' }, h('label', { for: 'iq' }, 'Search'), q), h('div', { class: 'field' }, h('label', { for: 'is' }, 'State'), stSel)), out]));
      draw();
    });
  };

  function detail(root, id) {
    V.page(root, 'Incident', ['Incidents', '#/tools/incidents'], () => A.api.get('/incidents/' + encodeURIComponent(id)), (host, inc, reload) => {
      const o = inc.owner_software || {}; const ai = inc.ai || inc.explanation;
      const st = inc.state;
      const done = async (p) => { if (await p) reload(); };
      const aiHost = h('div', {}, ai ? [h('p', {}, ai.purpose || ai.summary), ai.purpose && ai.summary ? h('p', { class: 't2' }, ai.summary) : null,
        h('p', { class: 'hint', style: 'margin-top:8px' }, [ai.risk ? 'Risk: ' + ai.risk : null, typeof ai.confidence === 'number' ? Math.round(ai.confidence * 100) + '% confidence' : null, ai.provider ? 'Provider: ' + ai.provider : null, ai.recommended_action ? 'Suggests: ' + String(ai.recommended_action).replace('_', ' ') : null].filter(Boolean).join(' · '))] : h('p', { class: 'hint' }, 'No AI explanation yet.'));
      host.append(
        h('section', { class: 'card edge ' + (isOpen(inc) ? 'bad' : st === 'allowed' ? 'ok' : 'warn') }, h('div', { class: 'card-body stack-sm' },
          h('div', { class: 'row wrap' }, h('h2', { style: 'font:400 22px var(--font)' }, inc.app), chip(inc), h('span', { class: 'muted right' }, F.date(inc.time))),
          h('dl', { class: 'kv' },
            h('dt', {}, 'Path'), h('dd', { class: 'mono' }, inc.path),
            h('dt', {}, 'Signer'), h('dd', {}, signer(inc.signer)),
            h('dt', {}, 'Belongs to'), h('dd', {}, o.name ? o.name + (o.publisher ? ', ' + o.publisher : '') : 'No installed software found'),
            h('dt', {}, 'Process ID'), h('dd', {}, String(inc.pid || '–'))),
          h('div', { class: 'row wrap' },
            isOpen(inc) && (!inc.options || inc.options.includes('keep_contained')) ? V.button(inc.contained ? 'Keep contained' : 'Limit it', () => done(A.incident.keep(inc)), 'primary', 'lock') : null,
            isOpen(inc) ? V.button('Allow...', () => done(A.incident.allow(inc))) : null,
            isOpen(inc) && (!inc.options || inc.options.includes('remove')) ? V.button('Remove', () => done(A.incident.remove(inc)), 'danger', 'trash') : null,
            !isOpen(inc) && st !== 'restored' ? V.button('Restore', () => done(A.incident.restore(inc)), '', 'restore') : null))),
        V.card('What it was trying to do', h('ol', { class: 'timeline' }, (inc.timeline || []).map((t) => h('li', {},
          h('div', { class: 'rail', 'aria-hidden': 'true' }, h('i'), h('span')),
          h('div', { class: 'body' }, h('div', { class: 'row wrap' }, h('b', {}, t.action), h('span', { class: 'muted' }, isNaN(new Date(t.time)) ? t.time : new Date(t.time).toLocaleTimeString())), h('div', { class: 'mono t2' }, t.target), t.why ? h('div', { class: 'hint' }, t.why) : null))))),
        V.card('Likely purpose', [aiHost, h('div', {}, V.button('Ask AI again', async () => { await A.api.post('/incidents/' + encodeURIComponent(inc.id) + '/explain'); reload(); }, '', 'cpu')), h('p', { class: 'hint' }, 'An AI explanation is advice and can be wrong. Only details about the behaviour and file metadata are sent, never file contents.')]),
        V.card('What Aegis did', (inc.actions_taken || []).length ? h('ul', { class: 'plain' }, inc.actions_taken.map((a) => h('li', {}, typeof a === 'string' ? a : (a.text || [a.action, a.target].filter(Boolean).join(': ').replace(/_/g, ' ')) + (a.ok === false ? ' (failed)' : '') + (a.undone ? ' (undone)' : '')))) : h('p', { class: 'hint' }, 'No action was taken.')),
        V.note(NOTE));
    });
  }

  A.views['setup/behavior'] = function (root) {
    V.page(root, 'Behaviour protection', ['Setup', '#/setup'], async () => ({
      s: await A.api.get('/behavior/settings'), prof: V.rows(await A.api.get('/behavior/profiles')),
      progs: await A.api.get('/behavior/programs').catch(() => ({ trusted: [], strict: [] }))
    }), (host, { s, prof, progs }, reload) => {
      const cont = s.containment || {}; const base = s.baseline || {}; const watch = s.watch || {};
      const save = async (patch) => { const r = await A.api.put('/behavior/settings', patch); C.toast({ level: 'ok', title: 'Setting saved' }); return r; };
      const mode = V.select([['high_confidence', 'High confidence only'], ['ask', 'Ask me'], ['off', 'Off']], cont.auto || 'ask', { 'aria-label': 'Auto-contain mode', style: 'width:240px' });
      mode.addEventListener('change', () => save({ containment: { auto: mode.value } }).catch(C.errorToast));
      const days = V.input({ type: 'number', min: 0, max: 60, value: base.learning_days != null ? base.learning_days : 7, 'aria-label': 'Learning window in days', style: 'width:96px' });
      days.addEventListener('change', () => { days.value = Math.max(0, Math.min(60, +days.value || 0)); save({ baseline: { learning_days: +days.value } }).catch(C.errorToast); });
      const rel = (watch.reliable || {});
      const forget = async (list, p) => {
        if (!(await C.confirm({ title: 'Forget this choice?', message: p.app + ' goes back to being treated like any other program.', confirm: 'Forget' }))) return;
        await A.api.post('/behavior/programs/forget', { list, path: p.path, sha256: p.sha256 }); reload();
      };
      const progList = (list, title, desc) => {
        const items = progs[list] || [];
        return V.card(title, items.length ? items.map((p) => h('div', { class: 'layer' },
          h('div', { class: 'row wrap' }, h('h4', { style: 'font-size:16px' }, p.app || 'Program'), h('span', { class: 't2' }, p.ts ? F.dshort(new Date(p.ts * 1000).toISOString()) : ''),
            h('div', { class: 'right' }, V.button('Forget', () => forget(list, p).catch(C.errorToast), 'sm'))),
          h('div', { class: 'mono t2', style: 'overflow-wrap:anywhere;font-size:13px' }, p.path))) : h('p', { class: 'hint' }, 'None yet.'), null, desc);
      };
      host.append(V.note(NOTE, true),
        V.card('Containment', [
          V.setting('Auto-contain', 'High confidence only contains clear cases at once and tells you. Ask me waits for your decision. Off only records.', mode),
          V.setting('Learning window (days)', 'How long Aegis watches a new program to learn what is normal for it.', days),
          V.setting('Reliable credential-theft detection (needs administrator)', 'Uses Windows auditing to see which program reads saved passwords and cookies.' + (rel.error === 'needs_admin' || rel.needs_admin ? ' Aegis is not running as administrator.' : ''),
            C.switchEl('Reliable credential-theft detection', !!watch.reliable_mode, async (v) => { await save({ watch: { reliable_mode: v } }); return v; })),
          s.honesty && s.honesty.limits ? h('p', { class: 'hint' }, s.honesty.limits) : null]),
        h('h3', { class: 'section-title' }, 'Programs you decided on'),
        progList('trusted', 'Trusted fully: never alerted on', 'Aegis does not alert on these exact versions.'),
        progList('strict', 'Watched closely: stopped on the next suspicious action', 'These are suspended as soon as they do something suspicious.'),
        V.card('Learned app profiles', prof.length ? C.table([
          { h: 'Program', render: (p) => h('div', {}, h('div', { class: 'cell-main' }, p.app), h('div', { class: 'cell-path', title: p.path }, p.path)) },
          { h: 'Normally', cls: 'wrapcell', render: (p) => { const b = Object.entries(p.baseline || {}).filter((e) => e[1] && e[1].length).map((e) => e[0].replace(/_/g, ' ') + ' (' + e[1].length + ')'); return b.length ? b.join(', ') : (p.runs ? 'Nothing noted yet' : 'Still observing'); } },
          { h: 'State', render: (p) => p.learning ? V.chip('info', 'Learning') : V.chip('ok', 'Learned') },
          { h: '', cls: 'r', render: (p) => V.button('Reset', async () => { if (!(await C.confirm({ title: 'Reset this profile?', message: 'Aegis forgets what is normal for ' + p.app + ' and learns it again.', confirm: 'Reset profile' }))) return; await A.api.post('/behavior/profiles/' + encodeURIComponent(p.id) + '/reset'); reload(); }, 'sm') }
        ], prof, { caption: 'Learned app profiles' }) : h('p', { class: 'hint' }, 'No profiles yet.')));
    });
  };
})();
