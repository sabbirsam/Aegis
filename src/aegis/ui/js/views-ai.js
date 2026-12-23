/* Setup > AI protection: key pool, tests, strategy. Also the per-detection AI actions. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, clear, F } = A.U;
  const C = A.C;
  const V = A.V;

  /* Suggested models per provider. "+ Custom" takes any name, and "Load from provider" asks the provider itself. */
  const P = {
    anthropic: { name: 'Anthropic Claude', hint: 'Claude models from Anthropic.', keyHint: 'Starts with sk-ant-. Create one at console.anthropic.com.', rec: 'claude-opus-5-5',
      models: ['claude-opus-5-5', 'claude-sonnet-5-5', 'claude-haiku-5-5', 'claude-fable-5-2', 'claude-fable-5-1', 'claude-fable-5', 'claude-opus-5', 'claude-sonnet-5', 'claude-opus-4-8', 'claude-opus-4-7', 'claude-opus-4-6', 'claude-sonnet-4-6', 'claude-haiku-4-5'] },
    gemini: { name: 'Google Gemini', hint: 'Gemini models from Google AI Studio.', keyHint: 'Create one at aistudio.google.com.',
      rec: 'gemini-3-flash-preview',
      models: ['gemini-3-flash-preview', 'gemini-3.1-flash-lite', 'gemini-3.5-flash', 'gemini-3.5-flash-lite', 'gemini-3.1-pro-preview', 'gemini-flash-latest'] },
    openai: { name: 'OpenAI', hint: 'GPT models from OpenAI.', keyHint: 'Starts with sk-. Create one at platform.openai.com.', rec: 'gpt-5-mini',
      models: ['gpt-5.1', 'gpt-5', 'gpt-5-mini', 'gpt-5-nano', 'gpt-4.1', 'gpt-4.1-mini', 'gpt-4o', 'gpt-4o-mini', 'o3', 'o4-mini'] },
    openrouter: { name: 'OpenRouter', hint: 'One key for models from many companies.', keyHint: 'Starts with sk-or-. Create one at openrouter.ai.', rec: 'openrouter/auto',
      models: ['openrouter/auto', 'anthropic/claude-sonnet-4.5', 'google/gemini-2.5-flash', 'google/gemini-2.5-pro', 'openai/gpt-5-mini', 'openai/gpt-4o-mini', 'x-ai/grok-4', 'deepseek/deepseek-chat', 'meta-llama/llama-3.3-70b-instruct'] },
    xai: { name: 'xAI Grok', hint: 'Grok models from xAI.', keyHint: 'Starts with xai-. Create one at console.x.ai.', rec: 'grok-4-fast-non-reasoning',
      models: ['grok-4', 'grok-4-fast-reasoning', 'grok-4-fast-non-reasoning', 'grok-3', 'grok-3-mini'] },
    local: { name: 'Local model', hint: 'Runs on this PC (Ollama, LM Studio). Nothing leaves the PC.', keyHint: 'Usually not needed. Leave empty unless your local server asks for one.', rec: 'qwen2.5',
      models: ['llama3.1', 'llama3.2', 'qwen2.5', 'gemma3', 'mistral', 'phi4', 'deepseek-r1'] }
  };
  const ORDER = ['anthropic', 'gemini', 'openai', 'openrouter', 'xai', 'local'];
  const CUSTOM = '__custom__';
  const pname = (p) => (P[p] || { name: p }).name;
  const REC_WHY = 'Recommended for Aegis: answers in a few seconds and gives accurate verdicts on files and programs.';
  const optLabel = (p, m) => (P[p] && P[p].rec === m ? m + '  \u2605 Recommended' : m);
  const PRIVACY = 'Only file metadata is sent (hashes, size, program header facts, import summary, Aegis reasons and a short list of readable strings), never file contents, unless you click "Send file to AI" on one detection.';
  const statusChip = (s) => { const m = { ready: ['ok', 'Ready'], cooling: ['warn', 'Cooling down'], invalid: ['bad', 'Invalid key'], disabled: ['neutral', 'Turned off'] }[s] || ['neutral', F.cap(s || 'unknown')]; return V.chip(m[0], m[1]); };

  /* Step 1 provider, step 2 model (list or custom), step 3 key for that provider only. */
  async function keyDialog(k) {
    let prov = k ? k.provider : 'anthropic';
    let loaded = {};                 // provider -> model ids the provider reported (remembered between keys)
    const loadedAt = {};
    try {
      const cache = await A.api.get('/ai/models/cache');
      Object.keys(cache || {}).forEach((p) => { loaded[p] = cache[p].models || []; loadedAt[p] = cache[p].ts; });
    } catch (e) { /* no cache yet */ }
    const provGrid = h('div', { class: 'provgrid', role: 'radiogroup', 'aria-label': 'AI provider' });
    const label = V.input({ value: k ? k.label : '', placeholder: 'For example: My Claude key' });
    const key = V.input({ type: 'password', class: 'input mono', autocomplete: 'new-password' });
    const base = V.input({ class: 'input mono', value: (k && k.base_url) || '', placeholder: 'http://127.0.0.1:11434/v1' });
    const modelSel = h('select', { class: 'input', 'aria-label': 'Model' });
    const custom = V.input({ class: 'input mono', placeholder: 'Type the exact model name', 'aria-label': 'Custom model name' });
    const loadMsg = h('div', { class: 'hint', 'aria-live': 'polite' });
    const recNote = h('div', { class: 'hint' });
    function showRec() {
      const rec = P[prov].rec;
      clear(recNote);
      if (!rec) return;
      if (modelSel.value === rec) recNote.append(V.chip('ok', 'Recommended'), ' ' + REC_WHY);
      else recNote.append('Not sure? ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); modelSel.value = rec; customF.hidden = true; showRec(); } }, 'Use ' + rec), ' (recommended: fast and accurate for file verdicts).');
    }
    const keyHint = h('div', { class: 'hint' });
    const provHint = h('p', { class: 't2' });
    const keyF = h('div', { class: 'field' }, h('label', { for: 'aikey' }, 'API key'), key, keyHint); key.id = 'aikey';
    let saved = null;  // editing: the stored key stays unless the user chooses to replace it
    if (k && k.key) {
      key.hidden = true;
      saved = h('div', { class: 'row wrap savedkey' }, V.chip('ok', 'Saved'), h('span', { class: 'mono' }, k.key),
        h('span', { class: 't2' }, 'Kept as it is.'),
        V.button('Replace key', () => { saved.remove(); key.hidden = false; keyHint.textContent = 'Type the new key. Leave empty to keep ' + k.key + '. ' + P[prov].keyHint; key.focus(); }, 'sm'));
      keyF.insertBefore(saved, key);
    }
    const baseF = V.field('Server address', base, 'Ollama: http://127.0.0.1:11434/v1. LM Studio: http://127.0.0.1:1234/v1.');
    const customF = V.field('Custom model name', custom, 'Any model the provider offers, even one released after this version of Aegis.');

    const fillModels = (want) => {
      const rec = P[prov].rec;
      const list = Array.from(new Set([].concat(rec ? [rec] : [], loaded[prov] || [], P[prov].models)));
      clear(modelSel);
      const opt = (m) => h('option', { value: m }, optLabel(prov, m));
      if (rec) modelSel.append(h('optgroup', { label: 'Recommended' }, [opt(rec)]));
      const got = (loaded[prov] || []).filter((m) => m !== rec);
      if (got.length) modelSel.append(h('optgroup', { label: 'Loaded from ' + P[prov].name }, got.map(opt)));
      const rest = P[prov].models.filter((m) => m !== rec && !got.includes(m));
      if (rest.length) modelSel.append(h('optgroup', { label: 'Suggested' }, rest.map(opt)));
      modelSel.append(h('option', { value: CUSTOM }, '+ Add custom model...'));
      if (want && list.includes(want)) modelSel.value = want;
      else if (want) { modelSel.value = CUSTOM; custom.value = want; }
      else modelSel.value = list[0];
      customF.hidden = modelSel.value !== CUSTOM;
      showRec();
    };
    modelSel.addEventListener('change', () => { customF.hidden = modelSel.value !== CUSTOM; if (!customF.hidden) custom.focus(); showRec(); });

    const setProv = (p, keepModel) => {
      prov = p;
      provGrid.querySelectorAll('button').forEach((b) => b.setAttribute('aria-checked', String(b.dataset.p === p)));
      provHint.textContent = P[p].hint;
      keyHint.textContent = (k && k.key ? 'The saved key is used. ' : '') + P[p].keyHint + ' Stored encrypted for your Windows account.';
      key.placeholder = p === 'local' ? 'Optional' : 'Paste your ' + P[p].name + ' key';
      keyF.querySelector('label').textContent = p === 'local' ? 'API key (optional)' : P[p].name + ' API key';
      baseF.hidden = p !== 'local';
      loadMsg.textContent = (loaded[p] && loaded[p].length) ? loaded[p].length + ' models loaded from ' + P[p].name + (loadedAt[p] ? ' on ' + new Date(loadedAt[p] * 1000).toLocaleDateString() : '') + '. Load again to refresh.' : '';
      if (!k && (!label.value.trim() || ORDER.some((o) => label.value === P[o].name))) label.value = P[p].name;
      fillModels(keepModel);
    };
    ORDER.forEach((p) => provGrid.append(h('button', { type: 'button', role: 'radio', 'data-p': p, disabled: !!k && p !== prov,
      onclick: () => setProv(p) }, h('strong', {}, P[p].name))));

    const loadBtn = V.button('Load models from provider', async () => {
      loadMsg.textContent = 'Asking ' + P[prov].name + '...';
      const body = key.value.trim() || !k ? { provider: prov, key: key.value.trim(), base_url: prov === 'local' ? base.value.trim() : '' } : { key_id: k.id };
      let r;  // without a typed key, Aegis uses a key already saved for this provider
      try { r = await A.api.post('/ai/models', body); }
      catch (e) { loadMsg.textContent = e.message || 'Could not load models.'; if (!body.key) key.focus(); return; }
      if (r.error) { loadMsg.textContent = 'Could not load models: ' + r.error; return; }
      loaded[prov] = r.models || []; loadedAt[prov] = Date.now() / 1000;
      const cur = modelSel.value === CUSTOM ? custom.value.trim() : modelSel.value;
      fillModels(cur);
      loadMsg.textContent = loaded[prov].length + ' models found for this key.';
    }, 'sm', 'download');

    setProv(prov, k ? k.model : '');
    const modelValue = () => (modelSel.value === CUSTOM ? custom.value.trim() : modelSel.value);
    return C.dialog({
      title: k ? 'Edit AI key' : 'Add AI key',
      body: [
        h('div', { class: 'field' }, h('label', {}, '1. Choose a provider'), provGrid, provHint),
        h('div', { class: 'field' }, h('label', { for: 'aimodel' }, '2. Choose a model'), (modelSel.id = 'aimodel', modelSel), recNote, h('div', { class: 'row wrap' }, loadBtn), loadMsg),
        customF,
        h('div', { class: 'field' }, h('label', {}, '3. Enter the key')), keyF, baseF,
        V.field('Name for this key', label),
        V.note(PRIVACY)],
      actions: [{ label: 'Cancel', value: null }, { label: 'Save key', kind: 'primary', validate: () => {
        if (!modelValue()) { (modelSel.value === CUSTOM ? custom : modelSel).focus(); return false; }
        if (!k && prov !== 'local' && !key.value.trim()) { key.focus(); return false; }
        if (prov === 'local' && !base.value.trim()) { base.focus(); return false; }
        if (!label.value.trim()) label.value = P[prov].name;
        return true;
      }, value: () => {
        const b = { provider: prov, label: label.value.trim(), model: modelValue() };
        if (key.value.trim()) b.key = key.value.trim();
        else if (!k && prov === 'local') b.key = '';
        if (prov === 'local') b.base_url = base.value.trim();
        key.value = '';
        return b;
      } }],
      onOpen: () => (k ? label : provGrid.querySelector('[aria-checked="true"]')).focus()
    });
  }

  A.views['setup/ai'] = function (root) {
    let results = null;
    V.page(root, 'AI protection', ['Setup', '#/setup'], async () => ({
      keys: (await A.api.get('/ai/keys')).keys || [],
      s: await A.api.get('/ai/settings'),
      usage: await A.api.get('/ai/usage').catch(() => null)
    }), (host, { keys, s, usage }, reload) => {
      const save = async (patch) => { Object.assign(s, patch); await A.api.put('/ai/settings', s); C.toast({ level: 'ok', title: 'AI settings saved' }); };
      const safe = (p) => p.catch((e) => C.errorToast(e));

      const test = async (k) => { const r = await A.api.post('/ai/keys/' + encodeURIComponent(k.id) + '/test'); C.toast({ level: r.ok ? 'ok' : 'bad', title: r.ok ? k.label + ' works' : k.label + ' failed', message: r.ok ? r.latency_ms + ' ms, ' + (r.model || k.model) : r.error }); reload(); };
      const testAll = async () => { const r = await A.api.post('/ai/test-all'); results = r.results || []; reload(); };
      const toggle = async (k) => { await A.api.put('/ai/keys/' + encodeURIComponent(k.id), { enabled: !k.enabled }); reload(); };
      const edit = async (k) => { const b = await keyDialog(k); if (!b) return; if (k) await A.api.put('/ai/keys/' + encodeURIComponent(k.id), b); else await A.api.post('/ai/keys', b); reload(); };
      const remove = async (k) => { if (!(await C.confirm({ title: 'Delete this key?', message: k.label + ' (' + k.key + ') is removed from this PC. The key stays valid at the provider until you revoke it there.', confirm: 'Delete key', danger: true }))) return; await A.api.del('/ai/keys/' + encodeURIComponent(k.id)); reload(); };

      const keyRow = (k) => h('div', { class: 'layer' },
        h('div', { class: 'row wrap' }, h('h4', { style: 'font-size:16px' }, k.label), h('span', { class: 't2' }, pname(k.provider)), statusChip(k.status),
          h('div', { class: 'right row' }, V.button('Test', () => test(k), 'sm'), V.button(k.enabled ? 'Turn off' : 'Turn on', () => toggle(k), 'sm'), V.button('Edit', () => edit(k), 'sm'), V.button('Delete', () => remove(k), 'sm'))),
        h('div', { class: 'row wrap t2', style: 'font-size:14px' },
          h('span', { class: 'mono' }, k.provider === 'local' && /^no-…/.test(k.key) ? 'No key needed' : k.key), h('span', { class: 'mono' }, k.model || 'default model'),
          h('span', {}, 'Today: ' + F.num((k.today && k.today.requests) || 0) + ' requests, ' + F.num((k.today && k.today.failures) || 0) + ' failures'),
          h('span', {}, 'Cooldown: ' + (k.status === 'cooling' && k.cooldown_until ? 'until ' + new Date(k.cooldown_until * 1000).toLocaleTimeString() : 'none'))),
        k.last_error ? h('div', { class: 'hint' }, 'Last error: ' + k.last_error) : null);

      const strategy = h('div', { class: 'seg', role: 'group', 'aria-label': 'Key strategy' }, [['failover', 'Failover'], ['round_robin', 'Round robin']].map((o) => h('button', { type: 'button', 'aria-pressed': String(s.strategy === o[0]), onclick: (e) => safe(save({ strategy: o[0] }).then(() => { strategy.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', 'false')); e.target.setAttribute('aria-pressed', 'true'); })) }, o[1])));
      const sw = (key, name, desc) => V.setting(name, desc, C.switchEl(name, !!s[key], async (v) => { await save({ [key]: v }); return v; }));

      host.append(V.note(PRIVACY),
        usage ? h('p', { class: 't2' }, 'Today: ' + F.num((usage.today || {}).requests || 0) + ' AI requests, ' + F.num((usage.today || {}).failures || 0) + ' failures.') : '',
        V.card('API keys', keys.length ? keys.map(keyRow) : C.empty('cpu', 'No AI keys yet', 'Aegis works without them. Add a key to get a second opinion on suspicious files.'),
          [V.button('Test all', testAll, '', 'play'), V.button('Add key', () => edit(null), 'primary', 'plus')]),
        results ? V.card('Test results', C.table([
          { h: 'Key', render: (r) => r.label || r.id }, { h: 'Provider', render: (r) => pname(r.provider) }, { h: 'Model', render: (r) => r.model || '–' },
          { h: 'Result', render: (r) => V.chip(r.ok ? 'ok' : 'bad', r.ok ? 'OK' : 'Failed') },
          { h: 'Latency', cls: 'r', render: (r) => r.latency_ms != null ? r.latency_ms + ' ms' : '–' },
          { h: 'Error', cls: 'wrapcell', render: (r) => r.error || '' }
        ], results, { caption: 'Key test results' })) : '',
        V.card('How keys are chosen', [strategy, h('p', { class: 'hint' }, 'Failover uses the first working key in order. Round robin takes turns. A key that hits its limit cools down and the next one is used at once. Each key uses the model you chose for it.')]),
        V.card('Automatic analysis', [
          sw('auto_analyze', 'Suspicious detections', 'Ask the AI about files the local layers marked Suspicious.'),
          sw('auto_analyze_unsigned', 'New unsigned programs and scripts', 'Also ask about newly arrived executables without a signature. Uses more requests.'),
          sw('send_content_allowed', 'Allow sending a file', 'Lets you use "Send file to AI" on one detection. Nothing is sent until you click it, and you are asked each time.'),
          h('p', { class: 'hint' }, 'AI verdicts are advice only. The AI alone never deletes or quarantines a file.')]));
    });
  };

  /* Buttons in the detection drawer. */
  C.aiActions = function (f) {
    const out = h('div', { 'aria-live': 'polite' });
    const ask = async (content) => {
      if (content && !(await C.confirm({ title: 'Send this file to AI?', message: 'The contents of this one file are uploaded to your AI provider. It may contain private information.', facts: C.fileFacts(f.path, f.sha256), confirm: 'Send file' }))) return;
      clear(out);
      try {
        const r = await A.api.post('/ai/analyze', { detection_id: f.id, include_content: content });
        if (r.status === 'ok' && r.result) out.append(C.aiSummary(r.result));
        else out.append(h('p', { class: 't2' }, r.message || ({ no_keys: 'No AI key is set up. Add one in Setup, AI protection.', no_verdict: 'The AI could not give a verdict for this file.', unavailable: 'The AI is not available right now.' })[r.status] || 'No answer from the AI.'));
      } catch (e) {
        if (e && e.status === 403) out.append(h('p', { class: 't2' }, 'Sending a file is turned off. Turn on "Allow sending a file" in Setup, AI protection.'));
        else C.errorToast(e);
      }
    };
    return h('div', { class: 'stack-sm' }, h('div', { class: 'row wrap' }, V.button('Ask AI (metadata only)', () => ask(false), 'sm', 'cpu'), V.button('Send file to AI', () => ask(true), 'sm', 'upload')), out);
  };
})();
