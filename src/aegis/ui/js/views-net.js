/* Tools > Browser protection, Privacy connection, Email scanning. */
(function () {
  'use strict';
  const A = window.Aegis;
  const { h, icon, clear, F } = A.U;
  const C = A.C;
  const V = A.V;
  const fact = (l, v) => h('div', {}, h('div', { class: 'label' }, l), h('div', { class: 'v', style: 'overflow-wrap:anywhere' }, v));

  A.views['tools/browser'] = function (root) {
    let timer = null;
    V.page(root, 'Browser protection', V.back.back, () => A.api.get('/browser/status'), (host, s, reload) => {
      const paired = Array.isArray(s.paired) ? s.paired : [];
      const codeHost = h('div', { 'aria-live': 'polite' });
      const pair = async () => {
        const r = await A.api.post('/browser/pair/start');
        const until = Date.now() + (r.expires_in || 300) * 1000; clearInterval(timer);
        const t = h('p', { class: 'hint' });
        const tick = () => { if (!t.isConnected) { clearInterval(timer); return; } const left = Math.round((until - Date.now()) / 1000); t.textContent = left > 0 ? 'Expires in ' + F.dur(left) : 'Expired. Get a new code.'; if (left <= 0) clearInterval(timer); };
        clear(codeHost); codeHost.append(h('div', { class: 'big-code' }, r.code), t); tick(); timer = setInterval(tick, 1000);
      };
      const remove = async (p) => {
        if (!(await C.confirm({ title: 'Remove this browser?', body: (p.name || 'This browser') + ' will stop being checked until you pair it again.', confirm: 'Remove', danger: true }))) return;
        await A.api.del('/browser/pair/' + encodeURIComponent(p.extension_id)); reload();
      };
      const folder = s.extension_dir || 'the "extension" folder next to AegisShield.exe';
      const steps = (name, url) => V.card('Add to ' + name, h('ol', { class: 'steps' },
        h('li', {}, 'Open ', h('span', { class: 'mono' }, url), ' in ' + name + '.'),
        h('li', {}, 'Turn on Developer mode.'),
        h('li', {}, 'Choose Load unpacked and select ', h('span', { class: 'mono' }, folder), '.'),
        h('li', {}, 'Click Get pairing code below, then enter it in the Aegis Shield extension settings.')));
      host.append(
        h('section', { class: 'card edge ' + (paired.length ? 'ok' : 'warn') }, h('div', { class: 'card-body' },
          h('h2', { style: 'font:400 20px var(--font)' }, paired.length ? (paired.length === 1 ? '1 browser connected' : paired.length + ' browsers connected') : 'No browser connected'),
          h('p', { class: 't2' }, paired.length ? 'Addresses and downloads from these browsers are checked.' : 'Add the extension and pair it to protect browsing.'),
          s.enabled === false ? V.note('Browser protection is turned off.', true) : null,
          s.listening === false ? V.note('The extension connection is not listening. Restart Aegis Shield.', true) : null)),
        paired.length ? V.card('Connected browsers', paired.map((p) => V.setting(p.name || p.extension_id, (p.last_seen ? 'Last contact ' + F.ago(p.last_seen) : 'No contact yet'), V.button('Remove', () => remove(p), 'danger')))) : '',
        V.card('Pairing code', [h('p', { class: 't2' }, 'The code works once and expires after 5 minutes. It connects the extension to Aegis on this PC only.'), codeHost, h('div', {}, V.button('Get pairing code', pair, 'primary'))]),
        trustedCard(),
        h('div', { class: 'grid g2' }, steps('Chrome', 'chrome://extensions'), steps('Edge', 'edge://extensions')),
        V.note('Home editions of Windows do not let a program install an extension silently, so you add it once yourself. No browsing history is stored or sent anywhere else.'));
    });
    return () => clearInterval(timer);
  };

  /* Trusted sites: never checked or warned about, in the browser extension and in Aegis. Same list as Setup, Web protection. */
  function trustedCard() {
    const listHost = h('div', { class: 'stack-sm' });
    const input = h('input', { class: 'input mono', placeholder: 'example.com', 'aria-label': 'Site to trust', style: 'flex:1' });
    const draw = async () => {
      let items = [];
      try { items = (await A.api.get('/browser/trusted')).items || []; } catch (e) { listHost.replaceChildren(C.errorBox(e, draw)); return; }
      listHost.replaceChildren(items.length ? C.table([
        { h: 'Site', render: (d) => h('span', { class: 'mono' }, d) },
        { h: 'Covers', render: (d) => h('span', { class: 't2' }, d + ' and every subdomain') },
        { h: '', cls: 'r', render: (d) => h('button', { class: 'btn sm', type: 'button', 'aria-label': 'Stop trusting ' + d, onclick: async () => {
          try { await A.api.post('/browser/untrust', { domain: d }); C.toast({ level: 'ok', title: 'No longer trusted', message: d }); draw(); } catch (e) { C.errorToast(e); } } }, 'Remove') }
      ], items, { caption: 'Trusted sites' }) : h('p', { class: 'hint' }, 'No trusted sites. Every site is checked.'));
    };
    const add = async () => {
      const v = input.value.trim(); if (!v) { input.focus(); return; }
      try { const r = await A.api.post('/browser/trust', { domain: v }); input.value = ''; C.toast({ level: 'ok', title: 'Site trusted', message: r.domain + ' and its subdomains' }); draw(); } catch (e) { C.errorToast(e); }
    };
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); add(); } });
    draw();
    return V.card('Trusted sites', [
      h('p', { class: 't2' }, 'Aegis never checks or warns about these sites or anything under them. Trusting example.com also covers shop.example.com. Downloads from them are still scanned for malware. You can also trust a site from the extension: its toolbar button, or "I know this site is safe" on a warning page.'),
      h('div', { class: 'row' }, input, V.button('Trust site', add, 'primary')), listHost]);
  }

  A.views['tools/privacy'] = function (root) {
    let timer = null, alive = true, country = null, proxy = null;
    const reload = V.page(root, 'Privacy connection', V.back.back, async () => ({ s: await A.api.get('/privacy/status'), countries: V.rows(await A.api.get('/privacy/countries').catch(() => [])) }), (host, { s, countries }) => {
      clearTimeout(timer);
      const busy = s.state === 'connecting' || s.state === 'installing';
      const on = s.state === 'connected';
      if (country === null) country = s.country || '';
      if (proxy === null) proxy = s.system_proxy_requested !== false;
      if (busy && alive) timer = setTimeout(reload, 1500);
            const cname = (cc) => { const c = countries.find((x) => x.code.toLowerCase() === String(cc || '').toLowerCase()); return c ? c.name : String(cc || '').toUpperCase() || '–'; };
      const sel = V.select([['', 'Any country (fastest)']].concat(countries.filter((c) => c.code).map((c) => [c.code, c.name])), country, { style: 'max-width:320px' });
      sel.addEventListener('change', () => { country = sel.value; });
      const sw = C.switchEl('Set as Windows system proxy', proxy, async (v) => { proxy = v; return v; });
      const connect = async () => { await A.api.post('/privacy/connect', { country: country || null, system_proxy: proxy }); reload(); };
      const title = { not_installed: 'Tor is not installed', error: 'Tor could not connect', installing: 'Downloading and verifying Tor', connecting: 'Connecting', connected: 'Connected through Tor', disconnected: 'Not connected' }[s.state] || F.cap(s.state);
      host.append(
        h('section', { class: 'card edge ' + (on ? 'ok' : 'warn') }, h('div', { class: 'card-body stack-sm' },
          h('h2', { style: 'font:400 20px var(--font)', role: 'status' }, title),
          s.error ? V.note(s.error, true) : null,
          busy && s.state === 'connecting' ? h('div', { class: 'meter', role: 'progressbar', 'aria-valuenow': String(s.bootstrap || 0), 'aria-label': title }, h('i', { style: 'width:' + Number(s.bootstrap || 0) + '%' })) : null,
          busy && s.state === 'connecting' ? h('p', { class: 'hint' }, 'Starting Tor: ' + (s.bootstrap || 0) + '%') : null,
          h('div', { class: 'facts', style: 'margin:0' }, fact('Exit IP address', s.exit_ip || '–'), fact('Exit country', s.exit_country ? cname(s.exit_country) : '–'), fact('System proxy', s.system_proxy && on ? 'On' : (s.system_proxy_requested && on ? 'Requested, not applied' : 'Off')), fact('Local SOCKS port', s.socks || '–')))),
        !s.installed ? V.card('Install Tor', [
          h('p', { class: 't2' }, 'Downloads the official Tor Expert Bundle over HTTPS and checks its published SHA-256 before use.'),
          h('div', {}, V.button(s.state === 'installing' ? 'Installing' : 'Download and install', async () => { await A.api.post('/privacy/install'); reload(); }, 'primary', 'download'))])
          : V.card('Connection', [V.field('Exit country', sel, 'Choosing a country limits Tor to fewer relays and can be slower.'),
            V.setting('Set as Windows system proxy', 'Programs that follow the Windows proxy use Tor. Your previous proxy settings are restored on disconnect.', sw),
            h('div', { class: 'row wrap' }, on ? V.button('Reconnect', connect) : V.button('Connect', connect, 'primary'), on || s.state === 'connecting' ? V.button('Disconnect', async () => { await A.api.post('/privacy/disconnect'); reload(); }) : null)]),
        V.card('Good to know', h('ul', { class: 'plain' }, (s.notes && s.notes.length ? s.notes : ['Tor is slower than a normal connection.', 'Only programs that use the proxy are covered. Others connect directly.']).map((t) => h('li', {}, t)))),
        V.card('Your own VPN', (s.vpn || []).length ? (s.vpn).map((v) => V.setting(v.name, v.path, V.button('Open', async () => { await A.api.post('/privacy/vpn/open', { id: v.id }); }))) : h('p', { class: 'hint' }, 'No WireGuard or OpenVPN installation was found.')));
    });
    return () => { alive = false; clearTimeout(timer); };
  };

  A.views['tools/mail'] = function (root) {
    let last = null;
    V.page(root, 'Email scanning', V.back.back, () => A.api.get('/mail/status'), (host, s, reload) => {
      const path = V.input({ class: 'input mono', placeholder: 'C:\\Users\\You\\Downloads\\message.eml', value: last ? last.path : '' });
      const scan = async () => { if (!path.value.trim()) { path.focus(); return; } const r = await A.api.post('/mail/scan', { path: path.value.trim() }); last = { path: path.value.trim(), r }; reload(); };
      const items = last ? (last.r.items || (last.r.path ? [last.r] : [])) : [];
      const flagged = items.filter((t) => t.verdict && t.verdict !== 'clean');
      const recent = s.recent || [];
      host.append(
        V.card('Status', h('div', { class: 'facts', style: 'margin:0' }, fact('Real-time watching', s.realtime ? 'On' : 'Off'), fact('Messages checked', F.num(s.scanned || 0)), fact('Threats found', F.num(s.threats || 0)), fact('Watched folders', (s.watched || []).join(', ') || '–'))),
        (s.notes || []).length ? V.card('Good to know', h('ul', { class: 'plain' }, s.notes.map((t) => h('li', {}, t)))) : '',
        recent.length ? V.card('Recent warnings', C.table([{ h: 'Message', cls: 'wrapcell', render: (t) => h('span', { class: 'mono' }, t.path) }, { h: 'Verdict', render: (t) => C.verdictChip(t.verdict) }, { h: 'When', render: (t) => F.ago(t.ts) }], recent, { caption: 'Recent mail warnings' })) : '',
        V.card('Scan a message or folder', [V.field('Path to an .eml file or folder', path), h('div', {}, V.button('Scan', scan, 'primary', 'search'))]),
        last ? V.card('Result', [h('p', { class: 't2' }, F.num(last.r.scanned != null ? last.r.scanned : items.length) + ' message(s) scanned. Overall: ' + F.cap(last.r.verdict || 'clean') + '.'),
          flagged.length ? C.table([{ h: 'Message', cls: 'wrapcell', render: (t) => h('span', { class: 'mono' }, t.path) }, { h: 'Verdict', render: (t) => C.verdictChip(t.verdict) }, { h: 'Why', cls: 'wrapcell', render: (t) => (t.reasons || []).join(' ') }], flagged, { caption: 'Mail threats' }) : V.note('Nothing harmful was found.')]) : '');
    });
  };
})();
