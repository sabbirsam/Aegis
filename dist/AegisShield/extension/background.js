import { api, matchBlocklist, isLocal, refreshBlocklist, trustedList, isTrustedHost, setTrusted, parentDomain } from "./common.js";

const latest = new Map(); // tabId -> address being loaded (memory only)
let queue = Promise.resolve();
const serial = (fn) => (queue = queue.then(fn).catch(() => {})); // one storage update at a time

const session = async (key, fallback) => (await chrome.storage.session.get(key))[key] ?? fallback;

async function setConnection(connection) {
  await chrome.storage.session.set({ connection });
  await paintBadge();
}

async function paintBadge() {
  const pending = await session("downloads", []);
  const connection = await session("connection", "ok");
  let text = "";
  let color = "#0b8f9a";
  if (pending.length) { text = String(pending.length); color = "#d32f2f"; }
  else if (connection !== "ok") { text = "off"; color = "#777c80"; }
  await chrome.action.setBadgeBackgroundColor({ color });
  await chrome.action.setBadgeText({ text });
}

/** Ask the app; fall back to the cached blocklist when it is not reachable. */
async function checkUrl(url) {
  try {
    const result = await api("check-url", { url });
    await setConnection("ok");
    return result;
  } catch (err) {
    await setConnection(err.message === "unpaired" ? "unpaired" : "offline");
    let host = "";
    try { host = new URL(url).hostname; } catch { /* ignore */ }
    if (isTrustedHost(await trustedList(), host)) return { verdict: "clean", trusted: true, reasons: [] };  // app not reachable: use the saved trusted list
    const { blocklist } = await chrome.storage.local.get("blocklist");
    const hit = matchBlocklist(blocklist, url);
    return hit
      ? { verdict: "malicious", reasons: [`${hit} is on the known-bad list (saved copy; Aegis Shield is not connected).`] }
      : { verdict: "unknown", reasons: [] };
  }
}

chrome.webNavigation.onBeforeNavigate.addListener(async ({ tabId, frameId, url }) => {
  if (frameId !== 0 || !/^https?:/i.test(url)) return;
  latest.set(tabId, url);
  if (isLocal(url)) return;
  const host = new URL(url).hostname.toLowerCase();
  if ((await session("allowed", [])).includes(host)) return;
  const result = await checkUrl(url.split("#")[0]);
  if (latest.get(tabId) !== url) return; // the user already went elsewhere
  if (result.verdict === "malicious") {
    const id = crypto.randomUUID();
    await chrome.storage.session.set({ [`block:${id}`]: { url, host, tabId, reasons: result.reasons || [] } });
    await chrome.tabs.update(tabId, { url: chrome.runtime.getURL(`warning.html?id=${id}`) });
  } else if (result.verdict === "suspicious") {
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#a86a00" });
    await chrome.action.setBadgeText({ tabId, text: "!" });
    await chrome.action.setTitle({ tabId, title: `Aegis Shield: be careful. ${(result.reasons || [])[0] || ""}` });
  }
});

// The last two pages per tab, kept in memory only, so "Go back" has somewhere safe to go.
chrome.webNavigation.onCommitted.addListener(({ tabId, frameId, url }) => {
  if (frameId !== 0 || !/^https?:/i.test(url)) return;
  serial(async () => {
    const trail = await session(`trail:${tabId}`, []);
    await chrome.storage.session.set({ [`trail:${tabId}`]: [url, ...trail.filter((u) => u !== url)].slice(0, 3) });
  });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  latest.delete(tabId);
  chrome.storage.session.remove(`trail:${tabId}`);
});

// ---------------------------------------------------------------- downloads
function saveDownload(entry) {
  return serial(async () => {
    const list = (await session("downloads", [])).filter((d) => d.id !== entry.id);
    await chrome.storage.session.set({ downloads: [...list, entry].slice(-20) });
    await paintBadge();
  });
}

function dropDownload(id) {
  chrome.notifications.clear(`dl:${id}`);
  return serial(async () => {
    const list = (await session("downloads", [])).filter((d) => d.id !== id);
    await chrome.storage.session.set({ downloads: list });
    await paintBadge();
  });
}

function notify(entry) {
  const done = entry.phase === "done";
  chrome.notifications.create(`dl:${entry.id}`, {
    type: "basic",
    iconUrl: "icons/128.png",
    title: entry.verdict === "malicious" ? "Dangerous download" : "Check this download",
    message: `${entry.name}\n${entry.reason}`,
    buttons: done ? [{ title: "Delete file" }, { title: "Keep file" }]
      : [{ title: "Pause download" }, { title: "Let it finish" }],
    requireInteraction: true,
  });
}

async function downloadAction(id, action) {
  if (action === "delete") {
    try { await chrome.downloads.removeFile(id); } catch { /* already gone */ }
    await chrome.downloads.erase({ id });
  } else if (action === "pause") {
    try { await chrome.downloads.pause(id); } catch { return; }
    const entry = (await session("downloads", [])).find((d) => d.id === id);
    if (entry) await saveDownload({ ...entry, phase: "paused" });
    return;
  } else if (action === "resume") {
    try { await chrome.downloads.resume(id); } catch { /* finished or cancelled */ }
  } else if (action === "cancel") {
    try { await chrome.downloads.cancel(id); } catch { /* finished */ }
    await chrome.downloads.erase({ id });
  }
  await dropDownload(id);
}

const fileName = (path) => (path || "").split(/[\\/]/).pop() || "download";

chrome.downloads.onCreated.addListener(async (item) => {
  const url = item.finalUrl || item.url;
  if (item.state !== "in_progress" || !/^https?:/i.test(url) || isLocal(url)) return;
  const result = await checkUrl(url);
  if (result.verdict !== "malicious") return;
  const [now] = await chrome.downloads.search({ id: item.id });
  if (!now || now.state !== "in_progress") return;
  const entry = { id: item.id, name: fileName(now.filename || new URL(url).pathname), verdict: "malicious",
    phase: "active", reason: (result.reasons || [])[0] || "It comes from a dangerous site." };
  await saveDownload(entry);
  notify(entry);
});

chrome.downloads.onChanged.addListener(async (delta) => {
  if (delta.state?.current !== "complete") return;
  const [item] = await chrome.downloads.search({ id: delta.id });
  if (!item?.filename) return;
  const url = item.finalUrl || item.url;
  let result;
  try {
    result = await api("check-download", { path: item.filename, url: /^https?:/i.test(url) ? url : null }, 30000);
    await setConnection("ok");
  } catch (err) {
    await setConnection(err.message === "unpaired" ? "unpaired" : "offline");
    let dhost = "";
    try { dhost = new URL(url).hostname; } catch { /* ignore */ }
    if (isTrustedHost(await trustedList(), dhost)) return;
    const { blocklist } = await chrome.storage.local.get("blocklist");
    if (!matchBlocklist(blocklist, url)) return;
    result = { verdict: "malicious", reasons: ["It came from a site on the known-bad list. The file was not scanned."] };
  }
  if (result.verdict !== "malicious" && result.verdict !== "suspicious") return;
  const entry = { id: item.id, name: fileName(item.filename), verdict: result.verdict, phase: "done",
    reason: (result.reasons || [])[0] || "Aegis Shield flagged this file." };
  await saveDownload(entry);
  notify(entry);
});

chrome.notifications.onButtonClicked.addListener(async (nid, index) => {
  if (!nid.startsWith("dl:")) return;
  const id = Number(nid.slice(3));
  const entry = (await session("downloads", [])).find((d) => d.id === id);
  if (!entry) return;
  if (entry.phase === "done") await downloadAction(id, index === 0 ? "delete" : "keep");
  else await downloadAction(id, index === 0 ? "pause" : "keep");
});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return false;
  if (msg.type === "download") downloadAction(msg.id, msg.action).then(() => reply({ ok: true }));
  else if (msg.type === "setTrusted") {  // from the popup
    setTrusted(msg.domain, msg.on).then((saved) => reply({ ok: true, saved }));
  } else if (msg.type === "trust") {     // from the warning page: always trust this site or its whole domain
    (async () => {
      const block = await session(`block:${msg.id}`, null);
      if (!block) { reply({ ok: false }); return; }
      const domain = msg.scope === "domain" ? parentDomain(block.host) : block.host;
      const saved = await setTrusted(domain, true);
      await chrome.tabs.update(sender.tab.id, { url: block.url });
      reply({ ok: true, saved });
    })();
  } else if (msg.type === "goBack" || msg.type === "proceed") {
    (async () => {
      const block = await session(`block:${msg.id}`, null);
      if (!block) {
        await chrome.tabs.update(sender.tab.id, { url: "chrome://newtab/" });
      } else if (msg.type === "proceed") {
        const allowed = await session("allowed", []);
        await chrome.storage.session.set({ allowed: [...new Set([...allowed, block.host])] });
        await chrome.tabs.update(sender.tab.id, { url: block.url });
      } else {
        const trail = await session(`trail:${sender.tab.id}`, []);
        const safe = trail.find((u) => new URL(u).hostname.toLowerCase() !== block.host);
        await chrome.tabs.update(sender.tab.id, { url: safe || "chrome://newtab/" });
      }
      reply({ ok: true });
    })();
  } else return false;
  return true;
});

chrome.alarms.onAlarm.addListener((alarm) => { if (alarm.name === "blocklist") refreshBlocklist(); });
chrome.runtime.onStartup.addListener(() => { refreshBlocklist(); });
chrome.runtime.onInstalled.addListener(({ reason }) => {
  chrome.alarms.create("blocklist", { periodInMinutes: 360 });
  if (reason === "install") chrome.runtime.openOptionsPage();
});
