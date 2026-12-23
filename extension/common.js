// Shared by the service worker and the extension pages. No remote code, no telemetry.
export const PORTS = [8765, 8766, 8767, 8768, 8769];
const VERIFY_MS = 60000;

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

/** HMAC the app must return to prove it holds (the hash of) our pairing token. */
export async function expectedProof(token, nonce) {
  const keyBytes = await crypto.subtle.digest("SHA-256", enc.encode(token));
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(nonce)));
}

async function ping(port, token) {
  const nonce = crypto.randomUUID();
  const url = `http://127.0.0.1:${port}/api/browser/ping?nonce=${nonce}&extension_id=${chrome.runtime.id}`;
  const res = await fetch(url, { signal: AbortSignal.timeout(1500), credentials: "omit" });
  if (!res.ok) return false;
  const data = await res.json();
  if (data.app !== "aegis-shield") return false;
  return !token || data.proof === (await expectedProof(token, nonce));
}

export async function findPort(token, force = false) {
  const { server } = await chrome.storage.session.get("server");
  if (!force && server && server.token === Boolean(token) && Date.now() - server.at < VERIFY_MS) return server.port;
  const order = server ? [server.port, ...PORTS.filter((p) => p !== server.port)] : PORTS;
  for (const port of order) {
    try {
      if (await ping(port, token)) {
        await chrome.storage.session.set({ server: { port, at: Date.now(), token: Boolean(token) } });
        return port;
      }
    } catch { /* nothing listening there */ }
  }
  await chrome.storage.session.remove("server");
  return null;
}

export async function getToken() {
  return (await chrome.storage.local.get("token")).token || null;
}

/** Call the app as a paired extension. Throws "unpaired", "offline" or "http-<status>". */
export async function api(path, body, timeout = 4000) {
  const token = await getToken();
  if (!token) throw new Error("unpaired");
  const port = await findPort(token);
  if (!port) throw new Error("offline");
  let res;
  try {
    res = await fetch(`http://127.0.0.1:${port}/api/browser/${path}`, {
      method: body ? "POST" : "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        "X-Aegis-Extension": chrome.runtime.id,
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      credentials: "omit",
      signal: AbortSignal.timeout(timeout),
    });
  } catch {
    await chrome.storage.session.remove("server");
    throw new Error("offline");
  }
  if (res.status === 401) throw new Error("unpaired");
  if (!res.ok) throw new Error(`http-${res.status}`);
  return res.json();
}

export async function pair(code, name) {
  const port = await findPort(null, true);
  if (!port) throw new Error("Aegis Shield is not running on this PC.");
  const res = await fetch(`http://127.0.0.1:${port}/api/browser/pair/complete`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code, extension_id: chrome.runtime.id, name }),
    credentials: "omit",
    signal: AbortSignal.timeout(5000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || "Pairing failed.");
  await chrome.storage.local.set({ token: data.token });
  await chrome.storage.session.remove("server");
  await refreshBlocklist();
}

export async function refreshBlocklist() {
  try {
    // first send sites trusted while the app was not running
    const { pendingTrust = [] } = await chrome.storage.local.get("pendingTrust");
    const left = [];
    for (const d of pendingTrust) { try { await api("trust", { domain: d }); } catch { left.push(d); } }
    await chrome.storage.local.set({ pendingTrust: left });
    const list = await api("blocklist");
    const trusted = Array.isArray(list.trusted) ? [...new Set([...list.trusted, ...left])] : null;
    await chrome.storage.local.set({ blocklist: list, ...(trusted ? { trusted } : {}) });
  } catch { /* keep the cached copy */ }
}

/* ---- trusted sites: never warned about. Kept in the app (Setup, Web protection) and cached here. */
export async function trustedList() {
  return (await chrome.storage.local.get("trusted")).trusted || [];
}

/** True when host is a trusted site or under one (trusting example.com covers shop.example.com). */
export function isTrustedHost(list, host) {
  host = String(host || "").toLowerCase().replace(/\.+$/, "");
  const set = new Set(list || []);
  const parts = host.split(".");
  for (let i = 0; i < parts.length; i++) if (set.has(parts.slice(i).join("."))) return true;
  return false;
}

/** shop.example.co.uk -> example.co.uk; shop.example.com -> example.com (rough, no public-suffix list). */
export function parentDomain(host) {
  host = String(host || "").toLowerCase();
  if (/^\d+(\.\d+){3}$/.test(host)) return host;
  const p = host.split(".");
  if (p.length <= 2) return host;
  const sld = p[p.length - 2];
  const n = p[p.length - 1].length === 2 && ["co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go"].includes(sld) ? 3 : 2;
  return p.slice(-n).join(".");
}

/** Trust or stop trusting a site in the app, and update the local copy. Works offline for this browser. */
export async function setTrusted(domain, on) {
  domain = String(domain || "").toLowerCase();
  let saved = "app";
  let items = null;
  try { items = (await api(on ? "trust" : "untrust", { domain })).items; }
  catch (err) { if (!(on === false && err.message === "http-404")) saved = "browser"; }
  if (!items) {
    const cur = new Set(await trustedList());
    if (on) cur.add(domain); else cur.delete(domain);
    items = [...cur];
    const { pendingTrust = [] } = await chrome.storage.local.get("pendingTrust");
    const pend = new Set(pendingTrust);
    if (on && saved === "browser") pend.add(domain); else pend.delete(domain);
    await chrome.storage.local.set({ pendingTrust: [...pend] });
  }
  await chrome.storage.local.set({ trusted: items });
  return saved;
}

const normUrl = (u) => u.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").split("#")[0].replace(/\/+$/, "");

/** Offline check against the cached list; same matching rules as the app. */
export function matchBlocklist(list, url) {
  if (!list) return null;
  let host;
  try { host = new URL(url).hostname.toLowerCase().replace(/\.+$/, ""); } catch { return null; }
  const domains = new Set(list.domains || []);
  const parts = host.split(".");
  for (let i = 0; i < parts.length - 1; i++) {
    const candidate = parts.slice(i).join(".");
    if (domains.has(candidate)) return candidate;
  }
  const n = normUrl(url);
  return (list.urls || []).find((b) => n === b || n.startsWith(`${b}/`) || n.startsWith(`${b}?`)) || null;
}

/** Loopback and private-network addresses are never sent for checking. */
export function isLocal(url) {
  let h;
  try { h = new URL(url).hostname.toLowerCase(); } catch { return true; }
  return h === "localhost" || h.endsWith(".localhost") || h === "[::1]" ||
    /^127\.\d+\.\d+\.\d+$/.test(h) || /^10\.\d+\.\d+\.\d+$/.test(h) ||
    /^192\.168\.\d+\.\d+$/.test(h) || /^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/.test(h);
}
