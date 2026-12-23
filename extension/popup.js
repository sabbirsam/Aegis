import { api, trustedList, isTrustedHost, parentDomain } from "./common.js";

const state = document.getElementById("state");

function show(text, kind) {
  state.textContent = text;
  state.className = `note ${kind}`;
}

async function status() {
  try {
    const s = await api("status");
    if (s.enabled) show("Protected. Sites and downloads are checked.", "ok");
    else show("Web protection is turned off in Aegis Shield.", "warn");
  } catch (err) {
    if (err.message === "unpaired") show("Not paired yet. Open Settings to pair.", "warn");
    else show("Aegis Shield is not running. Only the saved list of bad sites is used.", "warn");
  }
}

async function downloads() {
  const { downloads: list = [] } = await chrome.storage.session.get("downloads");
  document.getElementById("downloads").hidden = !list.length;
  const ul = document.getElementById("list");
  ul.replaceChildren();
  for (const d of list) {
    const li = document.createElement("li");
    const name = document.createElement("b");
    name.textContent = d.name;
    const why = document.createElement("div");
    why.className = "muted";
    why.textContent = `${d.verdict === "malicious" ? "Dangerous" : "Suspicious"}: ${d.reason}`;
    const row = document.createElement("div");
    row.className = "row";
    const actions = d.phase === "done" ? [["Delete file", "delete"], ["Keep", "keep"]]
      : d.phase === "paused" ? [["Cancel download", "cancel"], ["Resume", "resume"]]
        : [["Pause", "pause"], ["Let it finish", "keep"]];
    for (const [label, action] of actions) {
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = label;
      b.addEventListener("click", async () => {
        await chrome.runtime.sendMessage({ type: "download", id: d.id, action });
        downloads();
      });
      row.append(b);
    }
    li.append(name, why, row);
    ul.append(li);
  }
}

async function site() {
  let tab;
  try { [tab] = await chrome.tabs.query({ active: true, currentWindow: true }); } catch { return; }
  let host = "";
  try { const u = new URL(tab?.url || ""); if (/^https?:$/.test(u.protocol)) host = u.hostname.toLowerCase(); } catch { /* not a web page */ }
  const box = document.getElementById("site");
  if (!host) { box.hidden = true; return; }
  box.hidden = false;
  document.getElementById("siteHost").textContent = host;
  try { const r = await api("trusted"); if (Array.isArray(r.items)) await chrome.storage.local.set({ trusted: r.items }); } catch { /* use the saved copy */ }
  const list = await trustedList();
  const trusted = isTrustedHost(list, host);
  const exact = [host, parentDomain(host)].find((d) => list.includes(d));
  document.getElementById("siteState").textContent = trusted
    ? `Trusted${exact && exact !== host ? ` (all of ${exact})` : ""}. Aegis Shield does not check or warn about it.`
    : "Checked by Aegis Shield.";
  const row = document.getElementById("siteActions");
  row.replaceChildren();
  const add = (label, domain, on) => {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    b.addEventListener("click", async () => {
      const r = await chrome.runtime.sendMessage({ type: "setTrusted", domain, on });
      if (r?.saved === "browser") show("Saved in this browser only: Aegis Shield is not running. It is sent to the app next time.", "warn");
      site();
    });
    row.append(b);
  };
  if (trusted && exact) add(`Stop trusting ${exact}`, exact, false);
  else if (!trusted) {
    add("Trust this site", host, true);
    if (parentDomain(host) !== host) add(`Trust all of ${parentDomain(host)}`, parentDomain(host), true);
  }
}

document.getElementById("options").addEventListener("click", () => chrome.runtime.openOptionsPage());
status();
site();
downloads();
