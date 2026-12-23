import { api, pair } from "./common.js";

const state = document.getElementById("state");
const forget = document.getElementById("forget");

function show(text, kind) {
  state.textContent = text;
  state.className = `note ${kind}`;
}

async function refresh() {
  try {
    await api("status");
    show("This browser is paired with Aegis Shield.", "ok");
    forget.hidden = false;
  } catch (err) {
    forget.hidden = true;
    if (err.message === "unpaired") show("This browser is not paired yet.", "warn");
    else show("Cannot reach Aegis Shield. Make sure the app is running.", "warn");
  }
}

document.getElementById("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const browser = navigator.userAgent.includes("Edg/") ? "Edge" : "Chrome";
  try {
    await pair(document.getElementById("code").value, browser);
    e.target.reset();
    await refresh();
  } catch (err) {
    show(err.message, "bad");
  }
});

forget.addEventListener("click", async () => {
  await chrome.storage.local.clear();
  await chrome.storage.session.clear();
  await refresh();
});

refresh();
