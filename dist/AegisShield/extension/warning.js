import { parentDomain } from "./common.js";

const id = new URLSearchParams(location.search).get("id");
const key = `block:${id}`;
const block = (await chrome.storage.session.get(key))[key];

if (block) {
  document.getElementById("url").textContent = block.url;
  const list = document.getElementById("reasons");
  for (const reason of block.reasons.slice(0, 4)) {
    const li = document.createElement("li");
    li.textContent = reason;
    list.append(li);
  }
  document.getElementById("hostName").textContent = block.host;
  const parent = parentDomain(block.host);
  document.getElementById("domainName").textContent = `${parent} and its subdomains`;
  if (parent === block.host) document.getElementById("trustDomain").hidden = true;
} else {
  document.getElementById("proceed").hidden = true;
  document.querySelector("details.trust").hidden = true;
}
for (const [button, scope] of [["trustHost", "host"], ["trustDomain", "domain"]]) {
  document.getElementById(button).addEventListener("click", () => chrome.runtime.sendMessage({ type: "trust", id, scope }));
}

for (const [button, type] of [["back", "goBack"], ["proceed", "proceed"]]) {
  document.getElementById(button).addEventListener("click", () => chrome.runtime.sendMessage({ type, id }));
}
