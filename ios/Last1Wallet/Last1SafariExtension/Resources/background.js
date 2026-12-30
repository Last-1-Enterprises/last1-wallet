// Passes content-script requests to Last1 Wallet with the tab's real host.
// The host comes from the tab's address (sender.url), never from the page,
// and only https top-level pages are served.
"use strict";

const NATIVE_APP = "app.last1.wallet";
const TO_WALLET = new Set(["logins", "password", "profile", "aliases", "generate", "exists", "save"]);
const PENDING_MS = 2 * 60 * 1000;
const IDENTIFIER_MS = 10 * 60 * 1000;

function hostOf(sender) {
  if (!sender || sender.id !== browser.runtime.id || !sender.tab) return null;
  if (sender.frameId !== undefined && sender.frameId !== 0) return null;
  let url;
  try {
    url = new URL(sender.url || sender.tab.url);
  } catch {
    return null;
  }
  return url.protocol === "https:" && url.hostname ? url.hostname : null;
}

function pendingKey(sender) {
  return `pending:${sender.tab.id}`;
}

function identifierKey(sender) {
  return `identifier:${sender.tab.id}`;
}

async function handle(message, sender) {
  const host = hostOf(sender);
  if (!host) return { ok: false, code: "host", message: "Last1 works only on https pages." };
  const action = message && message.action;

  if (TO_WALLET.has(action)) {
    const request = { action, host };
    for (const key of ["id", "username", "password"]) {
      if (typeof message[key] === "string") request[key] = message[key];
    }
    return browser.runtime.sendNativeMessage(NATIVE_APP, request);
  }

  // A login the person just submitted, kept in memory-only session storage
  // for this tab and site, so the next page can offer to save it.
  const store = browser.storage.session;
  if (action === "identifier") {
    // The email or username typed on the first step of a two-step login.
    if (typeof message.username !== "string" || !message.username) return { ok: false };
    await store.set({ [identifierKey(sender)]: { host, username: message.username.slice(0, 256), at: Date.now() } });
    return { ok: true };
  }
  if (action === "remember") {
    if (typeof message.password !== "string" || !message.password) return { ok: false };
    const key = identifierKey(sender);
    const step = (await store.get(key))[key];
    const earlier = step && step.host === host && Date.now() - step.at <= IDENTIFIER_MS ? step.username : "";
    await store.set({
      [pendingKey(sender)]: {
        host,
        username: (typeof message.username === "string" && message.username) || earlier,
        password: message.password,
        at: Date.now(),
      },
    });
    return { ok: true };
  }
  if (action === "pending") {
    const key = pendingKey(sender);
    const saved = (await store.get(key))[key];
    await store.remove(key);
    // The offer has the username now, so the first step isn't needed again.
    if (saved) await store.remove(identifierKey(sender));
    if (!saved || saved.host !== host || Date.now() - saved.at > PENDING_MS) return { ok: true, login: null };
    return { ok: true, login: { username: saved.username, password: saved.password } };
  }
  if (action === "forget") {
    await store.remove([pendingKey(sender), identifierKey(sender)]);
    return { ok: true };
  }
  return { ok: false, code: "action", message: "Unknown request." };
}

browser.runtime.onMessage.addListener((message, sender) => handle(message, sender));
browser.tabs?.onRemoved?.addListener((tabId) => browser.storage.session.remove([`pending:${tabId}`, `identifier:${tabId}`]));
