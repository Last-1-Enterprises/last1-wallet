// Last1 for Chrome. The phone holds every password: each fill is a sealed
// request through auth.last1.id that Last1 Wallet answers after Face ID.
// The host always comes from the tab's https address, never from the page.
import {
  b64url,
  fromB64url,
  handleFor,
  keyFromPairing,
  newKeyPair,
  open,
  seal,
  sha256,
  strongPassword,
} from "./desktopCrypto.js";

const API = "https://auth.last1.id";
const POLL_MS = 1500;
const ANSWER_WAIT_MS = 2 * 60 * 1000;
const PENDING_MS = 2 * 60 * 1000;
const IDENTIFIER_MS = 10 * 60 * 1000;

const local = chrome.storage.local;
const session = chrome.storage.session;

// ---- Pairing ----------------------------------------------------------------

async function pairing() {
  const { pairing: saved } = await local.get("pairing");
  return saved && saved.key && saved.token ? saved : null;
}

async function api(path, { method = "GET", body, token } = {}) {
  const headers = { Accept: "application/json" };
  if (body) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(API + path, { method, headers, body: body ? JSON.stringify(body) : undefined, cache: "no-store" });
  const data = res.status === 204 ? {} : await res.json().catch(() => ({}));
  if (res.status === 401 && token) {
    await local.remove("pairing");
    throw new Error("This browser was unpaired. Pair it with Last1 Wallet again.");
  }
  if (!res.ok && res.status !== 404) throw new Error(data.error || "Last1 couldn't be reached.");
  return { status: res.status, data };
}

/** Starts pairing: returns the handle and the link the QR shows. */
async function startPairing(name) {
  const label = String(name || "").replace(/[\u0000-\u001f]/g, "").trim().slice(0, 80) || "Chrome";
  const { encapsulationKey, decapsulationKey } = newKeyPair();
  const { data } = await api("/api/desktop/offers", { method: "POST", body: { encapsulation_key: b64url(encapsulationKey) } });
  const handle = await handleFor(encapsulationKey);
  if (data.handle !== handle) throw new Error("Last1 answered with the wrong pairing code.");
  await session.set({
    offer: { handle, label, ek: b64url(encapsulationKey), dk: b64url(decapsulationKey), at: Date.now() },
  });
  const link = `https://wallet.last1.id/pair?h=${handle}&n=${encodeURIComponent(label)}`;
  return { handle, link, label };
}

/** Checks once whether the phone has answered the QR. */
async function checkPairing() {
  const { offer } = await session.get("offer");
  if (!offer) return { state: "none" };
  if (Date.now() - offer.at > 10 * 60 * 1000) {
    await session.remove("offer");
    return { state: "expired" };
  }
  const { status, data } = await api(`/api/desktop/pairings/claim/${offer.handle}`);
  if (status === 404) return { state: "waiting" };
  const ek = fromB64url(offer.ek);
  const key = await keyFromPairing(fromB64url(data.kem_ciphertext), fromB64url(offer.dk), ek);
  const hello = await open(key, "hello", data.sealed_hello);
  if (hello.v !== 1 || typeof hello.token !== "string") throw new Error("The phone's answer couldn't be read.");
  await local.set({
    pairing: { key: b64url(key), token: hello.token, account: String(hello.account || ""), label: offer.label, at: Date.now() },
  });
  await session.remove("offer");
  return { state: "paired", account: hello.account || "" };
}

async function unpair() {
  const saved = await pairing();
  if (saved) {
    try {
      await api("/api/desktop/pairing", { method: "DELETE", token: saved.token });
    } catch {
      // Unpair locally even if the server can't be reached.
    }
  }
  await local.remove("pairing");
}

// ---- Asking the phone ---------------------------------------------------------

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function askPhone(request) {
  const saved = await pairing();
  if (!saved) throw new Error("Pair Chrome with Last1 Wallet first: click the Last1 icon in the toolbar.");
  const key = fromB64url(saved.key);
  const rid = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const sealedRequest = await seal(key, "request", { v: 1, rid, at: Date.now(), ...request });
  const { data } = await api("/api/desktop/requests", { method: "POST", token: saved.token, body: { sealed_request: sealedRequest } });
  const id = data.id;
  const until = Date.now() + ANSWER_WAIT_MS;
  while (Date.now() < until) {
    await sleep(POLL_MS);
    // An extension API call keeps Chrome from stopping the service worker while it waits.
    await chrome.runtime.getPlatformInfo();
    const { status, data: poll } = await api(`/api/desktop/requests/${id}`, { token: saved.token });
    if (status === 404 || poll.status === "unknown" || poll.status === "expired") break;
    if (poll.status === "answered") {
      const reply = await open(key, `reply|${id}`, poll.sealed_reply);
      if (reply.v !== 1 || reply.rid !== rid) throw new Error("The phone's answer didn't match this request.");
      return reply;
    }
  }
  throw new Error("Your iPhone didn't answer in time. Try again, then open Last1 Wallet and go to Me > Computers > Check login requests.");
}

// ---- Content script requests ----------------------------------------------

function hostOf(sender) {
  if (!sender || sender.id !== chrome.runtime.id || !sender.tab) return null;
  if (sender.frameId !== undefined && sender.frameId !== 0) return null;
  try {
    const url = new URL(sender.url || sender.tab.url);
    return url.protocol === "https:" && url.hostname ? url.hostname : null;
  } catch {
    return null;
  }
}

async function digest(text) {
  return b64url(await sha256(new TextEncoder().encode(text)));
}

async function rememberFilled(host, username, password) {
  await session.set({ filled: { host, username, hash: await digest(password), at: Date.now() } });
}

async function handle(message, sender) {
  const host = hostOf(sender);
  if (!host) return { ok: false, code: "host", message: "Last1 works only on https pages." };
  const action = message && message.action;
  switch (action) {
    case "logins": {
      if (!(await pairing())) return { ok: false, message: "Pair Chrome with Last1 Wallet first: click the Last1 icon in the toolbar." };
      return { ok: true, logins: [{ id: "phone", username: "Ask my iPhone for this site's login", site: host }] };
    }
    case "password": {
      const reply = await askPhone({ type: "fill", host });
      if (reply.status !== "approved" || typeof reply.password !== "string") {
        return { ok: false, message: reply.status === "none" ? "No login is saved for this site in Last1 Wallet." : "Declined on your iPhone." };
      }
      await rememberFilled(host, reply.username || "", reply.password);
      return { ok: true, username: reply.username || "", password: reply.password };
    }
    case "profile":
      return { ok: false, message: "Filling your details works in Safari on iPhone. In Chrome, Last1 fills logins." };
    case "aliases":
      return { ok: true, aliases: [] };
    case "generate":
      return { ok: true, password: strongPassword() };
    case "exists": {
      const { filled } = await session.get("filled");
      const same = filled && filled.host === host && filled.username === (message.username || "")
        && filled.hash === (await digest(message.password || ""));
      return { ok: true, state: same ? "same" : "new", phone: true };
    }
    case "save": {
      const username = typeof message.username === "string" ? message.username.trim().slice(0, 256) : "";
      const password = typeof message.password === "string" ? message.password.slice(0, 1024) : "";
      if (!password) return { ok: false, message: "Nothing to save." };
      const reply = await askPhone({ type: "save", host, username, password });
      if (reply.status !== "saved") return { ok: false, message: "Not saved. It was declined on your iPhone." };
      await rememberFilled(host, username, password);
      return { ok: true, state: "saved" };
    }
    case "identifier": {
      // The email or username typed on the first step of a two-step login.
      if (typeof message.username !== "string" || !message.username) return { ok: false };
      await session.set({ [`identifier:${sender.tab.id}`]: { host, username: message.username.slice(0, 256), at: Date.now() } });
      return { ok: true };
    }
    case "remember": {
      if (typeof message.password !== "string" || !message.password) return { ok: false };
      const k = `identifier:${sender.tab.id}`;
      const step = (await session.get(k))[k];
      const earlier = step && step.host === host && Date.now() - step.at <= IDENTIFIER_MS ? step.username : "";
      await session.set({
        [`pending:${sender.tab.id}`]: { host, username: String(message.username || "") || earlier, password: message.password, at: Date.now() },
      });
      return { ok: true };
    }
    case "pending": {
      const k = `pending:${sender.tab.id}`;
      const saved = (await session.get(k))[k];
      await session.remove(k);
      if (!saved || saved.host !== host || Date.now() - saved.at > PENDING_MS) return { ok: true, login: null };
      return { ok: true, login: { username: saved.username, password: saved.password } };
    }
    case "forget":
      await session.remove(`pending:${sender.tab.id}`);
      return { ok: true };
    default:
      return { ok: false, code: "action", message: "Unknown request." };
  }
}

// Requests from the extension's own pages (popup, pairing page).
async function handleOwn(message) {
  switch (message.action) {
    case "status": {
      const saved = await pairing();
      return { ok: true, paired: Boolean(saved), account: saved?.account || "", label: saved?.label || "" };
    }
    case "startPairing":
      return { ok: true, ...(await startPairing(message.name)) };
    case "checkPairing":
      return { ok: true, ...(await checkPairing()) };
    case "unpair":
      await unpair();
      return { ok: true };
    default:
      return { ok: false, message: "Unknown request." };
  }
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  // The popup and the pairing page (which opens in a tab) are extension pages;
  // content scripts report the web page's address instead.
  const own = sender.id === chrome.runtime.id && Boolean(sender.url?.startsWith(`chrome-extension://${chrome.runtime.id}/`));
  const work = own ? handleOwn(message) : handle(message, sender);
  work.then(reply, (error) => reply({ ok: false, message: error?.message || "Last1 couldn't do that." }));
  return true;
});

chrome.tabs.onRemoved.addListener((tabId) => session.remove([`pending:${tabId}`, `identifier:${tabId}`]));

// Content scripts read the session area too in Chrome unless told not to.
session.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });
