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
import { cleanList, hasCodeFor, loginsFor, normalHost, withLogin } from "./accounts.js";
import { checkNotices, clearNotices, dismissNotice, watchNotices } from "./notices.js";

const API = "https://auth.last1.id";
const POLL_MS = 1500;
// Most answers come within seconds. After that, ask less often.
const SLOW_POLL_MS = 3000;
const SLOW_AFTER_MS = 20 * 1000;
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

/** Forgets the pairing and everything that came through it. */
async function forgetPairing() {
  await local.remove(["pairing", "list", "listSentAt", "listUpdates", "listStopped", "trusted", "savesWaiting"]);
  await session.clear();
  await clearNotices();
}

async function api(path, { method = "GET", body, token } = {}) {
  const headers = { Accept: "application/json" };
  if (body) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(API + path, { method, headers, body: body ? JSON.stringify(body) : undefined, cache: "no-store" });
  const data = res.status === 204 ? {} : await res.json().catch(() => ({}));
  if (res.status === 401 && token) {
    // Only if it's still this pairing: a new one may have replaced it.
    if ((await pairing())?.token === token) await forgetPairing();
    throw new Error("This browser was unpaired. Pair it with Last1 Wallet again.");
  }
  if (!res.ok && res.status !== 404) {
    throw Object.assign(new Error(data.error || "Last1 couldn't be reached."), { status: res.status });
  }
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
  await forgetPairing();
  await local.set({
    pairing: { key: b64url(key), token: hello.token, account: String(hello.account || ""), label: offer.label, at: Date.now() },
  });
  watchNotices(readNotices);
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
  await forgetPairing();
}

async function readNotices() {
  const saved = await pairing();
  if (!saved) return null;
  const { status, data } = await api("/api/desktop/notices", { token: saved.token });
  await local.set({ trusted: data.trusted === true, savesWaiting: Number(data.saves_waiting) || 0 });
  if (typeof data.list === "string") await checkList(saved, data.list).catch(() => {}); // Tried again with the next check.
  // Unpaired, or paired again, while this was on its way.
  if ((await pairing())?.token !== saved.token) return null;
  return status === 200 && Array.isArray(data.notices) ? data.notices : [];
}

// ---- Asking the phone ---------------------------------------------------------

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function askPhone(request) {
  const saved = await pairing();
  if (!saved) throw new Error("Pair this browser with Last1 Wallet first: click the Last1 icon in the toolbar.");
  const key = fromB64url(saved.key);
  const rid = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const sealedRequest = await seal(key, "request", { v: 1, rid, at: Date.now(), ...request });
  const { data } = await api("/api/desktop/requests", { method: "POST", token: saved.token, body: { sealed_request: sealedRequest } });
  const id = data.id;
  const asked = Date.now();
  while (Date.now() - asked < ANSWER_WAIT_MS) {
    await sleep(Date.now() - asked > SLOW_AFTER_MS ? SLOW_POLL_MS : POLL_MS);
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
  throw new Error("Your iPhone didn't answer in time. Try again, then open Last1 Wallet and go to Me > Computers > Check login requests."
    + (NEEDS_NEW_WALLET.has(request.type) ? " If nothing is there, update Last1 Wallet." : ""));
}

// Older wallets don't know these requests and never show them.
const NEEDS_NEW_WALLET = new Set(["code", "profile", "relay", "list"]);

const DECLINED = { ok: false, message: "Declined on your iPhone." };

// ---- The list of accounts ---------------------------------------------------

/** Sites, usernames and relay addresses, once the person has sent them here. */
async function savedList() {
  const { list } = await local.get("list");
  return list || null;
}

let syncing = null;

/** Asks the phone for the list. It never holds a password. */
function syncList() {
  syncing ||= (async () => {
    const before = await pairing();
    await session.set({ sync: { state: "waiting", at: Date.now() } });
    try {
      const reply = await askPhone({ type: "list" });
      if (reply.status !== "approved") throw new Error(DECLINED.message);
      if ((await pairing())?.token !== before?.token) throw new Error("This browser was paired again. Try once more.");
      await storeList(reply);
      await local.remove("listStopped");
      // Asked for again after it was removed here: a trusted computer gets updates again.
      const { trusted, listUpdates } = await local.get(["trusted", "listUpdates"]);
      if (trusted && listUpdates === "off") {
        await api("/api/desktop/list", { method: "POST", token: before.token }).then(() => local.set({ listUpdates: "on" }), () => {});
      }
      await session.remove("sync");
    } catch (error) {
      await session.set({ sync: { state: "failed", message: error?.message || "Your iPhone couldn't be asked." } });
    } finally {
      syncing = null;
    }
  })();
  return syncing;
}

async function storeList(reply) {
  await local.set({ list: { ...cleanList(reply), at: Date.now() }, ...(Number.isFinite(reply.at) ? { listSentAt: reply.at } : {}) });
}

/** Picks up a list the phone sent by itself. `state` is "off", "on" or "waiting". */
async function checkList(saved, state) {
  const { listStopped } = await local.get("listStopped");
  if (listStopped) return stopListUpdates(saved);
  await local.set({ listUpdates: state === "off" ? "off" : "on" });
  if (state !== "waiting") return;
  const { data } = await api("/api/desktop/list", { token: saved.token });
  if (typeof data.sealed_list !== "string") return;
  const sent = await open(fromB64url(saved.key), "list", data.sealed_list);
  // Read last, so a removal, a newer list or a new pairing in the meantime wins.
  const now = await local.get(["pairing", "listStopped", "listSentAt"]);
  if (sent.v !== 1 || !Number.isFinite(sent.at) || sent.at <= (now.listSentAt || 0)) return;
  if (now.listStopped || now.pairing?.token !== saved.token) return;
  await storeList(sent);
}

/** Tells the server to refuse further lists, so a removed one doesn't come back. */
async function stopListUpdates(saved) {
  await api("/api/desktop/list", { method: "DELETE", token: saved.token });
  await local.set({ listUpdates: "off" });
  await local.remove("listStopped");
}

async function removeList() {
  const saved = await pairing();
  await local.remove("list");
  if (!saved) return;
  // Kept until the server has been told; every check tries again.
  await local.set({ listStopped: true });
  await stopListUpdates(saved).catch(() => {});
}

/**
 * Leaves a new login, sealed, for the phone to pick up. False when it has to
 * be approved there instead: not trusted, or it would change a saved login.
 */
async function leaveForPhone(host, username, password) {
  if (!(await canSaveQuietly(host, username))) return false;
  const saved = await pairing();
  const sealedSave = await seal(fromB64url(saved.key), "save", {
    v: 1, sid: b64url(crypto.getRandomValues(new Uint8Array(16))), at: Date.now(), host, username, password,
  });
  try {
    await api("/api/desktop/saves", { method: "POST", token: saved.token, body: { sealed_save: sealedSave } });
  } catch (error) {
    if (error.status === 409) return false;
    throw error;
  }
  const { savesWaiting } = await local.get("savesWaiting");
  await local.set({ savesWaiting: (savesWaiting || 0) + 1 });
  return true;
}

async function canSaveQuietly(host, username) {
  const { trusted } = await local.get("trusted");
  return trusted === true && Boolean(await pairing())
    && !loginsFor(await savedList(), host).some((login) => login.username === username);
}

/** Keeps the list right after a fill or save, without asking the phone again. */
async function noteLogin(host, username) {
  const list = await savedList();
  if (list) await local.set({ list: withLogin(list, host, username) });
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
      if (!(await pairing())) return { ok: false, message: "Pair this browser with Last1 Wallet first: click the Last1 icon in the toolbar." };
      const known = loginsFor(await savedList(), host);
      return {
        ok: true,
        logins: [
          ...known.map((login) => ({ id: `phone:${login.username}`, username: login.username, site: login.site })),
          { id: "phone", username: known.length ? "Another login on my iPhone" : "Ask my iPhone for this site's login", site: host },
        ],
      };
    }
    case "password": {
      const picked = typeof message.id === "string" && message.id.startsWith("phone:") ? { username: message.id.slice(6, 262) } : {};
      const reply = await askPhone({ type: "fill", host, ...picked });
      if (reply.status !== "approved" || typeof reply.password !== "string") {
        return { ok: false, message: reply.status === "none" ? "No login is saved for this site in Last1 Wallet." : DECLINED.message };
      }
      await rememberFilled(host, reply.username || "", reply.password);
      await noteLogin(host, reply.username || "");
      return { ok: true, username: reply.username || "", password: reply.password };
    }
    case "profile": {
      const reply = await askPhone({ type: "profile", host });
      if (reply.status === "none") return { ok: false, message: "Add your details in Last1 Wallet first: Me > AutoFill profile." };
      if (reply.status !== "approved" || !Array.isArray(reply.profiles)) return DECLINED;
      return { ok: true, profiles: reply.profiles };
    }
    case "code": {
      const reply = await askPhone({ type: "code", host });
      if (reply.status === "none") return { ok: false, message: "No two-factor code is saved for this site in Last1 Wallet." };
      if (reply.status !== "approved" || typeof reply.code !== "string" || !/^\d{4,10}$/.test(reply.code)) return DECLINED;
      return { ok: true, code: reply.code };
    }
    case "hasCode": {
      if (!(await pairing())) return { ok: true, hasCode: false };
      const list = await savedList();
      return { ok: true, hasCode: !list || hasCodeFor(list, host) };
    }
    case "aliases": {
      const list = await savedList();
      const aliases = (list?.relays || []).filter((relay) => relay.on);
      return { ok: true, aliases, canCreate: Boolean(await pairing()) };
    }
    case "newAlias": {
      const reply = await askPhone({ type: "relay", host });
      if (reply.status !== "approved" || typeof reply.address !== "string" || !reply.address.includes("@")) return DECLINED;
      const list = await savedList();
      const relay = { address: reply.address, title: normalHost(host), site: normalHost(host), on: true };
      if (list) await local.set({ list: { ...list, relays: [relay, ...list.relays] } });
      return { ok: true, address: reply.address };
    }
    case "generate":
      return { ok: true, password: strongPassword() };
    case "exists": {
      const { filled } = await session.get("filled");
      const same = filled && filled.host === host && filled.username === (message.username || "")
        && filled.hash === (await digest(message.password || ""));
      return { ok: true, state: same ? "same" : "new", phone: true, quiet: await canSaveQuietly(host, String(message.username || "").trim()) };
    }
    case "save": {
      const username = typeof message.username === "string" ? message.username.trim().slice(0, 256) : "";
      const password = typeof message.password === "string" ? message.password.slice(0, 1024) : "";
      if (!password) return { ok: false, message: "Nothing to save." };
      if (message.askPhone === false) {
        if (!(await leaveForPhone(host, username, password))) return { ok: true, state: "ask" };
        await rememberFilled(host, username, password);
        await noteLogin(host, username);
        return { ok: true, state: "waiting" };
      }
      const reply = await askPhone({ type: "save", host, username, password });
      if (reply.status !== "saved") return { ok: false, message: "Not saved. It was declined on your iPhone." };
      await rememberFilled(host, username, password);
      await noteLogin(host, username);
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
      // The offer has the username now, so the first step isn't needed again.
      if (saved) await session.remove(`identifier:${sender.tab.id}`);
      if (!saved || saved.host !== host || Date.now() - saved.at > PENDING_MS) return { ok: true, login: null };
      return { ok: true, login: { username: saved.username, password: saved.password } };
    }
    case "forget":
      await session.remove([`pending:${sender.tab.id}`, `identifier:${sender.tab.id}`]);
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
    case "syncList":
      // The popup may close while the person picks up their phone.
      syncList();
      return { ok: true };
    case "removeList":
      await removeList();
      return { ok: true };
    case "checkNotices":
      await checkNotices(readNotices);
      return { ok: true };
    case "dismissNotice":
      await dismissNotice(String(message.id || ""));
      return { ok: true };
    case "generate":
      return { ok: true, password: strongPassword() };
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

watchNotices(readNotices);

// Content scripts read the session area too in Chrome unless told not to.
session.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });
// The local area holds the pairing key and the list of accounts.
local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });
