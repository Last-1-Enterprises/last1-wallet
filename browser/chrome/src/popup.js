// The toolbar popup: this site, the accounts list, and what is waiting.
import { bySite, loginsFor, matches, normalHost } from "./accounts.js";

const $ = (id) => document.getElementById(id);
const SYNC_WAIT_MS = 130 * 1000;
const NOTIFICATIONS = { permissions: ["notifications"] };
const IN_TAB = "#waiting";

let page = null; // What the content script says about the open tab.
let list = null;
let updates = null; // "on" when the iPhone keeps the list up to date by itself.
let trusted = false;
let savesWaiting = 0;

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text != null) node.textContent = text;
  return node;
}

/** Runs a click handler and shows what went wrong. */
function onClick(node, handler) {
  node.addEventListener("click", async () => {
    $("error").textContent = "";
    try {
      await handler();
    } catch (error) {
      $("error").textContent = error?.message || "Last1 couldn't do that.";
    }
  });
}

async function ask(message) {
  const reply = await chrome.runtime.sendMessage(message);
  if (!reply?.ok) throw new Error(reply?.message || "Last1 couldn't do that.");
  return reply;
}

async function openTab() {
  // Some browsers built on Chrome don't count the popup as part of a window.
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0];
}

async function askPage(message) {
  const tab = await openTab();
  const reply = await chrome.tabs.sendMessage(tab.id, message, { frameId: 0 });
  if (!reply?.ok) throw new Error(reply?.message || "This page can't be filled.");
  return reply;
}

async function copy(text, button) {
  await navigator.clipboard.writeText(text);
  const before = button.textContent;
  button.textContent = "Copied";
  setTimeout(() => { button.textContent = before; }, 1500);
}

// ---- Tabs -------------------------------------------------------------------

const TABS = ["site", "accounts", "waiting"];

function select(name, focus = false) {
  for (const tab of TABS) {
    const on = tab === name;
    $(`tab-${tab}`).setAttribute("aria-selected", String(on));
    $(`tab-${tab}`).tabIndex = on ? 0 : -1;
    $(`panel-${tab}`).hidden = !on;
    if (on && focus) $(`tab-${tab}`).focus();
  }
}

for (const [i, name] of TABS.entries()) {
  $(`tab-${name}`).addEventListener("click", () => select(name));
  $(`tab-${name}`).addEventListener("keydown", (event) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (step) select(TABS[(i + step + TABS.length) % TABS.length], true);
  });
}

// ---- This site --------------------------------------------------------------

/** One row: words on the left, one action on the right. */
function row(title, detail, action, label, handler) {
  const node = el("div", "row");
  const words = el("div", "words");
  words.append(el("div", "name", title));
  if (detail) words.append(el("div", "quiet", detail));
  const button = el("button", "small", action);
  button.setAttribute("aria-label", label);
  onClick(button, () => handler(button));
  node.append(words, button);
  return node;
}

async function fill(id) {
  await askPage({ action: "popupFill", id });
  // The page shows what to do on the iPhone.
  window.close();
}

function showSite() {
  $("host").textContent = page ? normalHost(page.host) : "";
  const logins = page ? loginsFor(list, page.host) : [];
  const rows = page?.login
    ? [
      ...logins.map((login) => row(login.username || "(no username)", login.site, "Fill", `Fill ${login.username || login.site}`, () => fill(`phone:${login.username}`))),
      row(logins.length ? "Another login" : "This site's login", "Choose it on your iPhone", "Ask", "Ask my iPhone for a login", () => fill("phone")),
    ]
    : logins.map((login) => row(login.username || "(no username)", login.site, "Copy", `Copy ${login.username}`, (button) => copy(login.username, button)));
  $("site-logins").replaceChildren(...rows);
  $("fill-details").hidden = !page?.details;
  $("site-note").textContent = !page
    ? "Last1 can't fill this page. If it's a website, reload it and try again."
    : !page.login && !page.details ? "There's no login or form on this page." : "";
}

onClick($("fill-details"), async () => {
  await askPage({ action: "popupProfile" });
  window.close();
});
onClick($("copy-password"), async () => copy((await ask({ action: "generate" })).password, $("copy-password")));

// ---- Accounts ---------------------------------------------------------------

function openSite(site) {
  chrome.tabs.create({ url: `https://${site}/` });
}

function accountGroup({ site, logins, relays }) {
  const group = el("div", "group");
  const head = el("div", "group-head");
  head.append(el("h3", "", site || "Other relay addresses"));
  if (site) {
    const here = page?.login && matches(site, normalHost(page.host)) && logins.length;
    const open = el("button", "small", here ? "Fill" : "Open");
    open.setAttribute("aria-label", `${here ? "Fill" : "Open"} ${site}`);
    onClick(open, () => (here ? fill(logins.length === 1 ? `phone:${logins[0].username}` : "phone") : openSite(site)));
    head.append(open);
  }
  group.append(head);
  const line = (text, detail) => {
    const node = el("div", "line");
    const button = el("button", "plain", text);
    button.title = "Copy";
    onClick(button, () => copy(text, button));
    node.append(button);
    if (detail) node.append(el("span", "quiet", detail));
    group.append(node);
  };
  for (const login of logins) {
    if (login.username) line(login.username, login.code ? "Has a two-factor code" : "");
    else group.append(el("div", "line quiet", "No username saved"));
  }
  for (const relay of relays) line(relay.address, relay.on ? "Relay address" : "Relay address, off");
  return group;
}

function showAccounts() {
  $("no-list").hidden = Boolean(list);
  $("has-list").hidden = !list;
  if (!list) return;
  const groups = bySite(list, $("search").value);
  $("accounts").replaceChildren(...groups.map(accountGroup));
  if (!groups.length) $("accounts").append(el("p", "quiet", $("search").value ? "Nothing matches." : "No logins are saved in Last1 Wallet yet."));
  const when = new Date(list.at).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  $("list-info").textContent = list.total > list.logins.length
    ? `Showing the ${list.logins.length} logins used most recently, of ${list.total}. From your iPhone ${when}.`
    : `${list.logins.length} ${list.logins.length === 1 ? "login" : "logins"}. From your iPhone ${when}.`;
}

function showUpdates() {
  $("list-updates").textContent = updates === "on"
    ? "Your iPhone keeps this list up to date."
    : updates === "off" && !trusted ? "Tired of approving every update and save? In the newest Last1 Wallet, go to Me > Computers and turn on Trust this computer." : "";
  $("saves-waiting").hidden = !savesWaiting;
  $("saves-waiting").textContent = `${savesWaiting === 1 ? "1 new login is" : `${savesWaiting} new logins are`} waiting for your iPhone. Open Last1 Wallet within 30 days to add ${savesWaiting === 1 ? "it" : "them"}.`;
}

function showSync(sync) {
  const waiting = sync?.state === "waiting" && Date.now() - sync.at < SYNC_WAIT_MS;
  for (const button of document.querySelectorAll(".sync")) button.disabled = waiting;
  $("sync-note").textContent = waiting
    ? "Approve on your iPhone within 2 minutes. No alert? Open Last1 Wallet, then Me > Computers > Check login requests."
    : sync?.message || "";
}

for (const button of document.querySelectorAll(".sync")) onClick(button, () => ask({ action: "syncList" }));
$("search").addEventListener("input", showAccounts);
onClick($("remove-list"), () => ask({ action: "removeList" }));

// ---- Waiting ----------------------------------------------------------------

function noticeCard(notice) {
  const card = el("div", "group");
  card.append(el("h3", "", notice.title), el("p", "", notice.body));
  const when = new Date(notice.at);
  if (!Number.isNaN(when.getTime())) card.append(el("p", "quiet", when.toLocaleString([], { dateStyle: "medium", timeStyle: "short" })));
  const actions = el("div", "actions");
  if (notice.url) {
    const open = el("button", "small", "Review");
    onClick(open, () => chrome.tabs.create({ url: notice.url }));
    actions.append(open);
  }
  const hide = el("button", "small", "Dismiss");
  onClick(hide, () => ask({ action: "dismissNotice", id: notice.id }));
  actions.append(hide);
  card.append(actions);
  return card;
}

function showNotices(notices) {
  const items = (notices?.items || []).filter((notice) => !notices.dismissed.includes(notice.id));
  $("notices").replaceChildren(...items.map(noticeCard));
  if (!items.length) $("notices").append(el("p", "quiet", "Nothing is waiting. Program milestones and Parley rooms show up here."));
  $("count").hidden = !items.length;
  $("count").textContent = items.length || "";
}

async function showAlertSetting() {
  const on = await chrome.permissions.contains(NOTIFICATIONS);
  $("alerts-on").hidden = !on;
  $("alerts-off").hidden = on;
}

onClick($("alerts-on-button"), async () => {
  try {
    await chrome.permissions.request(NOTIFICATIONS);
  } catch {
    // Some browsers built on Chrome (Dia) can't ask from the toolbar popup, only from a tab.
    if (location.hash === IN_TAB) throw new Error("This browser can't turn on notifications for Last1. The number on the Last1 icon still shows what is waiting.");
    await chrome.tabs.create({ url: chrome.runtime.getURL(`popup.html${IN_TAB}`) });
    window.close();
    return;
  }
  await showAlertSetting();
});
onClick($("alerts-off-button"), async () => {
  await chrome.permissions.remove(NOTIFICATIONS);
  await showAlertSetting();
});

// ---- Pairing ----------------------------------------------------------------

onClick($("pair"), async () => {
  await chrome.tabs.create({ url: chrome.runtime.getURL("pair.html") });
  window.close();
});
onClick($("unpair"), async () => {
  if ($("unpair").dataset.sure !== "yes") {
    $("unpair").dataset.sure = "yes";
    $("unpair").textContent = "Unpair and remove your list from this browser?";
    return;
  }
  await ask({ action: "unpair" });
  await show();
});

async function show() {
  const status = await ask({ action: "status" });
  $("paired").hidden = !status.paired;
  $("unpaired").hidden = status.paired;
  $("account").textContent = status.account;
  if (!status.paired) return;
  const [saved, { sync }] = await Promise.all([chrome.storage.local.get(["list", "notices", "listUpdates", "trusted", "savesWaiting"]), chrome.storage.session.get("sync")]);
  list = saved.list || null;
  updates = saved.listUpdates || null;
  trusted = saved.trusted === true;
  savesWaiting = saved.savesWaiting || 0;
  page = await askPage({ action: "page" }).catch(() => null);
  showSite();
  showAccounts();
  showUpdates();
  showSync(sync);
  showNotices(saved.notices);
  await showAlertSetting();
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "session" && changes.sync) showSync(changes.sync.newValue);
  if (area !== "local") return;
  if (changes.list) {
    list = changes.list.newValue || null;
    showSite();
    showAccounts();
  }
  if (changes.listUpdates) updates = changes.listUpdates.newValue || null;
  if (changes.trusted) trusted = changes.trusted.newValue === true;
  if (changes.savesWaiting) savesWaiting = changes.savesWaiting.newValue || 0;
  if (changes.listUpdates || changes.trusted || changes.savesWaiting) showUpdates();
  if (changes.notices) showNotices(changes.notices.newValue);
  if (changes.pairing) show();
});

if (location.hash === IN_TAB) {
  select("waiting");
  $("alerts-hint").textContent = "One more click: this browser can only turn on notifications from a tab like this one.";
}
show()
  .then(() => ask({ action: "checkNotices" }))
  .catch((error) => { $("error").textContent = error.message; });
