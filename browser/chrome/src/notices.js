// What is waiting for the person: program milestones and Parley rooms.
// Checked once a minute while paired. The toolbar icon shows how many, and
// Chrome shows a notification when the person has turned those on.
const ALARM = "notices";
const PROGRAMS_URL = "https://auth.last1.id/programs";
const local = chrome.storage.local;

const text = (value, max) => (typeof value === "string" ? value.slice(0, max) : "");

/** Links only go to Last1's own program page. */
function clean(notice) {
  return {
    id: text(notice?.id, 100),
    source: notice?.source === "parley" ? "parley" : "program",
    title: text(notice?.title, 200),
    body: text(notice?.body, 300),
    url: notice?.url === PROGRAMS_URL ? PROGRAMS_URL : null,
    at: text(notice?.at, 40),
  };
}

async function showBadge(count) {
  await chrome.action.setBadgeBackgroundColor({ color: "#0f62fe" });
  await chrome.action.setBadgeText({ text: count ? String(count) : "" });
}

/** The notification can be seen by anyone near the screen, so it names no program. */
function notify(notice) {
  chrome.notifications?.create(notice.id, {
    type: "basic",
    iconUrl: chrome.runtime.getURL("images/icon-128.png"),
    title: notice.source === "parley" ? "Parley" : "Last1 programs",
    message: notice.source === "parley" ? notice.body : "A milestone is waiting for your answer.",
  });
}

let checking = null;

/** `read` returns the notices, or null when this browser isn't paired. */
export function checkNotices(read) {
  checking ||= (async () => {
    const found = await read();
    if (!found) return clearNotices();
    const items = found.map(clean).filter((notice) => notice.id);
    const ids = new Set(items.map((notice) => notice.id));
    const { notices } = await local.get("notices");
    const dismissed = (notices?.dismissed || []).filter((id) => ids.has(id));
    const canNotify = Boolean(chrome.notifications) && await chrome.permissions.contains({ permissions: ["notifications"] });
    const notified = (notices?.notified || []).filter((id) => ids.has(id));
    if (canNotify) {
      for (const notice of items) {
        if (notified.includes(notice.id) || dismissed.includes(notice.id)) continue;
        notify(notice);
        notified.push(notice.id);
      }
    }
    await local.set({ notices: { items, dismissed, notified } });
    await showBadge(items.length - dismissed.length);
  })().finally(() => { checking = null; });
  return checking;
}

export async function dismissNotice(id) {
  await checking?.catch(() => {});
  const { notices } = await local.get("notices");
  if (!notices || notices.dismissed.includes(id)) return;
  const dismissed = [...notices.dismissed, id];
  await local.set({ notices: { ...notices, dismissed } });
  await showBadge(notices.items.filter((notice) => !dismissed.includes(notice.id)).length);
  chrome.notifications?.clear(id);
}

export async function clearNotices() {
  await local.remove("notices");
  await showBadge(0);
}

async function onClick(id) {
  const { notices } = await local.get("notices");
  const url = notices?.items.find((notice) => notice.id === id)?.url;
  chrome.notifications.clear(id);
  if (url) await chrome.tabs.create({ url });
  else await chrome.action.openPopup?.().catch(() => {});
}

let listening = false;
function listenForClicks() {
  if (listening || !chrome.notifications) return;
  listening = true;
  chrome.notifications.onClicked.addListener(onClick);
}

/** Call each time the service worker starts, and after pairing. */
export function watchNotices(read) {
  const check = () => checkNotices(read).catch(() => {}); // Tried again in a minute.
  if (!chrome.alarms.onAlarm.hasListeners()) {
    chrome.alarms.onAlarm.addListener((alarm) => { if (alarm.name === ALARM) check(); });
    chrome.permissions.onAdded.addListener(() => { listenForClicks(); check(); });
  }
  listenForClicks();
  chrome.alarms.get(ALARM).then((alarm) => alarm || chrome.alarms.create(ALARM, { periodInMinutes: 1 }));
  check();
}
