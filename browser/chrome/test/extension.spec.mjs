// Loads the built Chrome extension (npm run build:chrome) in Chromium. A
// stand-in for auth.last1.id and the iPhone answers its requests using the
// real protocol, so pairing, a fill and a save run end to end.
import { test, expect, chromium } from "@playwright/test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { b64url, deriveKey, fromB64url, handleFor, open, seal } from "../src/desktopCrypto.js";

const dist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist");
const SAVED = ["kept", "on", "phone"].join("-");
const TYPED = ["typed", "in", "chrome"].join("-");

const LOGIN = `<!DOCTYPE html><html><body style="margin:40px">
  <form onsubmit="event.preventDefault()">
    <input id="user" name="username" autocomplete="username" style="width:300px;height:30px"><br><br>
    <input id="pass" type="password" autocomplete="current-password" style="width:300px;height:30px"><br><br>
    <button id="go">Sign in</button>
  </form></body></html>`;

const SIGNUP = `<!DOCTYPE html><html><body style="margin:40px"><form onsubmit="event.preventDefault()">
    <input id="email" name="email" type="email" style="width:300px;height:30px"><br>
    <input id="first" name="first_name"><input id="last" name="last_name"><input id="city" name="city">
    <select id="state" name="state"><option value="">State</option><option value="CA">California</option><option value="TX">Texas</option></select>
    <select id="country" autocomplete="country"><option value="CA">Canada</option><option value="US">United States of America</option></select>
    <button>Next</button></form></body></html>`;

const CODE = `<!DOCTYPE html><html><body style="margin:40px"><form onsubmit="event.preventDefault()">
    <input id="code" name="otp" autocomplete="one-time-code" inputmode="numeric" style="width:300px;height:30px"></form></body></html>`;

const LIST = {
  logins: [
    { site: "shop.example", username: "ana@example.test", code: true, password: SAVED },
    { site: "shop.example", username: "work@example.test", code: false },
    { site: "bank.example", username: "ana", code: false },
  ],
  relays: [{ address: "k7f2@relay.test", title: "Shop", site: "shop.example", on: true }],
  total: 3,
};

// What the phone answers to each kind of request after Face ID.
const APPROVED = {
  fill: (asked) => ({ status: "approved", username: asked.username || "ana@example.test", password: SAVED }),
  save: () => ({ status: "saved" }),
  code: () => ({ status: "approved", username: "ana@example.test", code: "042917" }),
  profile: () => ({ status: "approved", profiles: [{ name: "Personal", fields: { givenName: "Ana", familyName: "Lee", email: "ana@example.test", city: "Austin", region: "Texas", country: "United States" } }] }),
  relay: () => ({ status: "approved", address: "new1@relay.test" }),
  list: () => ({ status: "approved", ...LIST }),
};

// The server and the phone, in one. Mirrors docs/DESKTOP_APPROVAL.md.
function fakeLast1({ approve = true } = {}) {
  const state = { offers: new Map(), pairings: new Map(), requests: new Map(), seen: [], next: 1, key: null, token: null, notices: [], list: "off", sealedList: null, stopFails: false, trusted: false, saves: [] };
  const json = (route, status, body) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
  async function handler(route) {
    const request = route.request();
    const url = new URL(request.url());
    const method = request.method();
    state.seen.push(`${method} ${url.pathname}`);
    if (method === "POST" && url.pathname === "/api/desktop/offers") {
      const ek = fromB64url(request.postDataJSON().encapsulation_key);
      const handle = await handleFor(ek);
      state.offers.set(handle, ek);
      // The phone scans the QR at once.
      const { cipherText, sharedSecret } = ml_kem768.encapsulate(ek);
      state.key = await deriveKey(sharedSecret, ek);
      state.token = b64url(crypto.getRandomValues(new Uint8Array(32)));
      state.pairings.set(handle, {
        kem_ciphertext: b64url(cipherText),
        sealed_hello: await seal(state.key, "hello", { v: 1, token: state.token, account: "ana@example.test" }),
      });
      return json(route, 201, { handle, expires_in: 600 });
    }
    const claim = url.pathname.match(/^\/api\/desktop\/pairings\/claim\/([\w-]+)$/);
    if (method === "GET" && claim) {
      const answer = state.pairings.get(claim[1]);
      if (!answer) return json(route, 404, { error: "not_found" });
      state.pairings.delete(claim[1]);
      return json(route, 200, answer);
    }
    if (request.headers().authorization !== `Bearer ${state.token}`) return json(route, 401, { error: "unauthorized" });
    if (method === "POST" && url.pathname === "/api/desktop/requests") {
      const id = `r${state.next++}`;
      state.requests.set(id, { sealed: request.postDataJSON().sealed_request, reply: null });
      // The phone answers after Face ID.
      const asked = await open(state.key, "request", request.postDataJSON().sealed_request);
      state.requests.get(id).asked = asked;
      const reply = { v: 1, rid: asked.rid, ...(approve ? APPROVED[asked.type](asked) : { status: "declined" }) };
      state.requests.get(id).reply = await seal(state.key, `reply|${id}`, reply);
      return json(route, 201, { id, expires_in: 120 });
    }
    const poll = url.pathname.match(/^\/api\/desktop\/requests\/(r\d+)$/);
    if (method === "GET" && poll) {
      const saved = state.requests.get(poll[1]);
      if (!saved) return json(route, 404, { status: "unknown" });
      return json(route, 200, { status: "answered", sealed_reply: saved.reply });
    }
    if (method === "GET" && url.pathname === "/api/desktop/notices") return json(route, 200, { notices: state.notices, list: state.sealedList ? "waiting" : state.list, trusted: state.trusted, saves_waiting: state.saves.length });
    if (method === "POST" && url.pathname === "/api/desktop/saves") {
      if (!state.trusted) return json(route, 409, { error: "ask" });
      state.saves.push(await open(state.key, "save", request.postDataJSON().sealed_save));
      return json(route, 201, { ok: true });
    }
    if (method === "GET" && url.pathname === "/api/desktop/list") {
      const sealed_list = state.sealedList;
      state.sealedList = null;
      return json(route, 200, { sealed_list });
    }
    if (method === "DELETE" && url.pathname === "/api/desktop/list") {
      if (state.stopFails) return json(route, 500, { error: "down" });
      Object.assign(state, { list: "off", sealedList: null });
      return route.fulfill({ status: 204 });
    }
    if (method === "DELETE" && url.pathname === "/api/desktop/pairing") return route.fulfill({ status: 204 });
    return json(route, 404, { error: "not_found" });
  }
  return { state, handler };
}

async function launch() {
  const context = await chromium.launchPersistentContext(mkdtempSync(path.join(tmpdir(), "last1-chrome-")), {
    headless: true,
    args: [`--disable-extensions-except=${dist}`, `--load-extension=${dist}`],
    // Extensions need full Chromium in its new headless mode, not the headless shell.
    ...(process.env.LAST1_CHROMIUM ? { executablePath: process.env.LAST1_CHROMIUM } : { channel: "chromium" }),
  });
  let [worker] = context.serviceWorkers();
  if (!worker) worker = await context.waitForEvent("serviceworker");
  const id = new URL(worker.url()).host;
  return { context, id };
}

async function pair(context, id) {
  const page = await context.newPage();
  await page.goto(`chrome-extension://${id}/pair.html`);
  await page.click("#go");
  await expect(page.locator("#qr svg")).toBeVisible();
  await expect(page.locator("#account")).toHaveText("ana@example.test", { timeout: 10_000 });
  await page.close();
}

// The Last1 logo button sits inside the field's right edge, in a closed shadow root
// the test can't query, so it taps by position until the phone is asked.
async function askFromField(page, selector, last1) {
  const before = last1.state.requests.size;
  await expect.poll(async () => {
    await page.click(selector);
    const box = await page.locator(selector).boundingBox();
    await page.waitForTimeout(300);
    await page.mouse.click(box.x + box.width - 19, box.y + box.height / 2);
    await page.waitForTimeout(500);
    // First menu item, under the "Saved logins" title.
    await page.mouse.click(box.x + 40, box.y + box.height + 56);
    await page.waitForTimeout(700);
    return last1.state.requests.size;
  }, { timeout: 20_000, intervals: [0] }).toBe(before + 1);
}

const asked = (last1, type) => [...last1.state.requests.values()].map((r) => r.asked).filter((r) => r.type === type);

/** The popup as a page, with `page` as the tab in front, the way Chrome shows it. */
async function openPopup(context, id, page) {
  const popup = await context.newPage();
  await popup.setViewportSize({ width: 360, height: 600 });
  await popup.goto(`chrome-extension://${id}/popup.html`);
  if (page) {
    await page.bringToFront();
    await popup.evaluate(() => { window.close = () => {}; });
    await popup.reload();
  }
  await expect(popup.locator("#paired")).toBeVisible();
  return popup;
}

test.describe("Chrome extension", () => {
  test.skip(({ browserName }) => browserName !== "chromium", "Chrome only");

  test("pairs by QR, fills a login the phone approved, and saves a new one", async () => {
    const { context, id } = await launch();
    const last1 = fakeLast1();
    await context.route("https://auth.last1.id/**", last1.handler);
    await context.route("https://shop.example/**", (route) => route.fulfill({ contentType: "text/html", body: LOGIN }));
    try {
      await pair(context, id);
      const page = await context.newPage();
      await page.goto("https://shop.example/login");
      await askFromField(page, "#pass", last1);
      await expect(page.locator("#pass")).toHaveValue(SAVED, { timeout: 10_000 });
      await expect(page.locator("#user")).toHaveValue("ana@example.test");
      const fill = [...last1.state.requests.values()][0].asked;
      expect(fill).toMatchObject({ v: 1, type: "fill", host: "shop.example" });
      expect(fill.password).toBeUndefined();

      // A login the phone doesn't have yet: offer to save, then ask the phone.
      await page.goto("https://shop.example/login");
      await page.fill("#user", "bob");
      await page.fill("#pass", TYPED);
      await page.click("#go");
      await page.goto("https://shop.example/account");
      const save = [...last1.state.requests.values()];
      expect(save.length).toBe(1);
      // The save banner is in the closed shadow root; press its main button by keyboard-free click.
      const viewport = page.viewportSize();
      await expect.poll(async () => {
        await page.mouse.click(viewport.width / 2 + 75, viewport.height - 52);
        return last1.state.requests.size;
      }, { timeout: 10_000 }).toBe(2);
      const asked = [...last1.state.requests.values()][1].asked;
      expect(asked).toMatchObject({ type: "save", host: "shop.example", username: "bob", password: TYPED });
      // Nothing secret ever travels in the clear.
      for (const line of last1.state.seen) expect(line).not.toContain(TYPED);
    } finally {
      await context.close();
    }
  });

  test("saves the username from an email page followed by a password page", async () => {
    const { context, id } = await launch();
    const last1 = fakeLast1();
    const form = (field, action) => `<!DOCTYPE html><html><body><form action="${action}">${field}<button id="go">Next</button></form></body></html>`;
    await context.route("https://auth.last1.id/**", last1.handler);
    await context.route("https://shop.example/**", (route) => {
      const path = new URL(route.request().url()).pathname;
      const body = path === "/email" ? form(`<input id="user" type="email" name="identifier">`, "/password")
        : path === "/password" ? form(`<p>ana@example.test</p><input id="pass" type="password">`, "/account") : "<p>Signed in</p>";
      return route.fulfill({ contentType: "text/html", body });
    });
    try {
      await pair(context, id);
      const page = await context.newPage();
      await page.goto("https://shop.example/email");
      await page.waitForTimeout(500);
      await page.fill("#user", "ana@example.test");
      await page.click("#go");
      await page.waitForURL("**/password*");
      await page.waitForTimeout(500);
      await page.fill("#pass", TYPED);
      await page.click("#go");
      await page.waitForURL("**/account*");
      const viewport = page.viewportSize();
      await expect.poll(async () => {
        await page.mouse.click(viewport.width / 2 + 75, viewport.height - 52);
        return last1.state.requests.size;
      }, { timeout: 10_000 }).toBe(1);
      const asked = [...last1.state.requests.values()][0].asked;
      expect(asked).toMatchObject({ type: "save", host: "shop.example", username: "ana@example.test", password: TYPED });
    } finally {
      await context.close();
    }
  });

  test("a fill declined on the phone fills nothing", async () => {
    const { context, id } = await launch();
    const last1 = fakeLast1({ approve: false });
    await context.route("https://auth.last1.id/**", last1.handler);
    await context.route("https://shop.example/**", (route) => route.fulfill({ contentType: "text/html", body: LOGIN }));
    try {
      await pair(context, id);
      const page = await context.newPage();
      await page.goto("https://shop.example/login");
      await askFromField(page, "#pass", last1);
      await page.waitForTimeout(2500);
      await expect(page.locator("#pass")).toHaveValue("");
      await expect(page.locator("#user")).toHaveValue("");
    } finally {
      await context.close();
    }
});

  test("shows the accounts list, fills a picked login and a form, and forgets it all when unpaired", async () => {
    const { context, id } = await launch();
    const last1 = fakeLast1();
    await context.route("https://auth.last1.id/**", last1.handler);
    await context.route("https://shop.example/**", (route) =>
      route.fulfill({ contentType: "text/html", body: route.request().url().endsWith("/join") ? SIGNUP : LOGIN }));
    try {
      await pair(context, id);
      const page = await context.newPage();
      await page.goto("https://shop.example/login");
      let popup = await openPopup(context, id, page);
      await expect(popup.locator("#host")).toHaveText("shop.example");
      await popup.click("#tab-accounts");
      await popup.click("#no-list .sync");
      await expect(popup.locator("#accounts h3")).toHaveText(["bank.example", "shop.example"], { timeout: 10_000 });
      await expect(popup.locator("#accounts")).toContainText("k7f2@relay.test");
      await expect(popup.locator("#sync-note")).toHaveText("");
      expect(asked(last1, "list")[0].host).toBeUndefined();
      await popup.fill("#search", "bank");
      await expect(popup.locator("#accounts h3")).toHaveText(["bank.example"]);
      const stored = await popup.evaluate(async () => JSON.stringify(await chrome.storage.local.get("list")));
      expect(stored).toContain("work@example.test");
      expect(stored).not.toContain(SAVED);
      if (process.env.LAST1_SHOTS) {
        await popup.fill("#search", "");
        await popup.screenshot({ path: `${process.env.LAST1_SHOTS}/accounts.png` });
      }

      // The login picked in the popup is the one the phone is asked for.
      await popup.click("#tab-site");
      if (process.env.LAST1_SHOTS) await popup.screenshot({ path: `${process.env.LAST1_SHOTS}/site.png` });
      await popup.getByRole("button", { name: "Fill work@example.test" }).click();
      await expect(page.locator("#pass")).toHaveValue(SAVED, { timeout: 10_000 });
      await expect(page.locator("#user")).toHaveValue("work@example.test");
      expect(asked(last1, "fill")[0]).toMatchObject({ host: "shop.example", username: "work@example.test" });

      await page.goto("https://shop.example/join");
      popup = await openPopup(context, id, page);
      await popup.click("#fill-details");
      await expect(page.locator("#first")).toHaveValue("Ana", { timeout: 10_000 });
      await expect(page.locator("#city")).toHaveValue("Austin");
      await expect(page.locator("#state")).toHaveValue("TX");
      await expect(page.locator("#country")).toHaveValue("US");
      expect(asked(last1, "profile")[0].host).toBe("shop.example");

      popup = await openPopup(context, id);
      await popup.click("#unpair");
      await popup.click("#unpair");
      await expect(popup.locator("#unpaired")).toBeVisible();
      expect(await popup.evaluate(async () => Object.keys(await chrome.storage.local.get()))).toEqual([]);
    } finally {
      await context.close();
    }
  });

  test("fills a two-factor code from the phone", async () => {
    const { context, id } = await launch();
    const last1 = fakeLast1();
    await context.route("https://auth.last1.id/**", last1.handler);
    await context.route("https://shop.example/**", (route) => route.fulfill({ contentType: "text/html", body: CODE }));
    try {
      await pair(context, id);
      const page = await context.newPage();
      await page.goto("https://shop.example/code");
      const box = await page.locator("#code").boundingBox();
      await expect.poll(async () => {
        await page.click("#code");
        await page.waitForTimeout(400);
        await page.mouse.click(box.x + box.width - 19, box.y + box.height / 2);
        await page.waitForTimeout(400);
        await page.mouse.click(box.x + 40, box.y + box.height + 28);
        await page.waitForTimeout(500);
        return asked(last1, "code").length;
      }, { timeout: 20_000, intervals: [0] }).toBe(1);
      await expect(page.locator("#code")).toHaveValue("042917", { timeout: 10_000 });
    } finally {
      await context.close();
    }
  });

  test("shows what is waiting, on the icon and in the popup", async () => {
    const { context, id } = await launch();
    const last1 = fakeLast1();
    const at = new Date().toISOString();
    last1.state.notices = [
      { id: "milestone:1", source: "program", title: "Fall class", body: "Example Org recorded a milestone. Confirm it or say it's wrong.", url: "https://auth.last1.id/programs", at },
      { id: "room:1", source: "parley", title: "Parley", body: "A room is paused. See why in Last1 Wallet on your iPhone.", url: "https://evil.example/", at },
    ];
    await context.route("https://auth.last1.id/**", last1.handler);
    try {
      await pair(context, id);
      const popup = await openPopup(context, id);
      const badge = () => popup.evaluate(() => chrome.action.getBadgeText({}));
      await expect.poll(badge).toBe("2");
      await popup.click("#tab-waiting");
      if (process.env.LAST1_SHOTS) await popup.screenshot({ path: `${process.env.LAST1_SHOTS}/waiting.png` });
      await expect(popup.locator("#notices h3")).toHaveText(["Fall class", "Parley"]);
      // Only Last1's program page can be opened from a notice.
      await expect(popup.getByRole("button", { name: "Review" })).toHaveCount(1);
      await popup.getByRole("button", { name: "Dismiss" }).first().click();
      await expect(popup.locator("#notices h3")).toHaveText(["Parley"]);
      await expect.poll(badge).toBe("1");
      // Still dismissed after the next check, and gone once Last1 ID drops it.
      await popup.reload();
      await popup.click("#tab-waiting");
      await expect(popup.locator("#notices h3")).toHaveText(["Parley"]);
      last1.state.notices = [];
      await popup.reload();
      await expect.poll(badge).toBe("");
    } finally {
      await context.close();
    }
  });

  test("keeps the list up to date by itself, until it is removed", async () => {
    const { context, id } = await launch();
    const last1 = fakeLast1();
    await context.route("https://auth.last1.id/**", last1.handler);
    // The phone sends a list after a change.
    const send = async (site, at) => {
      last1.state.list = "on";
      last1.state.sealedList = await seal(last1.state.key, "list", { v: 1, at, logins: [{ site, username: "ana", password: SAVED }], relays: [], total: 1 });
    };
    try {
      await pair(context, id);
      await send("first.example", 1000);
      const popup = await openPopup(context, id);
      await popup.click("#tab-accounts");
      const sites = popup.locator("#accounts h3");
      await expect(sites).toHaveText(["first.example"]);
      await expect(popup.locator("#list-updates")).toHaveText("Your iPhone keeps this list up to date.");
      expect(await popup.evaluate(async () => JSON.stringify(await chrome.storage.local.get()))).not.toContain(SAVED);
      const check = () => popup.evaluate(() => chrome.runtime.sendMessage({ action: "checkNotices" }));

      await send("second.example", 2000);
      await check();
      await expect(sites).toHaveText(["second.example"]);
      // An older list played back changes nothing.
      await send("first.example", 1000);
      await check();
      await expect(sites).toHaveText(["second.example"]);
      expect(last1.state.requests.size).toBe(0);

      // Removed while the server can't be told: nothing comes back, and it is told later.
      last1.state.stopFails = true;
      await popup.click("#remove-list");
      await expect(popup.locator("#no-list")).toBeVisible();
      await send("third.example", 3000);
      await check();
      await expect(popup.locator("#no-list")).toBeVisible();
      last1.state.stopFails = false;
      await check();
      expect(last1.state.list).toBe("off");
      await expect(popup.locator("#no-list")).toBeVisible();

      // Turned on again on the phone.
      await send("fourth.example", 4000);
      await check();
      await expect(sites).toHaveText(["fourth.example"]);
    } finally {
      await context.close();
    }
  });

  test("asks for notifications from a tab when the browser can't ask from the popup", async () => {
    const { context, id } = await launch();
    const last1 = fakeLast1();
    await context.route("https://auth.last1.id/**", last1.handler);
    const refuse = (page) => page.evaluate(() => {
      chrome.permissions.request = () => Promise.reject(new Error("Could not find an active window."));
    });
    try {
      await pair(context, id);
      const popup = await openPopup(context, id);
      await popup.click("#tab-waiting");
      await popup.evaluate(() => { window.close = () => {}; });
      await refuse(popup);
      const opened = context.waitForEvent("page");
      await popup.click("#alerts-on-button");
      const tab = await opened;
      await expect(tab.locator("#alerts-on-button")).toBeVisible();
      await expect(tab.locator("#alerts-hint")).toContainText("One more click");
      await expect(popup.locator("#error")).toHaveText("");
      // A browser that can't do it there either gets a plain answer, not another tab.
      await refuse(tab);
      const before = context.pages().length;
      await tab.click("#alerts-on-button");
      await expect(tab.locator("#error")).toContainText("This browser can't turn on notifications");
      expect(context.pages().length).toBe(before);
    } finally {
      await context.close();
    }
  });

  test("a trusted computer saves new logins without asking, but asks before changing one", async () => {
    const { context, id } = await launch();
    const last1 = fakeLast1();
    await context.route("https://auth.last1.id/**", last1.handler);
    await context.route("https://shop.example/**", (route) => route.fulfill({ contentType: "text/html", body: LOGIN }));
    const signIn = async (page, username, done) => {
      await page.goto("https://shop.example/login");
      await page.fill("#user", username);
      await page.fill("#pass", TYPED);
      await page.click("#go");
      await page.goto("https://shop.example/account");
      const viewport = page.viewportSize();
      await expect.poll(async () => {
        await page.mouse.click(viewport.width / 2 + 75, viewport.height - 52);
        return done();
      }, { timeout: 10_000 }).toBe(1);
    };
    try {
      await pair(context, id);
      last1.state.trusted = true;
      last1.state.list = "on";
      last1.state.sealedList = await seal(last1.state.key, "list", { v: 1, at: 1000, logins: [{ site: "shop.example", username: "ana" }], relays: [], total: 1 });
      const popup = await openPopup(context, id);
      await popup.click("#tab-accounts");
      await expect(popup.locator("#accounts")).toContainText("ana");
      const page = await context.newPage();
      await signIn(page, "bob", () => last1.state.saves.length);
      expect(last1.state.saves[0]).toMatchObject({ v: 1, host: "shop.example", username: "bob", password: TYPED });
      expect(last1.state.requests.size).toBe(0);
      await expect(popup.locator("#accounts")).toContainText("bob");
      await expect(popup.locator("#saves-waiting")).toContainText("1 new login is waiting");
      expect(await popup.evaluate(async () => JSON.stringify(await chrome.storage.local.get()))).not.toContain(TYPED);

      await signIn(page, "ana", () => asked(last1, "save").length);
      expect(last1.state.saves).toHaveLength(1);

      // Trust was turned off on the phone a moment ago: it asks instead.
      last1.state.trusted = false;
      await signIn(page, "carol", () => asked(last1, "save").length - 1);
      expect(last1.state.saves).toHaveLength(1);
    } finally {
      await context.close();
    }
  });
});
