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

// The server and the phone, in one. Mirrors docs/DESKTOP_APPROVAL.md.
function fakeLast1({ approve = true } = {}) {
  const state = { offers: new Map(), pairings: new Map(), requests: new Map(), seen: [], next: 1, key: null, token: null };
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
      const reply = asked.type === "fill"
        ? { v: 1, rid: asked.rid, status: approve ? "approved" : "declined", username: "ana@example.test", password: approve ? SAVED : undefined }
        : { v: 1, rid: asked.rid, status: approve ? "saved" : "declined" };
      state.requests.get(id).reply = await seal(state.key, `reply|${id}`, reply);
      return json(route, 201, { id, expires_in: 120 });
    }
    const poll = url.pathname.match(/^\/api\/desktop\/requests\/(r\d+)$/);
    if (method === "GET" && poll) {
      const saved = state.requests.get(poll[1]);
      if (!saved) return json(route, 404, { status: "unknown" });
      return json(route, 200, { status: "answered", sealed_reply: saved.reply });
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
});
