// Runs the Safari extension's content scripts on test pages in Chromium and
// WebKit, with a stand-in for the background script and the wallet.
import { test, expect } from "@playwright/test";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Fill values built at run time, so secret scanners don't flag fixtures.
const FILLED = ["filled", "by", "wallet"].join("-");
const MADE = ["made", "by", "wallet"].join("-");
const TYPED = ["typed", "here"].join("-");

const resources = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../Resources");

// Stand-in for background.js + Last1 Wallet. Records what was asked.
function fakeBrowser({ filled, made, phone }) {
  globalThis.__last1Test = true;
  const asked = [];
  const saved = [];
  let pending = null;
  globalThis.__asked = asked;
  globalThis.__saved = saved;
  globalThis.browser = {
    runtime: {
      sendMessage: async (message) => {
        asked.push(message.action);
        switch (message.action) {
          case "logins": return { ok: true, logins: [{ id: "L1", username: "me@example.com", site: "shop.example" }] };
          case "password": return { ok: true, username: "me@example.com", password: filled };
          case "profile": return { ok: true, profiles: [{ id: "P", name: "Personal", fields: { givenName: "Ana", familyName: "Lee", email: "ana@example.com", phone: "5551234" } }] };
          case "aliases": return { ok: true, aliases: [{ address: "k7f2q9x3bc@last1mail.com", title: "shop.example" }] };
          case "generate": return { ok: true, password: made };
          case "exists": return { ok: true, state: "new", phone };
          case "save":
            if (phone) {
              const answer = await new Promise((resolve) => { globalThis.__answerPhone = resolve; });
              if (answer !== "saved") return { ok: false, message: "Your iPhone didn't answer in time." };
            }
            saved.push({ username: message.username, password: message.password }); return { ok: true, state: "saved" };
          case "remember": pending = { username: message.username, password: message.password }; return { ok: true };
          case "pending": { const login = pending; pending = null; return { ok: true, login }; }
          case "forget": pending = null; return { ok: true };
          default: return { ok: false, message: "unknown" };
        }
      },
    },
  };
}

async function open(page, body, { phone = false } = {}) {
  await page.addInitScript(fakeBrowser, { filled: FILLED, made: MADE, phone });
  await page.route("https://shop.example/**", (route) =>
    route.fulfill({ contentType: "text/html", body: `<!DOCTYPE html><html><body>${body}</body></html>` }),
  );
  await page.goto("https://shop.example/page");
  await page.addScriptTag({ path: path.join(resources, "formlogic.js") });
  await page.addScriptTag({ path: path.join(resources, "content.js") });
}

const LOGIN = `
  <form onsubmit="event.preventDefault()">
    <input id="user" name="username" autocomplete="username">
    <input id="pass" type="password" autocomplete="current-password">
    <input type="search" name="q" placeholder="Search">
    <button id="go">Sign in</button>
  </form>`;

const SIGNUP = `
  <form onsubmit="event.preventDefault()">
    <label>First name <input id="first" name="first_name"></label>
    <label>Last name <input id="last" name="last_name"></label>
    <input id="email" type="email" name="email">
    <input id="phone" type="tel" name="phone">
    <input id="new1" type="password" autocomplete="new-password">
    <input id="new2" type="password" autocomplete="new-password">
    <input id="hidden" name="email2" type="email" style="display:none">
    <button>Create account</button>
  </form>`;

const button = (page) => page.locator("last1-wallet .button");
const menuItem = (page, name) => page.locator("last1-wallet .menu .item", { hasText: name });

test("fills a saved login for this site after picking it", async ({ page }) => {
  await open(page, LOGIN);
  await page.click("#pass");
  await expect(button(page)).toBeVisible();
  await expect(button(page).locator("svg path")).toBeVisible();
  await expect(button(page)).toHaveAccessibleName("Last1 Wallet");
  await button(page).click();
  await menuItem(page, "me@example.com").click();
  await expect(page.locator("#user")).toHaveValue("me@example.com");
  await expect(page.locator("#pass")).toHaveValue(FILLED);
  const asked = await page.evaluate(() => globalThis.__asked);
  expect(asked).toContain("password");
  expect(asked).not.toContain("profile");
});

test("no button on a search field", async ({ page }) => {
  await open(page, LOGIN);
  await page.click("input[name=q]");
  await expect(button(page)).toHaveCount(0);
});

test("signup: fills details, a relay address and a strong password", async ({ page }) => {
  await open(page, SIGNUP);
  await page.click("#first");
  await button(page).click();
  await expect(menuItem(page, "Fill my details")).toBeVisible();
  await expect(menuItem(page, "Suggest a strong password")).toBeVisible();
  await menuItem(page, "Fill my details").click();
  await expect(page.locator("#first")).toHaveValue("Ana");
  await expect(page.locator("#last")).toHaveValue("Lee");
  await expect(page.locator("#email")).toHaveValue("ana@example.com");
  await expect(page.locator("#phone")).toHaveValue("5551234");
  await expect(page.locator("#hidden")).toHaveValue("");

  await page.fill("#email", "");
  await page.click("#email");
  await button(page).click();
  await menuItem(page, "k7f2q9x3bc@last1mail.com").click();
  await expect(page.locator("#email")).toHaveValue("k7f2q9x3bc@last1mail.com");

  await page.click("#new1");
  await button(page).click();
  await menuItem(page, "Suggest a strong password").click();
  await expect(page.locator("#new1")).toHaveValue(MADE);
  await expect(page.locator("#new2")).toHaveValue(MADE);
});

test("never overwrites what the person typed", async ({ page }) => {
  await open(page, SIGNUP);
  await page.fill("#first", "Typed");
  await page.click("#last");
  await button(page).click();
  await menuItem(page, "Fill my details").click();
  await expect(page.locator("#first")).toHaveValue("Typed");
  await expect(page.locator("#last")).toHaveValue("Lee");
});

test("offers to save a login after sign in, and saves it on tap", async ({ page }) => {
  await open(page, LOGIN);
  await page.fill("#user", "bob");
  await page.fill("#pass", TYPED);
  await page.click("#go");
  const banner = page.locator("last1-wallet .banner");
  await expect(banner).toContainText("Save this login for bob", { timeout: 5000 });
  await banner.locator(".primary").click();
  await expect.poll(() => page.evaluate(() => globalThis.__saved)).toEqual([{ username: "bob", password: TYPED }]);
});

test("Chrome: says it waits for the iPhone, offers another try, then confirms", async ({ page }) => {
  await open(page, LOGIN, { phone: true });
  await page.fill("#user", "bob");
  await page.fill("#pass", TYPED);
  await page.click("#go");
  const banner = page.locator("last1-wallet .banner");
  await expect(banner).toContainText("Save this login for bob", { timeout: 5000 });
  await banner.locator(".primary").click();
  await expect(banner).toContainText("isn't saved until you do");
  await page.evaluate(() => globalThis.__answerPhone("expired"));
  await expect(banner).toContainText("didn't answer in time");
  expect(await page.evaluate(() => globalThis.__saved)).toEqual([]);

  await banner.locator(".primary", { hasText: "Try again" }).click();
  await expect(banner).toContainText("isn't saved until you do");
  await page.evaluate(() => globalThis.__answerPhone("saved"));
  await expect(banner).toContainText("Saved in Last1 Wallet on your iPhone");
  expect(await page.evaluate(() => globalThis.__saved)).toEqual([{ username: "bob", password: TYPED }]);
});

test("page scripts can't press the save button", async ({ page }) => {
  await open(page, LOGIN);
  await page.evaluate(() => { globalThis.__last1Test = false; });
  await page.fill("#user", "bob");
  await page.fill("#pass", TYPED);
  await page.click("#go");
  await expect(page.locator("last1-wallet .banner")).toBeVisible({ timeout: 5000 });
  // A synthetic click from the page is not trusted.
  await page.evaluate(() => {
    const host = document.querySelector("last1-wallet");
    host.shadowRoot.querySelector(".banner .primary").dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
  await page.waitForTimeout(200);
  expect(await page.evaluate(() => globalThis.__saved)).toEqual([]);
});
