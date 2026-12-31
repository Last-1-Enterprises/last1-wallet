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
  let identifier = "";
  globalThis.last1ViaPhone = phone; // Chrome's shim.js sets this.
  globalThis.__asked = asked;
  globalThis.__saved = saved;
  globalThis.browser = {
    runtime: {
      onMessage: { addListener() {} },
      sendMessage: async (message) => {
        asked.push(message.action);
        switch (message.action) {
          case "logins": return { ok: true, logins: [{ id: "L1", username: "me@example.com", site: "shop.example" }] };
          case "password": return { ok: true, username: "me@example.com", password: filled };
          case "profile": return { ok: true, profiles: [{ id: "P", name: "Personal", fields: { givenName: "Ana", familyName: "Lee", email: "ana@example.com", phone: "5551234" } }] };
          case "aliases": return { ok: true, aliases: [{ address: "k7f2q9x3bc@last1mail.com", title: "shop.example" }], canCreate: phone };
          case "newAlias": return { ok: true, address: "new1@last1mail.com" };
          case "hasCode": return { ok: true, hasCode: phone };
          case "code": return { ok: true, code: "042917" };
          case "generate": return { ok: true, password: made };
          case "exists": return { ok: true, state: "new", phone };
          case "save":
            if (phone) {
              const answer = await new Promise((resolve) => { globalThis.__answerPhone = resolve; });
              if (answer !== "saved") return { ok: false, message: "Your iPhone didn't answer in time." };
            }
            saved.push({ username: message.username, password: message.password }); return { ok: true, state: "saved" };
          // As both background scripts do: a password step without a username uses the one from the step before.
          case "identifier": identifier = message.username; return { ok: true };
          case "remember": pending = { username: message.username || identifier, password: message.password }; return { ok: true };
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

test("Safari: no two-factor button and no new relay addresses, which need the iPhone app", async ({ page }) => {
  await open(page, `<input id="code" autocomplete="one-time-code">${SIGNUP}`);
  await page.click("#code");
  await expect(button(page)).toHaveCount(0);
  await page.click("#email");
  await button(page).click();
  await expect(menuItem(page, "k7f2q9x3bc@last1mail.com")).toBeVisible();
  await expect(menuItem(page, "Make a new address")).toHaveCount(0);
});

test("Chrome: makes a relay address, and fills a code split over six boxes", async ({ page }) => {
  const boxes = `<input id="d0" autocomplete="one-time-code" maxlength="1">${`<input class="d" maxlength="1">`.repeat(5)}`;
  await open(page, `<form id="codes">${boxes}</form><input id="cvv" name="security_code">${SIGNUP}`, { phone: true });
  await page.click("#email");
  await button(page).click();
  await menuItem(page, "Make a new address").click();
  await expect(page.locator("#email")).toHaveValue("new1@last1mail.com");
  await page.click("#cvv");
  await expect(button(page)).toHaveCount(0);
  await page.click("#d0");
  await button(page).click();
  await menuItem(page, "two-factor code").click();
  await expect.poll(() => page.$$eval("#codes input", (all) => all.map((box) => box.value).join(""))).toBe("042917");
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
  await expect(banner).toContainText("Save this login?", { timeout: 5000 });
  await expect(banner).toContainText("bob");
  await banner.locator(".primary").click();
  await expect.poll(() => page.evaluate(() => globalThis.__saved)).toEqual([{ username: "bob", password: TYPED }]);
});

test("Chrome: says it waits for the iPhone, offers another try, then confirms", async ({ page }) => {
  await open(page, LOGIN, { phone: true });
  await page.fill("#user", "bob");
  await page.fill("#pass", TYPED);
  await page.click("#go");
  const banner = page.locator("last1-wallet .banner");
  await expect(banner).toContainText("Save this login?", { timeout: 5000 });
  await expect(banner).toContainText("bob");
  await banner.locator(".primary").click();
  await expect(banner).toContainText("Approve on your iPhone to save");
  await page.evaluate(() => globalThis.__answerPhone("expired"));
  await expect(banner).toContainText("didn't answer in time");
  expect(await page.evaluate(() => globalThis.__saved)).toEqual([]);

  await banner.locator(".primary", { hasText: "Try again" }).click();
  await expect(banner).toContainText("Approve on your iPhone to save");
  await page.evaluate(() => globalThis.__answerPhone("saved"));
  await expect(banner).toContainText("Saved in Last1 Wallet");
  expect(await page.evaluate(() => globalThis.__saved)).toEqual([{ username: "bob", password: TYPED }]);
});

test("the waiting message closes by itself and with the X, and the save still finishes", async ({ page }) => {
  await open(page, LOGIN, { phone: true });
  const banner = page.locator("last1-wallet .banner");
  const submit = async () => {
    await page.fill("#user", "bob");
    await page.fill("#pass", TYPED);
    await page.click("#go");
    await expect(banner).toContainText("Save this login?", { timeout: 5000 });
  };
  await submit();
  // A question stays until it is answered.
  await page.waitForTimeout(7000);
  await expect(banner).toContainText("Save this login?");
  await banner.locator(".primary").click();
  await expect(banner).toContainText("Approve on your iPhone to save");
  await page.mouse.move(5, 5);
  await expect(banner).toHaveCount(0, { timeout: 8000 });
  await page.evaluate(() => globalThis.__answerPhone("saved"));
  await expect(banner).toContainText("Saved in Last1 Wallet");
  await expect(banner).toHaveCount(0, { timeout: 6000 });

  await submit();
  await banner.locator(".primary").click();
  await banner.getByRole("button", { name: "Close" }).click();
  await expect(banner).toHaveCount(0);
  await page.evaluate(() => globalThis.__answerPhone("expired"));
  await expect(banner).toContainText("didn't answer in time");
});

// The kinds of login page people meet. Each must save the username too.
const PASSWORD = `<input id="pass" type="password">`;
const TWO_STEP = (email) => `
  <div id="one">${email}<button id="next" type="button" onclick="one.hidden = true; two.hidden = false">Next</button></div>
  <div id="two" hidden><p>Signing in as you</p>${PASSWORD}<button id="go" type="button">Sign in</button></div>`;
const PAGES = {
  "labelled username": `<form onsubmit="event.preventDefault()"><input id="user" name="username">${PASSWORD}<button id="go">Go</button></form>`,
  "email type": `<form onsubmit="event.preventDefault()"><input id="user" type="email">${PASSWORD}<button id="go">Go</button></form>`,
  "phone number": `<form onsubmit="event.preventDefault()"><input id="user" type="tel" name="mobile">${PASSWORD}<button id="go">Go</button></form>`,
  "member number": `<form onsubmit="event.preventDefault()"><label>Member number <input id="user" name="mbr"></label>${PASSWORD}<button id="go">Go</button></form>`,
  "no name or label": `<form onsubmit="event.preventDefault()"><input id="user" name="f1">${PASSWORD}<button id="go">Go</button></form>`,
  "no form, no name": `<div><input id="user">${PASSWORD}<button id="go" type="button">Go</button></div>`,
  "two steps on one page": TWO_STEP(`<input id="user" type="email" name="identifier">`),
  "two steps, each its own form": `
    <form id="one" novalidate onsubmit="event.preventDefault(); one.hidden = true; two.hidden = false"><input id="user" type="email"><button id="next">Next</button></form>
    <form id="two" hidden onsubmit="event.preventDefault()">${PASSWORD}<button id="go">Go</button></form>`,
  "two steps, phone number": TWO_STEP(`<input id="user" type="tel" autocomplete="tel">`),
};
for (const [name, body] of Object.entries(PAGES)) {
  test(`saves the username: ${name}`, async ({ page }) => {
    await open(page, `<input type="search" name="q" value="shoes">${body}`);
    await page.fill("#user", "5551234567");
    if (body.includes('id="next"')) await page.click("#next");
    await page.fill("#pass", TYPED);
    await page.click("#go");
    await expect(page.locator("last1-wallet .banner .detail")).toHaveText("5551234567", { timeout: 5000 });
  });
}

// The password step carries the username in a field the person can't type in.
for (const [name, field] of Object.entries({
  "hidden input": `<input type="hidden" name="username" value="ana@example.com">`,
  "read-only email": `<input type="email" value="ana@example.com" readonly>`,
  "invisible username": `<input autocomplete="username" value="ana@example.com" style="display:none">`,
})) {
  test(`saves the username on a password step with a ${name}`, async ({ page }) => {
    await open(page, `<form onsubmit="event.preventDefault()"><input type="hidden" name="login_challenge" value="abc123">${field}${PASSWORD}<button id="go">Go</button></form>`);
    await page.fill("#pass", TYPED);
    await page.click("#go");
    await expect(page.locator("last1-wallet .banner .detail")).toHaveText("ana@example.com", { timeout: 5000 });
  });
}

test("never saves a search, a code or a hidden token as the username", async ({ page }) => {
  await open(page, `<form onsubmit="event.preventDefault()">
    <input type="hidden" name="login_challenge" value="abc123"><input type="search" name="q" value="shoes">
    <input name="otp" value="123456">${PASSWORD}<button id="go">Go</button></form>`);
  await page.fill("#pass", TYPED);
  await page.click("#go");
  await expect(page.locator("last1-wallet .banner .detail")).toHaveText("shop.example", { timeout: 5000 });
});

test("the save popup is small, centered at the bottom, and fits a phone", async ({ page }) => {
  await open(page, LOGIN);
  await page.fill("#user", `${"long".repeat(20)}@example.com`);
  await page.fill("#pass", TYPED);
  await page.click("#go");
  const banner = page.locator("last1-wallet .banner");
  await expect(banner).toBeVisible({ timeout: 5000 });
  for (const size of [{ width: 1280, height: 720 }, { width: 320, height: 568 }]) {
    await page.setViewportSize(size);
    // Read after the entrance animation.
    await expect.poll(async () => {
      const box = await banner.boundingBox();
      return box.width <= 320 && box.height < 180 && box.x >= 0
        && Math.abs(box.x + box.width / 2 - size.width / 2) <= 1
        && Math.abs(size.height - (box.y + box.height) - 20) <= 1;
    }).toBe(true);
  }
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
