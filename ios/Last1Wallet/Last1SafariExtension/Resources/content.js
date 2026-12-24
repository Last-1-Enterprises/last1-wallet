// Puts a small Last1 button in login and signup fields, fills what the
// person picks, and offers to save a login after they submit it.
//
// The page can't see or click this UI: it lives in a closed shadow root and
// only trusted (real) clicks count. Passwords come from the wallet only after
// Face ID, and only for this page's own site (the background script checks
// the tab's address, not anything the page says).
"use strict";

(function () {
  if (window.top !== window || window.__last1Loaded) return;
  window.__last1Loaded = true;
  const F = globalThis.Last1Form;
  const testing = Boolean(globalThis.__last1Test);
  const send = (message) => browser.runtime.sendMessage(message);

  // ---- UI shell -----------------------------------------------------------

  const host = document.createElement("last1-wallet");
  host.style.cssText = "all: initial; position: absolute; top: 0; left: 0; z-index: 2147483647;";
  const shadow = host.attachShadow({ mode: testing ? "open" : "closed" });
  shadow.innerHTML = `
    <style>
      :host { all: initial; }
      * { box-sizing: border-box; font: 15px -apple-system, system-ui, sans-serif; }
      .button { position: absolute; width: 26px; height: 26px; border-radius: 13px; border: 0;
        background: #111; color: #fff; font-weight: 700; font-size: 13px; cursor: pointer; padding: 0; }
      .menu, .banner { position: absolute; min-width: 240px; max-width: 320px; background: #fff; color: #111;
        border-radius: 12px; box-shadow: 0 8px 28px rgba(0,0,0,.22); padding: 6px; }
      .banner { position: fixed; left: 12px; right: 12px; bottom: 12px; max-width: none; padding: 12px; }
      .item { display: block; width: 100%; text-align: left; border: 0; background: none; color: inherit;
        padding: 10px 12px; border-radius: 8px; cursor: pointer; }
      .item:hover { background: #f1f1f1; }
      .note { padding: 10px 12px; color: #555; }
      .title { padding: 6px 12px 2px; color: #555; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
      .row { display: flex; gap: 8px; justify-content: flex-end; margin-top: 10px; }
      .primary { background: #111; color: #fff; border: 0; border-radius: 8px; padding: 9px 14px; cursor: pointer; }
      .secondary { background: #eee; color: #111; border: 0; border-radius: 8px; padding: 9px 14px; cursor: pointer; }
      @media (prefers-color-scheme: dark) {
        .menu, .banner { background: #1c1c1e; color: #f2f2f2; }
        .item:hover { background: #2c2c2e; } .note, .title { color: #aaa; }
        .button, .primary { background: #f2f2f2; color: #111; } .secondary { background: #3a3a3c; color: #f2f2f2; }
      }
    </style>`;
  const ensureHost = () => { if (!host.isConnected) document.documentElement.appendChild(host); };

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = text;
    return node;
  }

  // Only real clicks count, so page scripts can't press our buttons.
  function onTap(node, handler) {
    node.addEventListener("click", (event) => {
      event.preventDefault();
      event.stopPropagation();
      if (!event.isTrusted && !globalThis.__last1Test) return;
      handler(event);
    });
  }

  let button = null;
  let menu = null;
  let banner = null;
  let current = null; // { field, info }

  const WAITING = "Approve this on your iPhone within 2 minutes. No alert? Open Last1 Wallet, then Me > Computers > Check login requests.";

  function place(node, field, below) {
    const rect = field.getBoundingClientRect();
    const top = window.scrollY + (below ? rect.bottom + 4 : rect.top + (rect.height - 26) / 2);
    const left = window.scrollX + (below ? rect.left : rect.right - 32);
    node.style.top = `${Math.max(0, top)}px`;
    node.style.left = `${Math.max(0, left)}px`;
  }

  function closeMenu() { if (menu) { menu.remove(); menu = null; } }
  function hideButton() { if (button) { button.remove(); button = null; } closeMenu(); }

  function showButton(field, info) {
    ensureHost();
    current = { field, info };
    if (!button) {
      button = el("button", "button", "L1");
      button.setAttribute("aria-label", "Last1 Wallet");
      onTap(button, () => (menu ? closeMenu() : openMenu()));
      shadow.appendChild(button);
    }
    place(button, field, false);
  }

  function openMenu() {
    closeMenu();
    if (!current) return;
    menu = el("div", "menu");
    menu.setAttribute("role", "menu");
    shadow.appendChild(menu);
    place(menu, current.field, true);
    buildMenu(menu, current.info).catch(() => note(menu, "Last1 Wallet couldn't load this. Open the app and try again."));
  }

  function note(container, text) { container.appendChild(el("div", "note", text)); }
  function title(container, text) { container.appendChild(el("div", "title", text)); }
  function item(container, text, handler) {
    const node = el("button", "item", text);
    node.setAttribute("role", "menuitem");
    onTap(node, async () => {
      try { await handler(); } catch (error) { showError(error); }
    });
    container.appendChild(node);
  }

  function showError(error) {
    closeMenu();
    const message = (error && error.message) || "Last1 Wallet couldn't do that.";
    showBanner(message, [{ label: "OK", primary: true }]);
  }

  async function ask(message) {
    const reply = await send(message);
    if (!reply || reply.ok !== true) throw new Error((reply && reply.message) || "Last1 Wallet couldn't do that.");
    return reply;
  }

  // ---- Menu contents -----------------------------------------------------

  async function buildMenu(container, info) {
    const kind = info.kind;
    if (kind === "login" || kind === "identifier") {
      await addLogins(container, info);
    }
    if (kind === "signup" || kind === "identifier" || kind === "details") {
      item(container, "Fill my details", () => fillProfile(info));
    }
    if (kind === "signup" || kind === "identifier") {
      await addRelay(container, info);
    }
    if (kind === "signup") {
      item(container, "Suggest a strong password", () => fillGenerated(info));
    }
    if (kind === "signup" || kind === "details") {
      // A signup page that also has a sign-in link often reuses the form.
      await addLogins(container, info, { quiet: true });
    }
  }

  async function addLogins(container, info, { quiet = false } = {}) {
    const reply = await ask({ action: "logins" });
    if (reply.logins.length === 0) {
      if (!quiet) note(container, "No saved login for this site.");
      return;
    }
    title(container, "Saved logins");
    for (const login of reply.logins) {
      item(container, login.username || "(no username)", () => fillLogin(info, login.id));
    }
  }

  async function addRelay(container, info) {
    const reply = await ask({ action: "aliases" });
    if (reply.aliases.length === 0) return;
    const target = info.fields.find((f) => f.kind === "email");
    if (!target) return;
    title(container, "Hide my email");
    for (const alias of reply.aliases.slice(0, 5)) {
      item(container, `${alias.address} · ${alias.title}`, () => {
        F.setValue(target.el, alias.address);
        closeMenu();
      });
    }
  }

  // ---- Filling -----------------------------------------------------------

  async function fillLogin(info, id) {
    closeMenu();
    // Chrome asks the iPhone, which can take a while; Safari has Face ID right here.
    if (id === "phone") showBanner(WAITING, []);
    const reply = await ask({ action: "password", id });
    if (id === "phone") closeBanner();
    const fields = F.describe(current.field).fields;
    const user = F.usernameField(fields);
    if (user && reply.username) F.setValue(user.el, reply.username);
    for (const field of F.passwordFields(fields)) {
      if (field.kind === "password") F.setValue(field.el, reply.password);
    }
    remember(fields);
  }

  async function fillProfile(info) {
    closeMenu();
    const reply = await ask({ action: "profile" });
    const profiles = reply.profiles;
    if (profiles.length === 1) return applyProfile(profiles[0]);
    // More than one profile: let them pick.
    menu = el("div", "menu");
    shadow.appendChild(menu);
    place(menu, current.field, true);
    title(menu, "Which details?");
    for (const profile of profiles) item(menu, profile.name, () => { closeMenu(); applyProfile(profile); });
  }

  function applyProfile(profile) {
    const fields = F.describe(current.field).fields;
    for (const field of fields) {
      if (!F.PROFILE_KINDS.includes(field.kind)) continue;
      if (field.el.value) continue; // never overwrite what they typed
      const value = F.profileValue(field.kind, profile.fields);
      if (value) F.setValue(field.el, value);
    }
  }

  async function fillGenerated(info) {
    closeMenu();
    const reply = await ask({ action: "generate" });
    const fields = F.describe(current.field).fields;
    const targets = F.passwordFields(fields, { onlyNew: true });
    const list = targets.length ? targets : F.passwordFields(fields);
    for (const field of list) F.setValue(field.el, reply.password);
    remember(fields);
  }

  // ---- Saving after submit ----------------------------------------------

  let lastSeen = null; // { username, password }

  function remember(fields) {
    const passwords = F.passwordFields(fields).map((f) => f.el.value).filter(Boolean);
    if (passwords.length === 0) return;
    const newOnes = F.passwordFields(fields, { onlyNew: true }).map((f) => f.el.value).filter(Boolean);
    const user = F.usernameField(fields);
    lastSeen = {
      username: user ? user.el.value.trim() : "",
      password: newOnes[newOnes.length - 1] || passwords[passwords.length - 1],
    };
  }

  async function offerSave(login) {
    if (!login || !login.password) return;
    const { state, phone } = await ask({ action: "exists", username: login.username, password: login.password });
    if (state === "same") return;
    const who = login.username ? ` for ${login.username}` : "";
    const text = state === "changed"
      ? `Update the password saved in Last1 Wallet${who}?`
      : `Save this login${who} in Last1 Wallet?`;
    showBanner(text, [
      { label: "Not now", action: () => send({ action: "forget" }) },
      {
        label: state === "changed" ? "Update" : "Save",
        primary: true,
        action: () => (phone ? saveOnPhone(login) : save(login)),
      },
    ]);
  }

  async function save(login) {
    await ask({ action: "save", username: login.username, password: login.password });
    send({ action: "forget" });
  }

  // Chrome: nothing is saved until the person approves it on their iPhone.
  async function saveOnPhone(login) {
    showBanner(`${WAITING} The login isn't saved until you do.`, []);
    try {
      await save(login);
    } catch (error) {
      showBanner((error && error.message) || "Last1 Wallet couldn't save that.", [
        { label: "Not now", action: () => send({ action: "forget" }) },
        { label: "Try again", primary: true, action: () => saveOnPhone(login) },
      ]);
      return;
    }
    showBanner("Saved in Last1 Wallet on your iPhone.", [{ label: "OK", primary: true }]);
  }

  function closeBanner() { if (banner) { banner.remove(); banner = null; } }

  function showBanner(text, buttons) {
    ensureHost();
    if (banner) banner.remove();
    banner = el("div", "banner");
    banner.setAttribute("role", "dialog");
    banner.appendChild(el("div", null, text));
    const row = el("div", "row");
    for (const spec of buttons) {
      const node = el("button", spec.primary ? "primary" : "secondary", spec.label);
      onTap(node, async () => {
        closeBanner();
        try { if (spec.action) await spec.action(); } catch (error) { showError(error); }
      });
      row.appendChild(node);
    }
    banner.appendChild(row);
    shadow.appendChild(banner);
  }

  // A submit usually navigates away, so the background script holds the
  // login for this tab for two minutes and the next page shows the offer.
  function captureSubmit(target) {
    const scopeField = target && target.querySelector ? target.querySelector("input[type=password]") : null;
    const field = scopeField || (current && current.field);
    if (field) remember(F.describe(field).fields);
    if (!lastSeen) return;
    const login = lastSeen;
    lastSeen = null;
    send({ action: "remember", username: login.username, password: login.password });
    // Pages that don't navigate (single-page apps) get the offer here.
    setTimeout(() => {
      send({ action: "pending" }).then((reply) => {
        if (reply && reply.login) offerSave(reply.login).catch(() => {});
      });
    }, 1500);
  }

  document.addEventListener("submit", (event) => captureSubmit(event.target), true);
  document.addEventListener("click", (event) => {
    const target = event.target && event.target.closest && event.target.closest("button, input[type=submit], [role=button]");
    if (!target || !event.isTrusted) return;
    const scope = target.form || document;
    if (scope.querySelector && scope.querySelector("input[type=password]")) captureSubmit(scope);
  }, true);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && event.target && event.target.tagName === "INPUT" && event.isTrusted) {
      captureSubmit(event.target.form || document);
    }
  }, true);

  // ---- Focus tracking ----------------------------------------------------

  document.addEventListener("focusin", (event) => {
    const field = event.target;
    if (!field || field.tagName !== "INPUT") return;
    const info = F.describe(field);
    if (!info.kind || !F.fieldKind(field)) { hideButton(); return; }
    showButton(field, info);
  }, true);

  document.addEventListener("input", (event) => {
    if (event.target && event.target.type === "password" && event.isTrusted) remember(F.describe(event.target).fields);
  }, true);

  document.addEventListener("pointerdown", (event) => {
    if (event.composedPath().includes(host)) return;
    if (current && event.target === current.field) return;
    closeMenu();
  }, true);

  window.addEventListener("resize", () => { if (button && current) place(button, current.field, false); });

  // A login submitted on the previous page of this tab.
  send({ action: "pending" }).then((reply) => {
    if (reply && reply.login) offerSave(reply.login).catch(() => {});
  }).catch(() => {});

  if (testing) globalThis.__last1 = { shadow, openMenu, offerSave };
})();
