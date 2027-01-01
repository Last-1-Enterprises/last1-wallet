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
  // Chrome (shim.js): the wallet is on the iPhone, so each answer takes a moment.
  const viaPhone = Boolean(globalThis.last1ViaPhone);
  const send = (message) => browser.runtime.sendMessage(message);

  // ---- UI shell -----------------------------------------------------------

  const host = document.createElement("last1-wallet");
  host.style.cssText = "all: initial; position: absolute; top: 0; left: 0; z-index: 2147483647;";
  const shadow = host.attachShadow({ mode: testing ? "open" : "closed" });
  shadow.innerHTML = `
    <style>
      :host { all: initial; }
      * { box-sizing: border-box; font: 15px -apple-system, system-ui, sans-serif; }
      .button { position: absolute; width: 26px; height: 26px; border: 0; border-radius: 6px;
        background: none; cursor: pointer; padding: 1px; }
      .button svg { display: block; width: 24px; height: 24px; }
      /* Glass in the wallet's colors (Brand.swift, Cobalt Mono). Opaque enough to
         read on any page; solid when the person asks for less transparency. */
      .menu, .banner {
        --text: #0d0d12; --quiet: #46465a; --glass: rgba(250,250,255,.74); --solid: #fdfdff;
        --edge: rgba(255,255,255,.75); --line: rgba(13,13,18,.1); --hover: rgba(15,98,254,.1);
        --fill: #0f62fe; --on-fill: #fff; --soft: rgba(13,13,18,.08);
        color: var(--text); background: var(--glass);
        -webkit-backdrop-filter: blur(24px) saturate(180%); backdrop-filter: blur(24px) saturate(180%);
        border: 1px solid var(--line);
        box-shadow: inset 0 1px 0 var(--edge), inset 0 0 0 .5px var(--edge), 0 12px 36px rgba(10,10,30,.22); }
      .menu { position: absolute; min-width: 240px; max-width: 320px; border-radius: 16px; padding: 6px; }
      .banner { position: fixed; left: 50%; bottom: calc(20px + env(safe-area-inset-bottom, 0px));
        width: 320px; max-width: calc(100vw - 24px); transform: translateX(-50%);
        border-radius: 22px; padding: 14px; animation: rise .25s ease-out; }
      @keyframes rise { from { opacity: 0; transform: translate(-50%, 12px); } }
      .head { display: flex; align-items: center; gap: 10px; }
      .head svg { flex: none; width: 30px; height: 30px; }
      .words { flex: 1; min-width: 0; }
      .heading { font-weight: 600; line-height: 1.3; overflow-wrap: anywhere; }
      .detail { color: var(--quiet); font-size: 13px; line-height: 1.35; margin-top: 1px; overflow-wrap: anywhere; }
      .close { flex: none; align-self: flex-start; width: 28px; height: 28px; margin: -6px -6px 0 0; padding: 0;
        border: 0; border-radius: 50%; background: none; color: var(--quiet); font-size: 20px; line-height: 1; cursor: pointer; }
      .close:hover { background: var(--soft); color: var(--text); }
      .item { display: block; width: 100%; text-align: left; border: 0; background: none; color: inherit;
        padding: 10px 12px; border-radius: 10px; cursor: pointer; }
      .item:hover { background: var(--hover); }
      .note { padding: 10px 12px; color: var(--quiet); }
      .title { padding: 6px 12px 2px; color: var(--quiet); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
      .row { display: flex; gap: 8px; margin-top: 12px; }
      .primary, .secondary { flex: 1; border: 0; border-radius: 999px; padding: 8px 14px; font-size: 14px; font-weight: 600; cursor: pointer; }
      .primary { background: var(--fill); color: var(--on-fill); }
      .secondary { background: var(--soft); color: var(--text); }
      .primary:hover, .secondary:hover { filter: brightness(1.08); }
      button:focus-visible { outline: 2px solid var(--fill, #0f62fe); outline-offset: 2px; }
      @media (prefers-color-scheme: dark) {
        .menu, .banner {
          --text: #f8f8fc; --quiet: #b4b4c6; --glass: rgba(22,22,30,.74); --solid: #16161c;
          --edge: rgba(255,255,255,.14); --line: rgba(255,255,255,.1); --hover: rgba(140,113,255,.2);
          --fill: #8c71ff; --on-fill: #0a0a0c; --soft: rgba(255,255,255,.12); }
      }
      @media (prefers-reduced-transparency: reduce) {
        .menu, .banner { background: var(--solid); -webkit-backdrop-filter: none; backdrop-filter: none; }
      }
      @media (prefers-reduced-motion: reduce) { .banner { animation: none; } }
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

  // The Last1 mark, traced from images/icon-512.png. Inline, so a page's image
  // policy can't block it and pages can't look for an extension file.
  const MARK = `<svg viewBox="0 0 48 48" aria-hidden="true"><defs><linearGradient id="last1-mark" gradientUnits="userSpaceOnUse" x1="24" y1="0" x2="24" y2="48"><stop stop-color="#13c0f2"/><stop offset=".45" stop-color="#1c90f2"/><stop offset=".72" stop-color="#4e5ff3"/><stop offset="1" stop-color="#6f30ed"/></linearGradient></defs><path fill="url(#last1-mark)" fill-rule="evenodd" d="M25.8 46.7C25.0 46.3 23.9 45.5 23.0 44.5C22.0 43.5 21.9 43.4 21.5 43.7C20.4 44.5 18.1 45.6 17.7 45.6C17.0 45.6 16.6 45.2 16.6 44.5C16.6 43.8 16.8 43.6 18.1 42.9C18.6 42.7 19.4 42.2 19.9 41.9C22.2 40.6 22.6 40.7 24.2 42.3C25.2 43.4 25.9 44.0 26.7 44.5C27.2 44.8 27.5 45.1 27.5 45.5C27.6 46.6 26.8 47.2 25.8 46.7ZM30.4 44.3C26.8 42.5 24.6 40.2 23.7 37.1L23.4 36.1L23.3 29.4C23.3 25.7 23.3 22.6 23.3 22.6C23.2 22.6 22.8 22.9 22.3 23.2C21.8 23.6 21.3 24.0 21.2 24.0C20.6 24.3 19.7 23.7 19.7 22.9C19.7 22.3 20.0 22.1 22.2 20.5C24.1 19.1 24.4 19.0 25.1 19.5C25.7 19.8 25.7 19.5 25.7 28.0L25.7 35.9L26.0 36.6C26.8 38.8 28.5 40.5 31.5 42.2C32.6 42.8 32.7 42.9 32.7 43.6C32.7 44.2 32.5 44.4 32.0 44.7C31.6 44.9 31.6 44.9 30.4 44.3ZM12.9 42.3C12.0 41.4 12.4 40.8 14.7 39.7C15.6 39.3 17.1 38.4 18.1 37.8C20.1 36.6 20.6 36.5 21.1 37.2C21.8 38.0 20.7 39.1 17.3 41.1C14.4 42.7 13.5 42.9 12.9 42.3ZM34.7 41.4C29.7 39.2 28.0 36.9 28.0 32.5C28.0 30.4 28.1 29.7 29.1 27.4C29.9 25.5 30.2 24.5 30.2 23.3C30.2 18.0 24.8 15.2 20.5 18.4C19.5 19.1 18.7 20.3 18.0 22.2C17.2 24.4 15.7 26.1 13.1 28.0C12.0 28.9 8.8 30.3 8.2 30.2C7.4 30.1 7.0 29.0 7.6 28.3C7.8 28.1 7.9 28.0 8.0 28.0C8.1 28.0 9.9 27.1 10.8 26.6C12.3 25.8 13.6 24.7 14.5 23.5C15.0 22.9 15.9 21.4 15.9 21.2C15.9 20.9 17.0 18.8 17.5 18.1C18.6 16.7 20.2 15.6 21.7 15.1C22.1 15.0 22.5 14.9 22.7 14.8C23.7 14.5 26.0 14.7 27.3 15.2C29.8 16.3 31.1 17.8 32.3 20.9C32.3 21.1 32.4 21.9 32.4 22.7C32.5 24.8 32.2 26.2 31.3 28.3C30.5 29.9 30.2 31.4 30.3 32.6C30.6 36.0 31.7 37.4 35.6 39.1C36.3 39.5 36.7 39.9 36.7 40.5C36.7 41.4 35.7 41.9 34.7 41.4ZM10.3 38.9C9.6 38.5 9.4 37.9 9.8 37.3C9.9 37.0 10.2 36.8 11.6 36.2C13.7 35.4 16.5 33.7 18.5 32.0C20.0 30.9 20.2 30.8 20.8 31.4C21.6 32.2 21.1 33.1 18.4 35.0C16.2 36.6 14.1 37.8 11.8 38.7C10.6 39.2 10.7 39.2 10.3 38.9ZM36.9 37.4C34.9 36.8 33.3 35.3 32.8 33.8C32.3 32.3 32.4 31.0 33.3 29.0C35.2 24.4 35.0 20.5 32.8 17.0C31.6 15.2 29.5 13.6 27.6 13.0C26.5 12.6 26.3 12.6 25.3 12.4C21.5 12.0 17.2 14.3 15.2 17.8C14.7 18.7 14.6 19.1 14.2 19.8C13.3 22.1 12.4 23.2 10.5 24.3C8.8 25.4 8.1 25.6 7.6 25.3C6.5 24.6 6.7 23.6 8.1 22.9C10.4 21.8 11.3 20.8 12.2 18.6C13.6 15.2 16.5 12.2 19.4 11.1C23.2 9.6 26.4 9.7 29.8 11.3C32.7 12.7 35.2 15.5 36.2 18.7C37.4 22.6 37.2 25.5 35.4 30.0C34.6 32.0 34.7 33.0 35.8 34.1C36.2 34.6 37.5 35.2 38.2 35.3C39.4 35.4 39.8 36.6 39.0 37.3C38.6 37.8 38.0 37.8 36.9 37.4ZM8.5 34.4C7.6 33.6 8.0 32.8 9.8 32.1C10.9 31.6 12.1 31.1 12.7 30.7C12.9 30.6 13.2 30.4 13.4 30.3C14.3 29.8 16.0 28.5 17.0 27.5C18.2 26.3 18.5 26.2 19.2 26.5C19.6 26.7 19.9 27.2 19.8 27.7C19.6 28.8 15.6 32.0 12.5 33.5C9.6 34.9 9.0 35.0 8.5 34.4ZM37.7 32.9C36.9 32.4 36.9 31.9 37.5 30.3C38.7 27.6 39.0 25.6 38.9 22.8C38.8 21.4 38.9 21.2 39.0 21.0C39.5 20.4 40.2 20.4 40.7 20.9L41.1 21.2L41.1 22.7C41.2 25.5 41.0 27.5 40.3 29.7C39.3 32.7 38.7 33.5 37.7 32.9ZM8.5 19.1C7.9 18.6 7.9 18.2 8.4 16.8C9.9 13.0 12.8 9.5 16.0 7.8C17.8 6.8 19.4 6.2 21.4 5.8C22.7 5.5 26.6 5.5 27.6 5.8C28.0 5.9 28.6 6.1 28.9 6.2C34.1 7.6 38.1 11.4 40.0 16.6C40.3 17.4 40.3 17.6 39.9 18.0C39.1 18.8 38.3 18.4 37.8 17.2C37.1 15.3 35.9 13.5 34.3 11.9C32.6 10.2 29.7 8.7 27.2 8.2C25.7 7.8 22.3 7.9 21.0 8.3C20.8 8.4 20.2 8.6 19.7 8.7C15.8 9.9 12.3 13.4 10.6 17.7C10.2 18.6 10.1 18.9 9.8 19.0C9.5 19.3 8.9 19.3 8.5 19.1ZM10.7 8.3C9.6 7.5 10.0 6.6 12.3 5.0C14.8 3.3 16.7 2.4 19.9 1.6C22.2 1.0 25.8 1.0 29.3 1.7C31.1 2.0 35.1 4.0 36.3 5.0C36.8 5.6 36.8 6.2 36.3 6.7C35.8 7.2 35.4 7.2 34.5 6.6C32.6 5.3 30.6 4.4 28.7 4.0C28.2 3.9 27.7 3.8 27.5 3.7C25.4 3.3 22.0 3.4 19.5 4.1C17.0 4.8 14.5 6.1 12.5 7.8C11.7 8.5 11.1 8.7 10.7 8.3Z"/></svg>`;

  const WAITING = "Within 2 minutes. No alert? Open Last1 Wallet, then Me > Computers > Check login requests.";
  // Messages close by themselves. Questions stay until they are answered.
  const WAITING_MS = 6000;
  const DONE_MS = 4000;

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
      button = el("button", "button");
      button.innerHTML = MARK;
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
    showBanner(message, "", [{ label: "OK", primary: true }]);
  }

  async function ask(message) {
    const reply = await send(message);
    if (!reply || reply.ok !== true) throw new Error((reply && reply.message) || "Last1 Wallet couldn't do that.");
    return reply;
  }

  /** Asks the wallet for something Face ID guards, and says so while an iPhone is asked. */
  async function askWallet(message, onPhone = viaPhone) {
    if (!onPhone) return ask(message);
    const waiting = showBanner("Approve on your iPhone", WAITING, [], WAITING_MS);
    try {
      return await ask(message);
    } finally {
      closeBanner(waiting);
    }
  }

  // ---- Menu contents -----------------------------------------------------

  async function buildMenu(container, info) {
    const kind = info.kind;
    if (kind === "code") {
      item(container, "Fill my two-factor code", fillCode);
      return;
    }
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
    if (reply.aliases.length === 0 && !reply.canCreate) return;
    const target = info.fields.find((f) => f.kind === "email");
    if (!target) return;
    title(container, "Hide my email");
    for (const alias of reply.aliases.slice(0, 5)) {
      item(container, `${alias.address} · ${alias.title}`, () => {
        F.setValue(target.el, alias.address);
        closeMenu();
      });
    }
    if (reply.canCreate) {
      item(container, "Make a new address for this site", async () => {
        closeMenu();
        const made = await askWallet({ action: "newAlias" });
        F.setValue(target.el, made.address);
      });
    }
  }

  // ---- Filling -----------------------------------------------------------

  async function fillLogin(info, id) {
    closeMenu();
    const reply = await askWallet({ action: "password", id }, viaPhone || id === "phone");
    const fields = F.describe(current.field).fields;
    const user = F.usernameField(fields);
    const unnamed = user ? null : F.unnamedField(fields);
    if (user && reply.username) F.setValue(user.el, reply.username);
    else if (unnamed && !unnamed.value && reply.username) F.setValue(unnamed, reply.username);
    for (const field of F.passwordFields(fields)) {
      if (field.kind === "password") F.setValue(field.el, reply.password);
    }
    remember(fields);
  }

  async function fillCode() {
    const { field } = current;
    closeMenu();
    const reply = await askWallet({ action: "code" });
    F.setCode(field, reply.code);
  }

  async function fillProfile(info) {
    closeMenu();
    const reply = await askWallet({ action: "profile" });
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
      // Never overwrite what they typed. A list starts on its first choice.
      if (field.el.tagName === "SELECT" ? field.el.value && field.el.selectedIndex > 0 : field.el.value) continue;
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
    lastSeen = {
      username: F.usernameValue(fields),
      password: newOnes[newOnes.length - 1] || passwords[passwords.length - 1],
    };
  }

  async function offerSave(login) {
    if (!login || !login.password) return;
    const { state, phone, quiet } = await ask({ action: "exists", username: login.username, password: login.password });
    if (state === "same") return;
    const heading = state === "changed" ? "Update this password?" : "Save this login?";
    showBanner(heading, login.username || location.hostname, [
      { label: "Not now", action: () => send({ action: "forget" }) },
      {
        label: state === "changed" ? "Update" : "Save",
        primary: true,
        action: () => (phone ? saveOnPhone(login, quiet) : save(login)),
      },
    ]);
  }

  async function save(login, askPhone = true) {
    const reply = await ask({ action: "save", username: login.username, password: login.password, askPhone });
    if (reply.state !== "ask") send({ action: "forget" });
    return reply.state;
  }

  // Chrome: a trusted computer leaves new logins for the iPhone to pick up.
  // Anything else waits until the person approves it there.
  async function saveOnPhone(login, quiet = false) {
    let state;
    try {
      if (quiet) state = await save(login, false);
      if (!quiet || state === "ask") {
        showBanner("Approve on your iPhone to save", WAITING, [], WAITING_MS);
        state = await save(login);
      }
    } catch (error) {
      showBanner((error && error.message) || "Last1 Wallet couldn't save that.", "", [
        { label: "Not now", action: () => send({ action: "forget" }) },
        { label: "Try again", primary: true, action: () => saveOnPhone(login, quiet) },
      ]);
      return;
    }
    if (state === "waiting") showBanner("Saved", "Last1 Wallet adds it the next time you open it on your iPhone.", [], WAITING_MS);
    else showBanner("Saved in Last1 Wallet", login.username || location.hostname, [], DONE_MS);
  }

  function closeBanner(which = banner) {
    if (banner && banner === which) { banner.remove(); banner = null; }
  }

  function showBanner(heading, detail, buttons = [], closeAfter = 0) {
    ensureHost();
    if (banner) banner.remove();
    banner = el("div", "banner");
    banner.setAttribute("role", buttons.length ? "dialog" : "status");
    banner.setAttribute("aria-label", "Last1 Wallet");
    const head = el("div", "head");
    head.innerHTML = MARK;
    const words = el("div", "words");
    words.appendChild(el("div", "heading", heading));
    if (detail) words.appendChild(el("div", "detail", detail));
    head.appendChild(words);
    const shown = banner;
    const close = el("button", "close", "\u00d7");
    close.setAttribute("aria-label", "Close");
    const no = buttons.find((spec) => !spec.primary);
    onTap(close, () => {
      closeBanner(shown);
      if (no && no.action) Promise.resolve(no.action()).catch(() => {});
    });
    head.appendChild(close);
    banner.appendChild(head);
    const row = el("div", "row");
    for (const spec of buttons) {
      const node = el("button", spec.primary ? "primary" : "secondary", spec.label);
      onTap(node, async () => {
        closeBanner();
        try { if (spec.action) await spec.action(); } catch (error) { showError(error); }
      });
      row.appendChild(node);
    }
    if (buttons.length) banner.appendChild(row);
    shadow.appendChild(banner);
    if (closeAfter) {
      let timer = 0;
      const start = () => { clearTimeout(timer); timer = setTimeout(() => closeBanner(shown), closeAfter); };
      shown.addEventListener("pointerenter", () => clearTimeout(timer));
      shown.addEventListener("pointerleave", start);
      start();
    }
    return shown;
  }

  // A submit usually navigates away, so the background script holds the
  // login for this tab for two minutes and the next page shows the offer.
  function captureSubmit(target) {
    captureIdentifier(target);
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

  // Many sites ask for the email first and the password on a second step or
  // page. The background script keeps the first step for this tab and site.
  function captureIdentifier(scope) {
    const fields = scope && scope.querySelectorAll ? F.fieldsIn(scope) : [];
    const username = F.identifierValue(fields)
      || (current && current.field.isConnected ? F.identifierValue(F.describe(current.field).fields) : "");
    if (username) send({ action: "identifier", username });
  }

  document.addEventListener("submit", (event) => captureSubmit(event.target), true);
  document.addEventListener("click", (event) => {
    const target = event.target && event.target.closest && event.target.closest("button, input[type=submit], [role=button]");
    if (!target || !event.isTrusted) return;
    const scope = target.form || document;
    if (scope.querySelector && scope.querySelector("input[type=password]")) captureSubmit(scope);
    else captureIdentifier(scope);
  }, true);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && event.target && event.target.tagName === "INPUT" && event.isTrusted) {
      captureSubmit(event.target.form || document);
    }
  }, true);

  // ---- Focus tracking ----------------------------------------------------

  // Two-factor codes: offered unless the wallet is known to have none for this site.
  function showCodeButton(field) {
    hideButton();
    send({ action: "hasCode" }).then((reply) => {
      if (reply && reply.ok && reply.hasCode && field.ownerDocument.activeElement === field) showButton(field, { kind: "code", fields: [] });
    }).catch(() => {});
  }

  document.addEventListener("focusin", (event) => {
    const field = event.target;
    if (!field || field.tagName !== "INPUT") return;
    if (viaPhone && F.isCodeField(field)) { showCodeButton(field); return; }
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

  // ---- The toolbar popup (Chrome) ------------------------------------------

  function firstField(kinds) {
    const all = [document, ...document.forms].flatMap((scope) => F.fieldsIn(scope));
    for (const kind of kinds) {
      const found = all.find((f) => f.kind === kind && f.el.tagName === "INPUT");
      if (found) return found.el;
    }
    return null;
  }

  const LOGIN_KINDS = ["password", "username", "email"];
  // A sign-in page asks for a username or email too, so those alone aren't a form to fill.
  const DETAIL_KINDS = F.PROFILE_KINDS.filter((kind) => kind !== "username" && kind !== "email");

  function fromPopup(message) {
    if (message.action === "page") {
      return { ok: true, host: location.hostname, login: Boolean(firstField(LOGIN_KINDS)), details: Boolean(firstField(DETAIL_KINDS)) };
    }
    const login = message.action === "popupFill";
    const field = login ? firstField(LOGIN_KINDS) : message.action === "popupProfile" ? firstField(DETAIL_KINDS) : null;
    if (!field) return { ok: false, message: login ? "There's no login form on this page." : "There's no form to fill on this page." };
    current = { field, info: F.describe(field) };
    (login ? fillLogin(current.info, String(message.id || "phone")) : fillProfile(current.info)).catch(showError);
    return { ok: true };
  }

  if (viaPhone) {
    // Only the extension's own pages: a sender with no tab, or its own address.
    browser.runtime.onMessage.addListener((message, sender, reply) => {
      if (!message || sender.id !== browser.runtime.id || !sender.url?.startsWith(browser.runtime.getURL(""))) return;
      reply(fromPopup(message));
    });
  }

  // A login submitted on the previous page of this tab.
  send({ action: "pending" }).then((reply) => {
    if (reply && reply.login) offerSave(reply.login).catch(() => {});
  }).catch(() => {});

  if (testing) globalThis.__last1 = { shadow, openMenu, offerSave };
})();
