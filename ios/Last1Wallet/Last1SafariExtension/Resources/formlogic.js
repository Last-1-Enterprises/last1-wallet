// Finds login and signup forms and what each field is for. No network, no
// storage: content.js uses this to decide what to offer and where to fill.
"use strict";

(function (root) {
  // Profile keys match AutofillField raw values in the wallet.
  const PROFILE_KINDS = [
    "fullName", "givenName", "familyName", "username", "email", "phone",
    "streetAddress", "addressLine2", "city", "region", "postalCode", "country", "birthday",
  ];

  const AUTOCOMPLETE = {
    "current-password": "password",
    "new-password": "newPassword",
    username: "username",
    email: "email",
    name: "fullName",
    "given-name": "givenName",
    "family-name": "familyName",
    tel: "phone",
    "tel-national": "phone",
    "street-address": "streetAddress",
    "address-line1": "streetAddress",
    "address-line2": "addressLine2",
    "address-level2": "city",
    "address-level1": "region",
    "postal-code": "postalCode",
    country: "country",
    "country-name": "country",
    bday: "birthday",
  };

  // Checked in order against name, id, placeholder, aria-label and label text.
  const HINTS = [
    ["givenName", /first.?name|given.?name|fname|vorname|prénom/i],
    ["familyName", /last.?name|family.?name|surname|lname|nachname/i],
    ["fullName", /full.?name|your.?name|^name$|display.?name/i],
    ["email", /e.?mail/i],
    ["username", /user.?name|login|user.?id|account.?(name|id)|(member|customer|client).?(id|no\b|num)|sign.?in|handle/i],
    ["phone", /phone|mobile|tel\b|cell/i],
    ["addressLine2", /address.?(line)?.?2|apt|apartment|suite|unit/i],
    ["streetAddress", /street|address.?(line)?.?1?$|^address/i],
    ["city", /city|town|locality/i],
    ["region", /state|province|region|county/i],
    ["postalCode", /zip|postal|postcode/i],
    ["country", /country/i],
    ["birthday", /birth|bday|dob/i],
  ];

  const NOT_A_NAME = /search|captcha|coupon|promo|otp|one.?time|verification.?code/i;
  const TEXT_TYPES = new Set(["", "text", "email", "tel", "search", "url", "date"]);

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    if (el.type === "hidden") return false;
    const style = el.ownerDocument.defaultView.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 4 && rect.height > 4;
  }

  function labelText(el) {
    const parts = [];
    if (el.labels) for (const label of el.labels) parts.push(label.textContent || "");
    const labelledBy = el.getAttribute("aria-labelledby");
    if (labelledBy) {
      for (const id of labelledBy.split(/\s+/)) {
        const node = el.ownerDocument.getElementById(id);
        if (node) parts.push(node.textContent || "");
      }
    }
    return parts.join(" ").trim();
  }

  // A box for a two-factor code. Card security codes are not these.
  function isCodeField(el) {
    if (!el || el.tagName !== "INPUT") return false;
    const type = (el.getAttribute("type") || "").toLowerCase();
    if (!["", "text", "tel", "number", "password"].includes(type)) return false;
    if ((el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/).includes("one-time-code")) return true;
    if (type === "password") return false;
    return /\b(otp|totp|mfa|2fa)\b|one.?time.?(code|pass)|two.?(factor|step)|verification.?code|authenticat(or|ion).?code/i.test(describesAs(el));
  }

  // Some sites use one box per digit.
  function setCode(el, code) {
    if (el.maxLength !== 1) return setValue(el, code);
    const boxes = [...scopeOf(el).querySelectorAll("input")].filter((box) => box.maxLength === 1 && isVisible(box));
    if (boxes.length !== code.length) return setValue(el, code[0]);
    boxes.forEach((box, i) => setValue(box, code[i]));
  }

  function fieldKind(el) {
    if (el && el.tagName === "SELECT") return selectKind(el);
    if (!el || el.tagName !== "INPUT") return null;
    const type = (el.getAttribute("type") || "").toLowerCase();
    const tokens = (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/).filter(Boolean);
    for (const token of tokens.slice().reverse()) {
      if (AUTOCOMPLETE[token]) {
        const kind = AUTOCOMPLETE[token];
        if (type === "password" && kind !== "password" && kind !== "newPassword") return "password";
        return kind;
      }
    }
    if (type === "password") return "password";
    if (!TEXT_TYPES.has(type)) return null;
    if (type === "email") return "email";
    if (type === "tel") return "phone";
    const text = describesAs(el);
    if (!text) return null;
    if (NOT_A_NAME.test(text)) return null;
    for (const [kind, pattern] of HINTS) {
      if (pattern.test(text)) return kind;
    }
    return null;
  }

  // Address forms often pick the state and country from a list.
  function selectKind(el) {
    const tokens = (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
    const kind = tokens.map((token) => AUTOCOMPLETE[token]).find(Boolean)
      || (HINTS.find(([name, pattern]) => (name === "region" || name === "country") && pattern.test(describesAs(el))) || [])[0];
    return kind === "region" || kind === "country" ? kind : null;
  }

  // The form a field belongs to. Fields with no <form> share the page.
  function scopeOf(el) {
    return el.form || el.ownerDocument;
  }

  function fieldsIn(scope) {
    const inputs = scope.querySelectorAll ? scope.querySelectorAll("input, select") : [];
    const out = [];
    for (const el of inputs) {
      if (scope.nodeType === 9 && el.form) continue; // formless scope: skip fields that have a form
      if (!isVisible(el)) continue;
      const kind = fieldKind(el);
      if (kind) out.push({ el, kind });
    }
    return out;
  }

  // "login": sign in. "signup": create an account (or change a password).
  // "identifier": a first step that asks only for email or username.
  // "details": an address or contact form with no password.
  function classify(fields) {
    const passwords = fields.filter((f) => f.kind === "password" || f.kind === "newPassword");
    const newPasswords = passwords.filter((f) => f.kind === "newPassword");
    const details = fields.filter((f) => PROFILE_KINDS.includes(f.kind) && f.kind !== "username" && f.kind !== "email");
    if (passwords.length === 0) {
      if (details.length > 0) return "details";
      if (fields.some((f) => f.kind === "email" || f.kind === "username")) return "identifier";
      return null;
    }
    if (newPasswords.length > 0 || passwords.length >= 2) return "signup";
    if (details.length >= 2) return "signup";
    return "login";
  }

  function describe(el) {
    const scope = scopeOf(el);
    const fields = fieldsIn(scope);
    if (!fields.some((f) => f.el === el)) {
      const kind = fieldKind(el);
      if (kind && isVisible(el)) fields.push({ el, kind });
    }
    return { scope, fields, kind: classify(fields) };
  }

  // The field a login's username goes in: username, then email.
  function usernameField(fields) {
    return (
      fields.find((f) => f.kind === "username") ||
      fields.find((f) => f.kind === "email") ||
      null
    );
  }

  function describesAs(el) {
    return [el.name, el.id, el.getAttribute("placeholder"), el.getAttribute("aria-label"), labelText(el)].filter(Boolean).join(" ");
  }

  // A text field with no useful name or label that sits just before the
  // password is the username on most login pages.
  function unnamedField(fields) {
    const password = passwordFields(fields)[0];
    if (!password) return null;
    let found = null;
    for (const el of scopeOf(password.el).querySelectorAll("input")) {
      if (el === password.el) break;
      if (scopeOf(el) !== scopeOf(password.el) || !isVisible(el) || fieldKind(el)) continue;
      const type = (el.getAttribute("type") || "").toLowerCase();
      if (type === "" || type === "text") found = NOT_A_NAME.test(describesAs(el)) ? found : el;
    }
    return found;
  }

  // A username the page carries along on its password step, in a field the
  // person can't edit or see. Only fields that say they hold one count, so a
  // hidden token is never taken for a username.
  function carriedUsername(fields) {
    const password = passwordFields(fields)[0];
    if (!password) return "";
    for (const el of scopeOf(password.el).querySelectorAll("input")) {
      const value = (el.value || "").trim();
      if (!value || value.length > 256 || scopeOf(el) !== scopeOf(password.el) || isVisible(el)) continue;
      const type = (el.getAttribute("type") || "").toLowerCase();
      if (!["", "text", "email", "tel", "hidden"].includes(type)) continue;
      const tokens = (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
      const says = tokens.includes("username") || tokens.includes("email")
        || [el.name, el.id].some((name) => /^(user.?name|user.?id|e.?mail(.?address)?)$/i.test(name || ""));
      // "login" and "identifier" also name flags and tokens, so those need an email address.
      const email = value.includes("@") && (type === "email" || /^(login|identifier)$/i.test(el.name || el.id || ""));
      if (says || email) return value;
    }
    return "";
  }

  // The username typed or shown with these password fields, or "".
  function usernameValue(fields) {
    const typed = ["username", "email", "phone"]
      .map((kind) => fields.find((f) => f.kind === kind && f.el.value.trim()))
      .find(Boolean);
    if (typed) return typed.el.value.trim();
    return unnamedField(fields)?.value.trim() || carriedUsername(fields);
  }

  // The first step of a login that asks for the password on the next one:
  // what was typed there, or "".
  function identifierValue(fields) {
    if (passwordFields(fields).length > 0) return "";
    const user = usernameField(fields) || (fields.length === 1 && fields[0].kind === "phone" ? fields[0] : null);
    return user ? user.el.value.trim() : "";
  }

  function passwordFields(fields, { onlyNew = false } = {}) {
    return fields.filter((f) => (onlyNew ? f.kind === "newPassword" : f.kind === "password" || f.kind === "newPassword"));
  }

  // Sets a value the way typing does, so React and Vue forms see it.
  function setValue(el, value) {
    if (el.tagName === "SELECT") return setChoice(el, value);
    const proto = Object.getPrototypeOf(el);
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set
      || Object.getOwnPropertyDescriptor(el.ownerDocument.defaultView.HTMLInputElement.prototype, "value").set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  const US = ["us", "usa", "united states", "united states of america"];

  function setChoice(el, value) {
    const plain = (text) => (text || "").trim().toLowerCase().replace(/\./g, "");
    const wanted = US.includes(plain(value)) ? US : [plain(value)];
    const option = [...el.options].find((o) => !o.disabled && (wanted.includes(plain(o.value)) || wanted.includes(plain(o.textContent))));
    if (!option) return;
    el.value = option.value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // Which profile value goes in a field. A full name field gets the full
  // name, or first and last joined when only those are saved.
  function profileValue(kind, values) {
    if (kind === "fullName") {
      return values.fullName || [values.givenName, values.familyName].filter(Boolean).join(" ");
    }
    if (kind === "givenName" && !values.givenName && values.fullName) return values.fullName.split(/\s+/)[0];
    if (kind === "familyName" && !values.familyName && values.fullName) {
      const parts = values.fullName.split(/\s+/);
      return parts.length > 1 ? parts.slice(1).join(" ") : "";
    }
    return values[kind] || "";
  }

  const api = { PROFILE_KINDS, fieldKind, isCodeField, setCode, isVisible, fieldsIn, classify, describe, usernameField, unnamedField, usernameValue, identifierValue, passwordFields, setValue, profileValue };
  root.Last1Form = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
