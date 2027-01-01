import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import test from "node:test";
import { bySite, cleanList, hasCodeFor, loginsFor, matches, withLogin } from "../src/accounts.js";

const list = cleanList({
  logins: [
    { site: "www.Shop.example", username: "ana", code: true, password: "x" },
    { site: "bank.example", username: "ana" },
    { site: "", username: "nowhere" },
    null,
  ],
  relays: [
    { address: "a@relay.test", title: "Shop", site: "account.shop.example", on: true },
    { address: "b@relay.test", title: "Newsletters", site: "", on: false },
    { address: "not an address" },
  ],
  total: 40,
});

test("only the known fields are kept", () => {
  assert.deepEqual(list.logins, [
    { site: "shop.example", username: "ana", code: true },
    { site: "bank.example", username: "ana", code: false },
  ]);
  assert.equal(list.relays.length, 2);
  assert.equal(list.total, 40);
  assert.deepEqual(cleanList({}), { logins: [], relays: [], total: 0 });
});

test("a login fits its site and subdomains, as in the wallet", () => {
  assert.ok(matches("shop.example", "account.shop.example"));
  assert.ok(!matches("shop.example", "notshop.example"));
  assert.ok(!matches("account.shop.example", "shop.example"));
  assert.ok(!matches("", "shop.example"));
  assert.equal(loginsFor(list, "www.shop.example").length, 1);
  assert.equal(loginsFor(null, "shop.example").length, 0);
  assert.ok(hasCodeFor(list, "shop.example"));
  assert.ok(!hasCodeFor(list, "bank.example"));
});

test("a saved login joins the list once", () => {
  assert.equal(withLogin(list, "shop.example", "ana"), list);
  const more = withLogin(list, "www.new.example", "bob");
  assert.deepEqual(more.logins[0], { site: "new.example", username: "bob", code: false });
  assert.equal(more.total, 41);
});

test("relay addresses sit with their site, and siteless ones come last", () => {
  assert.deepEqual(bySite(list).map((g) => [g.site, g.logins.length, g.relays.length]), [["bank.example", 1, 0], ["shop.example", 1, 1], ["", 0, 1]]);
  assert.deepEqual(bySite(list, "newsl").map((g) => g.site), [""]);
});

test("the manifest fits the Chrome Web Store's limits", async () => {
  const manifest = JSON.parse(await readFile(new URL("../static/manifest.json", import.meta.url), "utf8"));
  assert.ok(manifest.description.length <= 132, `description is ${manifest.description.length} characters`);
  assert.ok(manifest.name.length <= 75);
});
