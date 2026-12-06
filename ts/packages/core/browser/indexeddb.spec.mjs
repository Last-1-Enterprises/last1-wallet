import { expect, test } from "@playwright/test";

test("IndexedDB holder key is non-extractable and survives reload", async ({ page, browserName }) => {
  // Playwright's WebKit build on this Mac throws DataCloneError when IndexedDB
  // stores a non-extractable CryptoKey (WebKit 2370, macOS 26). Chromium stores it.
  // The key stays non-extractable; this is the engine, not the wallet.
  test.skip(browserName === "webkit", "Playwright WebKit cannot structured-clone a non-extractable CryptoKey into IndexedDB");
  await page.goto("/browser/index.html");
  await page.waitForFunction(() => window.__ready === true);
  const created = await page.evaluate(async () => {
    const store = new window.__wallet.IndexedDbKeyStore();
    const hardware = await store.generate({ binding: "hardware" }).then(
      () => "created",
      (error) => error.code,
    );
    const key = await store.generate({ binding: "software" });
    const privateKey = await store.getPrivateKey(key.id);
    const signature = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, new TextEncoder().encode("last1-wallet")),
    );
    return {
      id: key.id,
      hardware,
      locked: await store.nonExportable(key.id),
      extractable: privateKey.extractable,
      signature: signature.length,
    };
  });
  expect(created.hardware).toBe("not_supported");
  expect(created.locked).toBe(true);
  expect(created.extractable).toBe(false);
  expect(created.signature).toBe(64);

  await page.reload();
  await page.waitForFunction(() => window.__ready === true);
  const reloaded = await page.evaluate(async (id) => {
    const store = new window.__wallet.IndexedDbKeyStore();
    const privateKey = await store.getPrivateKey(id);
    const signature = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, new TextEncoder().encode("last1-wallet")),
    );
    return {
      locked: await store.nonExportable(id),
      extractable: privateKey.extractable,
      signature: signature.length,
    };
  }, created.id);
  expect(reloaded.locked).toBe(true);
  expect(reloaded.extractable).toBe(false);
  expect(reloaded.signature).toBe(64);
});

test("IndexedDB vault refuses overwrite and survives reload", async ({ page }) => {
  await page.goto("/browser/index.html");
  await page.waitForFunction(() => window.__ready === true);
  const created = await page.evaluate(async () => {
    const store = new window.__wallet.IndexedDbVaultStore();
    const vault = await window.__wallet.EncryptedVault.createWithPassphrase(store, "correct horse battery staple");
    await vault.save([]);
    const again = await window.__wallet.EncryptedVault.createWithPassphrase(store, "another passphrase value").then(
      () => "created",
      (error) => error.code,
    );
    return { again };
  });
  expect(created.again).toBe("vault_exists");

  await page.reload();
  await page.waitForFunction(() => window.__ready === true);
  const reloaded = await page.evaluate(async () => {
    const store = new window.__wallet.IndexedDbVaultStore();
    const opened = await window.__wallet.EncryptedVault.openWithPassphrase(store, "correct horse battery staple");
    const records = await opened.load();
    return { count: records.length };
  });
  expect(reloaded.count).toBe(0);
});
