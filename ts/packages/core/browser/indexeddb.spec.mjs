import { expect, test } from "@playwright/test";

async function waitForHarness(page) {
  await page.waitForFunction(() => window.__ready === true || typeof window.__error === "string");
  const error = await page.evaluate(() => window.__error);
  if (error) {
    throw new Error(`browser harness failed to load: ${error}`);
  }
}

test("IndexedDB holder key is a software ML-DSA-65 seed and survives reload", async ({ page }) => {
  await page.goto("/browser/index.html");
  await waitForHarness(page);
  const created = await page.evaluate(async () => {
    const store = new window.__wallet.IndexedDbKeyStore();
    const hardware = await store.generate({ binding: "hardware" }).then(
      () => "created",
      (error) => error.code,
    );
    const key = await store.generate({ binding: "software" });
    const privateKey = await store.getPrivateKey(key.id);
    const signature = window.__wallet.signMlDsa65(privateKey, new TextEncoder().encode("last1-wallet"));
    return {
      id: key.id,
      hardware,
      locked: await store.nonExportable(key.id),
      extractable: key.extractable,
      signature: signature.length,
      pubBytes: window.__wallet.base64UrlToBytes(key.publicJwk.pub).length,
    };
  });
  expect(created.hardware).toBe("not_supported");
  expect(created.locked).toBe(false);
  expect(created.extractable).toBe(true);
  expect(created.signature).toBe(3309);
  expect(created.pubBytes).toBe(1952);

  await page.reload();
  await waitForHarness(page);
  const reloaded = await page.evaluate(async (id) => {
    const store = new window.__wallet.IndexedDbKeyStore();
    const privateKey = await store.getPrivateKey(id);
    const signature = window.__wallet.signMlDsa65(privateKey, new TextEncoder().encode("last1-wallet"));
    return {
      locked: await store.nonExportable(id),
      signature: signature.length,
    };
  }, created.id);
  expect(reloaded.locked).toBe(false);
  expect(reloaded.signature).toBe(3309);
});

test("IndexedDB vault refuses overwrite and survives reload", async ({ page }) => {
  await page.goto("/browser/index.html");
  await waitForHarness(page);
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
  await waitForHarness(page);
  const reloaded = await page.evaluate(async () => {
    const store = new window.__wallet.IndexedDbVaultStore();
    const opened = await window.__wallet.EncryptedVault.openWithPassphrase(store, "correct horse battery staple");
    const records = await opened.load();
    return { count: records.length };
  });
  expect(reloaded.count).toBe(0);
});
