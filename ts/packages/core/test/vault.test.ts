import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  EncryptedVault,
  MemoryVaultStore,
  PASSPHRASE_ITERATIONS,
  WalletError,
  base64UrlToBytes,
  bytesToBase64Url,
  type CredentialRecord,
} from "../src/index.js";

describe("vault", () => {
  it("round-trips credential records with PBKDF2-SHA256 at 600000 iterations", async () => {
    assert.equal(PASSPHRASE_ITERATIONS, 600_000);
    const store = new MemoryVaultStore();
    const created = await EncryptedVault.createWithPassphrase(store, "correct horse battery staple");
    const payload = [{ credentialId: "cred-example" }] as unknown as CredentialRecord[];
    await created.save(payload);
    const opened = await EncryptedVault.openWithPassphrase(store, "correct horse battery staple");
    const records = await opened.load();
    assert.equal(records[0]?.credentialId, "cred-example");
    await assert.rejects(
      () => EncryptedVault.openWithPassphrase(store, "wrong horse battery staple"),
      (error: unknown) => error instanceof WalletError && error.code === "decrypt_failed",
    );
  });

  it("round-trips with a passkey PRF output", async () => {
    const store = new MemoryVaultStore();
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const created = await EncryptedVault.createWithPrf(store, prf);
    await assert.rejects(
      () => EncryptedVault.createWithPrf(store, prf),
      (error: unknown) => error instanceof WalletError && error.code === "vault_exists",
    );
    await created.save([]);
    const opened = await EncryptedVault.openWithPrf(store, prf);
    assert.deepEqual(await opened.load(), []);
    const other = new Uint8Array(32);
    other[0] = 1;
    await assert.rejects(() => EncryptedVault.openWithPrf(store, other), (error: unknown) => error instanceof WalletError && error.code === "decrypt_failed");
  });

  it("refuses to overwrite an existing vault and authenticates the header", async () => {
    const store = new MemoryVaultStore();
    const passphrase = "correct horse battery staple";
    await EncryptedVault.createWithPassphrase(store, passphrase);
    await assert.rejects(
      () => EncryptedVault.createWithPassphrase(store, "another passphrase value"),
      (error: unknown) => error instanceof WalletError && error.code === "vault_exists",
    );
    const raw = await store.read();
    if (!raw) throw new Error("expected a vault blob");
    const blob = JSON.parse(raw) as { ciphertext: string; salt: string; iterations?: number; v: number; kdf?: string };
    assert.equal(blob.v, 2);
    assert.equal(blob.iterations, PASSPHRASE_ITERATIONS);
    const saltFlip = flipMiddleByte(blob.salt);
    assert.notDeepEqual(saltFlip.before, saltFlip.after);
    await store.write(JSON.stringify({ ...blob, salt: saltFlip.encoded }));
    await assert.rejects(
      () => EncryptedVault.openWithPassphrase(store, passphrase),
      (error: unknown) => error instanceof WalletError && error.code === "decrypt_failed",
    );
    const cipherFlip = flipMiddleByte(blob.ciphertext);
    assert.notDeepEqual(cipherFlip.before, cipherFlip.after);
    blob.ciphertext = cipherFlip.encoded;
    await store.write(JSON.stringify(blob));
    await assert.rejects(
      () => EncryptedVault.openWithPassphrase(store, passphrase),
      (error: unknown) => error instanceof WalletError && error.code === "decrypt_failed",
    );
    await EncryptedVault.replaceWithPassphrase(store, "replacement passphrase");
    const opened = await EncryptedVault.openWithPassphrase(store, "replacement passphrase");
    assert.deepEqual(await opened.load(), []);
    await assert.rejects(
      () => EncryptedVault.createWithPassphrase(store, passphrase),
      (error: unknown) => error instanceof WalletError && error.code === "vault_exists",
    );
  });

  it("rejects a header field that does not change the derived key", async () => {
    const store = new MemoryVaultStore();
    const prf = new Uint8Array(32).fill(0x22);
    const created = await EncryptedVault.createWithPrf(store, prf);
    await created.save([{ credentialId: "cred-example" }] as unknown as CredentialRecord[]);
    const raw = await store.read();
    if (!raw) throw new Error("expected a vault blob");
    const blob = JSON.parse(raw) as { salt: string; iterations?: number; kdf: string; v: number };
    assert.equal(blob.iterations, undefined);
    assert.equal(blob.kdf, "hkdf-sha256-prf");
    const salt = base64UrlToBytes(blob.salt);
    blob.iterations = 1;
    await store.write(JSON.stringify(blob));
    const again = JSON.parse((await store.read()) ?? "") as { salt: string };
    assert.deepEqual(base64UrlToBytes(again.salt), salt);
    await assert.rejects(
      () => EncryptedVault.openWithPrf(store, prf),
      (error: unknown) => error instanceof WalletError && error.code === "decrypt_failed",
    );
  });
});

function flipMiddleByte(token: string): { before: Uint8Array; after: Uint8Array; encoded: string } {
  const before = base64UrlToBytes(token);
  const after = new Uint8Array(before);
  after[Math.floor(after.length / 2)] ^= 0xff;
  return { before, after, encoded: bytesToBase64Url(after) };
}
