import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  EncryptedVault,
  MemoryVaultStore,
  WalletError,
  base64UrlToBytes,
  collectPrivateJwks,
  decryptBackup,
  mnemonicToSeed,
} from "../src/index.js";

const root = repoRoot();

describe("shared backup vector", () => {
  it("opens the TypeScript backup and vault fixtures", async () => {
    const fixture = JSON.parse(readFileSync(path.join(root, "vectors", "backup", "roundtrip.json"), "utf8")) as {
      phrase: string;
      phraseSeedHex: string;
      prfBase64Url: string;
      passphrase: string;
      phraseBundle: Parameters<typeof decryptBackup>[0];
      prfBundle: Parameters<typeof decryptBackup>[0];
      expected: { credentialId: string; sdJwt: string; vct: string };
      vaultPassphraseBlob: string;
      vaultPrfBlob: string;
      vaultCredentialId: string;
    };
    const seed = Buffer.from(await mnemonicToSeed(fixture.phrase)).toString("hex");
    assert.equal(seed, fixture.phraseSeedHex);
    const phrase = await decryptBackup(fixture.phraseBundle, { kind: "bip39", phrase: fixture.phrase });
    assert.equal(phrase.credentials[0]?.credentialId, fixture.expected.credentialId);
    assert.equal(phrase.credentials[0]?.sdJwt, fixture.expected.sdJwt);
    assert.equal(phrase.credentials[0]?.vct, fixture.expected.vct);
    assert.equal(collectPrivateJwks(fixture.phraseBundle).length, 0);
    assert.equal(collectPrivateJwks(phrase).length, 0);
    const prf = base64UrlToBytes(fixture.prfBase64Url);
    const fromPrf = await decryptBackup(fixture.prfBundle, { kind: "prf", prf });
    assert.equal(fromPrf.credentials[0]?.credentialId, fixture.expected.credentialId);
    await assert.rejects(
      () => decryptBackup(fixture.phraseBundle, { kind: "bip39", phrase: `${fixture.phrase} extra` }),
      (error: unknown) => error instanceof WalletError && error.code === "checksum",
    );

    const store = new MemoryVaultStore();
    await store.write(fixture.vaultPassphraseBlob);
    const vault = await EncryptedVault.openWithPassphrase(store, fixture.passphrase);
    const records = await vault.load();
    assert.equal(records[0]?.credentialId, fixture.vaultCredentialId);
    await assert.rejects(
      () => EncryptedVault.createWithPassphrase(store, "another passphrase value"),
      (error: unknown) => error instanceof WalletError && error.code === "vault_exists",
    );
    const prfStore = new MemoryVaultStore();
    await prfStore.write(fixture.vaultPrfBlob);
    const prfVault = await EncryptedVault.openWithPrf(prfStore, prf);
    assert.equal((await prfVault.load())[0]?.credentialId, fixture.vaultCredentialId);
  });
});

function repoRoot(): string {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 8; i += 1) {
    if (existsSync(path.join(dir, "vectors", "schema", "vector.schema.json"))) return dir;
    dir = path.dirname(dir);
  }
  throw new Error("repo root not found");
}
