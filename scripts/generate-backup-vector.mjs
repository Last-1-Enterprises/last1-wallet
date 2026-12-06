import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  EncryptedVault,
  MemoryVaultStore,
  bytesToBase64Url,
  exportBackup,
  mnemonicToSeed,
} from "../ts/packages/core/dist/src/index.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const x = bytesToBase64Url(new Uint8Array(32).fill(2));
const y = bytesToBase64Url(new Uint8Array(32).fill(3));
const phrase = `${Array.from({ length: 23 }, () => "abandon").join(" ")} art`;
if (phrase.split(" ").length !== 24) throw new Error("BIP-39 test phrase must be 24 words");
const seed = await mnemonicToSeed(phrase);
const prf = new Uint8Array(32).fill(0x11);
const passphrase = "correct horse battery staple";
const record = {
  credentialId: "cred-example",
  sdJwt: "example-sdjwt",
  disclosures: [{ name: "age_over_18", salt: "c2FsdC1leGFtcGxlLQ", disclosure: "ZXhhbXBsZS1kaXNjbG9zdXJl", digest: "ZXhhbXBsZS1kaWdlc3Q" }],
  holderKeyId: "holder-key-example",
  devicePublicJwk: { kty: "EC", crv: "P-256", x, y },
  boundPublicJwk: { kty: "EC", crv: "P-256", x, y },
  holderDid: "did:jwk:example",
  holderBinding: "software",
  status: { idx: 0, uri: "https://issuer.example.test/statuslists/1" },
  vct: "https://credentials.example.test/proof-of-age",
  iss: "https://issuer.example.test",
  used: false,
  needsReissue: false,
};
const phraseBundle = await exportBackup([record], 1_700_000_000, { kind: "bip39", phrase });
const prfBundle = await exportBackup([record], 1_700_000_000, { kind: "prf", prf });
const passphraseStore = new MemoryVaultStore();
const passphraseVault = await EncryptedVault.createWithPassphrase(passphraseStore, passphrase);
await passphraseVault.save([{ credentialId: "cred-example" }]);
const prfStore = new MemoryVaultStore();
const prfVault = await EncryptedVault.createWithPrf(prfStore, prf);
await prfVault.save([{ credentialId: "cred-example" }]);
const payload = {
  spec: "BIP-39 official test vector (256 zero entropy bits, 23 times abandon, then art) plus example vault blobs from the TypeScript library. Public test data. This phrase is not a recovery phrase for any wallet.",
  phraseSource: "BIP-39 test vector",
  phrase,
  phraseSeedHex: Buffer.from(seed).toString("hex"),
  prfBase64Url: bytesToBase64Url(prf),
  passphrase,
  phraseBundle,
  prfBundle,
  expected: {
    credentialId: record.credentialId,
    sdJwt: record.sdJwt,
    vct: record.vct,
    iss: record.iss,
    holderBinding: record.holderBinding,
    used: false,
    statusIdx: 0,
  },
  vaultPassphraseBlob: await passphraseStore.read(),
  vaultPrfBlob: await prfStore.read(),
  vaultCredentialId: "cred-example",
};
const destination = path.join(root, "vectors", "backup");
await mkdir(destination, { recursive: true });
await writeFile(path.join(destination, "roundtrip.json"), `${JSON.stringify(payload, null, 2)}\n`);
console.log("wrote vectors/backup/roundtrip.json");
