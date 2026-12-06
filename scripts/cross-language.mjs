import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  EncryptedVault,
  MemoryVaultStore,
  TestIssuer,
  acceptBatchCredential,
  base64UrlToBytes,
  bytesToBase64Url,
  decryptBackup,
  didJwk,
  exportBackup,
  importPrivateJwk,
  issueSdJwtVc,
  jwkThumbprint,
  openID4VCIProof,
  presentSdJwt,
  selectPairwise,
  sha256Base64Url,
  validateHolderProof,
  verifyPresentation,
} from "../ts/packages/core/dist/src/index.js";
import { exportPublicJwk, generateHolderKeyPair, generateTestIssuerKeyPair } from "../ts/packages/core/dist/src/es256.js";
import { deflateZlib, inflateZlib } from "../ts/packages/core/dist/src/zlib.js";

const NOW = 1_700_000_000;
const ISS = "https://issuer.example.test";
const STATUS_URI = "https://issuer.example.test/statuslists/1";
const VCT = "https://credentials.example.test/proof-of-age";
const AUD = "https://verifier-a.example.test";
const CLAIMS = {
  age_over_18: true,
  name: "Casey Example",
  birth_date: "1900-01-01",
  email: "casey.example@example.test",
  locality: "Example City",
};

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
buildCrossCheck();

function buildCrossCheck() {
  const cache = path.join(process.env.RUNNER_TEMP || tmpdir(), "swiftpm-crosscheck");
  const args = [
    "build",
    "-j",
    "1",
    "--disable-sandbox",
    "--cache-path",
    cache,
    "--package-path",
    path.join(root, "swift/CrossCheck"),
  ];
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    const built = spawnSync("swift", args, { cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
    if (built.stdout) process.stdout.write(built.stdout);
    if (built.stderr) process.stderr.write(built.stderr);
    if (built.error) console.error(built.error);
    if (built.status === 0) return;
    console.error(`swift build failed status=${built.status} signal=${built.signal} attempt=${attempt}`);
    if (attempt === 2) process.exit(built.status ?? 1);
    spawnSync("rm", ["-rf", path.join(root, "swift/CrossCheck/.build"), cache], { cwd: root });
    spawnSync("sleep", ["20"]);
  }
}
const bin = path.join(root, "swift/CrossCheck/.build/debug/CrossCheck");

const dir = await mkdtemp(path.join(tmpdir(), "l1w-cross-"));
try {
  await typescriptIssuesSwiftPresents(dir);
  console.log("acceptance 1: typescript issued, swift presented, typescript verified");
  await swiftIssuesTypescriptPresents(dir);
  console.log("acceptance 1: swift issued, typescript presented, swift verified");
  await zlibBothWays();
  console.log("acceptance 1 passed in both directions");
  await backupBothWays();
  await vaultBothWays();
  console.log("backup and vault round trips passed in both directions");
  await batchBothWays(dir);
  console.log("batch issuance proofs, credentials, and pairwise selection passed in both directions");
} finally {
  await rm(dir, { recursive: true, force: true });
}

async function typescriptIssuesSwiftPresents(dir) {
  const keyPath = path.join(dir, "holder-a.json");
  const pub = await run(bin, ["keygen", "--out", keyPath]);
  const issuer = await TestIssuer.create({ iss: ISS, statusUri: STATUS_URI, env: { NODE_ENV: "test" } });
  const holderJwk = { kty: "EC", crv: "P-256", x: pub.x, y: pub.y };
  const issued = await issuer.issue({
    vct: VCT,
    iat: NOW,
    exp: NOW + 86_400,
    holderPublicJwk: holderJwk,
    holderBinding: "software",
    subject: didJwk(holderJwk),
    selectivelyDisclosable: CLAIMS,
  });
  const presented = await run(bin, ["present", "--key", keyPath], {
    sdJwt: issued.sdJwt,
    disclosures: issued.disclosures.map((entry) => ({ name: entry.name, disclosure: entry.disclosure })),
    disclose: ["age_over_18"],
    aud: AUD,
    nonce: "nonce-cross",
    iat: NOW,
    now: NOW,
    expectedVct: VCT,
    jwksByIssuer: { [issuer.iss]: issuer.jwks },
  });
  if (presented.age_over_18 !== true) throw new Error("swift verify of the issued credential missed age_over_18");
  if (presented.presentation.includes("Casey Example")) throw new Error("hidden claim was disclosed");
  const stored = JSON.parse(await readFile(keyPath, "utf8"));
  const holderKey = await importPrivateJwk({ kty: "EC", crv: "P-256", x: stored.x, y: stored.y, d: stored.d });
  const tsPresented = await presentSdJwt({
    sdJwt: issued.sdJwt,
    disclosures: issued.disclosures.map((entry) => ({
      name: entry.name,
      disclosure: entry.disclosure,
      salt: entry.salt ?? "",
      digest: entry.digest ?? "",
    })),
    disclose: ["age_over_18"],
    holderPrivateKey: holderKey,
    aud: AUD,
    nonce: "nonce-cross",
    iat: NOW,
  });
  const swiftKb = presented.presentation.split("~").at(-1) ?? "";
  const tsKb = tsPresented.presentation.split("~").at(-1) ?? "";
  if (swiftKb.split(".").slice(0, 2).join(".") !== tsKb.split(".").slice(0, 2).join(".")) {
    throw new Error("KB-JWT signing input differs between Swift and TypeScript");
  }
  const headerJson = Buffer.from(tsKb.split(".")[0], "base64url").toString("utf8");
  const payloadJson = Buffer.from(tsKb.split(".")[1], "base64url").toString("utf8");
  if (headerJson !== JSON.stringify({ alg: "ES256", typ: "kb+jwt" })) {
    throw new Error("KB-JWT header does not match last1.id PR 177");
  }
  if (payloadJson !== JSON.stringify({ aud: AUD, nonce: "nonce-cross", iat: NOW, sd_hash: tsPresented.sdHash })) {
    throw new Error("KB-JWT payload order does not match last1.id PR 177");
  }
  if (!tsPresented.sdJwtPart.endsWith("~") || (await sha256Base64Url(tsPresented.sdJwtPart)) !== tsPresented.sdHash) {
    throw new Error("sd_hash is not sha256 of the compact form ending in ~");
  }
  const token = await issuer.statusListJwt(NOW, 3600);
  const verified = await verifyPresentation(presented.presentation, {
    expectedAud: AUD,
    expectedNonce: "nonce-cross",
    expectedVct: VCT,
    now: NOW,
    jwksByIssuer: { [issuer.iss]: issuer.jwks },
    cache: {
      jwksByIssuer: { [issuer.iss]: issuer.jwks },
      statusLists: { [issuer.statusUri]: { token, fetchedAt: NOW, maxAge: 3600 } },
    },
    offline: true,
  });
  if (verified.ok !== true || verified.claims.age_over_18 !== true) throw new Error("typescript verify of the swift presentation failed");
}

async function swiftIssuesTypescriptPresents(dir) {
  const keyPath = path.join(dir, "holder-b.json");
  const issued = await run(bin, ["issue", "--key-out", keyPath]);
  const stored = JSON.parse(await readFile(keyPath, "utf8"));
  const holderKey = await importPrivateJwk({ kty: "EC", crv: "P-256", x: stored.x, y: stored.y, d: stored.d });
  const disclosures = [];
  for (const entry of issued.disclosures) {
    disclosures.push({
      name: entry.name,
      disclosure: entry.disclosure,
      salt: "",
      digest: await sha256Base64Url(entry.disclosure),
    });
  }
  const presented = await presentSdJwt({
    sdJwt: issued.sdJwt,
    disclosures,
    disclose: ["age_over_18"],
    holderPrivateKey: holderKey,
    aud: AUD,
    nonce: "nonce-reverse",
    iat: issued.now,
  });
  await rm(keyPath, { force: true });
  if (presented.presentation.includes("Casey Example")) throw new Error("hidden claim was disclosed");
  const checked = await run(bin, ["verify"], {
    presentation: presented.presentation,
    aud: AUD,
    nonce: "nonce-reverse",
    expectedVct: VCT,
    now: issued.now,
    jwksByIssuer: {
      [ISS]: { keys: [{ kty: "EC", crv: "P-256", x: issued.issuer.x, y: issued.issuer.y, kid: issued.issuer.kid, alg: "ES256" }] },
    },
    status: { uri: issued.statusURI, token: issued.statusToken, fetchedAt: issued.now, maxAge: 3600 },
  });
  if (checked.ok !== true || checked.status !== "valid" || checked.age_over_18 !== true) {
    throw new Error("swift verify of the typescript presentation failed");
  }
}

async function zlibBothWays() {
  const vector = JSON.parse(await readFile(path.join(root, "testdata", "status", "zlib-ts.json"), "utf8"));
  const swiftRead = await run(bin, ["zlib-inflate"], { b64: vector.zlibBase64Url });
  if (swiftRead.b64 !== vector.plainBase64Url) throw new Error("swift did not inflate the typescript zlib vector");
  console.log("zlib: swift inflated the typescript vector");
  const plain = new TextEncoder().encode("swift-zlib-output");
  const swiftOut = await run(bin, ["zlib-deflate"], { b64: bytesToBase64Url(plain) });
  const inflated = await inflateZlib(base64UrlToBytes(swiftOut.b64));
  if (bytesToBase64Url(inflated) !== bytesToBase64Url(plain)) throw new Error("typescript did not inflate swift zlib output");
  const again = await deflateZlib(plain);
  const round = await run(bin, ["zlib-inflate"], { b64: bytesToBase64Url(again) });
  if (round.b64 !== bytesToBase64Url(plain)) throw new Error("swift did not inflate a fresh typescript zlib payload");
  console.log("zlib: typescript inflated swift output");
}

async function backupBothWays() {
  const fixture = JSON.parse(await readFile(path.join(root, "vectors", "backup", "roundtrip.json"), "utf8"));
  const x = bytesToBase64Url(new Uint8Array(32).fill(2));
  const y = bytesToBase64Url(new Uint8Array(32).fill(3));
  const record = {
    credentialId: "cred-cross",
    sdJwt: "example-sdjwt",
    disclosures: [{ name: "age_over_18", salt: "c2FsdC1leGFtcGxlLQ", disclosure: "ZXhhbXBsZS1kaXNjbG9zdXJl", digest: "ZXhhbXBsZS1kaWdlc3Q" }],
    holderKeyId: "holder-key-example",
    devicePublicJwk: { kty: "EC", crv: "P-256", x, y },
    boundPublicJwk: { kty: "EC", crv: "P-256", x, y },
    holderDid: "did:jwk:example",
    holderBinding: "software",
    status: { idx: 0, uri: STATUS_URI },
    vct: VCT,
    iss: ISS,
    used: false,
    needsReissue: false,
  };
  const credential = {
    credentialId: record.credentialId,
    sdJwt: record.sdJwt,
    disclosures: record.disclosures,
    boundPublicJwk: record.boundPublicJwk,
    holderDid: record.holderDid,
    holderBinding: record.holderBinding,
    status: record.status,
    vct: record.vct,
    iss: record.iss,
    used: false,
  };
  const phraseBundle = await exportBackup([record], NOW, { kind: "bip39", phrase: fixture.phrase });
  const restored = await run(bin, ["backup-restore"], { bundle: phraseBundle, phrase: fixture.phrase });
  if (restored.credentialId !== record.credentialId || restored.sdJwt !== record.sdJwt || restored.needsReissue !== true) {
    throw new Error("swift restore of the typescript backup failed");
  }
  if (restored.deviceX === x) throw new Error("restore reused the bound key");
  console.log("backup: swift restored the typescript bundle");
  const exported = await run(bin, ["backup-export"], { phrase: fixture.phrase, exportedAt: NOW, credentials: [credential] });
  const plain = await decryptBackup(exported.bundle, { kind: "bip39", phrase: fixture.phrase });
  if (plain.credentials[0]?.credentialId !== record.credentialId || plain.credentials[0]?.sdJwt !== record.sdJwt) {
    throw new Error("typescript restore of the swift backup failed");
  }
  console.log("backup: typescript restored the swift bundle");
  const prf = base64UrlToBytes(fixture.prfBase64Url);
  const prfBundle = await exportBackup([record], NOW, { kind: "prf", prf });
  const prfRestored = await run(bin, ["backup-restore"], { bundle: prfBundle, prfBase64Url: fixture.prfBase64Url });
  if (prfRestored.credentialId !== record.credentialId || prfRestored.needsReissue !== true) throw new Error("swift PRF restore failed");
  const swiftPrf = await run(bin, ["backup-export"], { prfBase64Url: fixture.prfBase64Url, exportedAt: NOW, credentials: [credential] });
  const prfPlain = await decryptBackup(swiftPrf.bundle, { kind: "prf", prf });
  if (prfPlain.credentials[0]?.credentialId !== record.credentialId) throw new Error("typescript PRF restore failed");
  console.log("backup: PRF round trip passed in both directions");
}

async function vaultBothWays() {
  const fixture = JSON.parse(await readFile(path.join(root, "vectors", "backup", "roundtrip.json"), "utf8"));
  const passphrase = fixture.passphrase;
  const store = new MemoryVaultStore();
  const vault = await EncryptedVault.createWithPassphrase(store, passphrase);
  await vault.save([{ credentialId: "cred-example" }]);
  const opened = await run(bin, ["vault-open"], { blob: await store.read(), passphrase });
  if (opened.records?.[0]?.credentialId !== "cred-example") throw new Error("swift did not open the typescript vault");
  console.log("vault: swift opened the typescript passphrase vault");
  const sealed = await run(bin, ["vault-seal"], { passphrase, records: [{ credentialId: "cred-swift" }] });
  const swiftStore = new MemoryVaultStore();
  await swiftStore.write(sealed.blob);
  const swiftVault = await EncryptedVault.openWithPassphrase(swiftStore, passphrase);
  const records = await swiftVault.load();
  if (records[0]?.credentialId !== "cred-swift") throw new Error("typescript did not open the swift vault");
  console.log("vault: typescript opened the swift passphrase vault");
  const prf = base64UrlToBytes(fixture.prfBase64Url);
  const prfStore = new MemoryVaultStore();
  const prfVault = await EncryptedVault.createWithPrf(prfStore, prf);
  await prfVault.save([{ credentialId: "cred-prf" }]);
  const prfOpened = await run(bin, ["vault-open"], { blob: await prfStore.read(), prfBase64Url: fixture.prfBase64Url });
  if (prfOpened.records?.[0]?.credentialId !== "cred-prf") throw new Error("swift did not open the typescript PRF vault");
  const prfSealed = await run(bin, ["vault-seal"], { prfBase64Url: fixture.prfBase64Url, records: [{ credentialId: "cred-prf-swift" }] });
  const back = new MemoryVaultStore();
  await back.write(prfSealed.blob);
  const backVault = await EncryptedVault.openWithPrf(back, prf);
  if ((await backVault.load())[0]?.credentialId !== "cred-prf-swift") throw new Error("typescript did not open the swift PRF vault");
  console.log("vault: PRF round trip passed in both directions");
}

async function batchBothWays(dir) {
  const aud = "https://auth.last1.id";
  const nonce = "dummyNonceValue12";
  const keyPath = path.join(dir, "batch-holder.json");
  const generated = await run(bin, ["keygen", "--out", keyPath]);
  const raw = JSON.parse(await readFile(keyPath, "utf8"));
  const holderKey = await importPrivateJwk({ kty: "EC", crv: "P-256", x: raw.x, y: raw.y, d: raw.d });
  const publicJwk = { kty: "EC", crv: "P-256", x: raw.x, y: raw.y };
  const tsProof = await openID4VCIProof("holder", publicJwk, holderKey, aud, nonce, NOW);
  const swiftProof = await run(bin, ["batch-proof", "--key", keyPath], { aud, nonce, iat: NOW });
  if (signingInput(tsProof.jwt) !== signingInput(swiftProof.proof)) {
    throw new Error("batch proof signing input differs");
  }
  if (generated.x !== raw.x) throw new Error("keygen did not return the holder key");
  const checked = await validateHolderProof(swiftProof.proof, aud, nonce, NOW);
  if (checked.x !== raw.x || checked.y !== raw.y) throw new Error("typescript did not verify the swift proof");
  const swiftChecked = await run(bin, ["batch-verify-proof"], { proof: tsProof.jwt, aud, nonce, now: NOW });
  if (swiftChecked.x !== raw.x || swiftChecked.y !== raw.y) throw new Error("swift did not verify the typescript proof");
  console.log("batch: proof signing input and signatures match");

  const swiftIssued = await run(bin, ["batch-issue"], {
    iss: aud,
    vct: `${aud}/vct/identity`,
    statusURI: `${aud}/statuslists/list-1`,
    now: NOW,
    lifetimeSeconds: 86_400,
    decoyCount: 7,
  });
  const accepted = await acceptBatchCredential(
    swiftIssued.compact,
    { keyId: "holder", jwk: { kty: "EC", crv: "P-256", x: swiftIssued.holderX, y: swiftIssued.holderY } },
    { keysByIssuer: { [aud]: [{ kty: "EC", crv: "P-256", x: swiftIssued.issuerX, y: swiftIssued.issuerY, kid: swiftIssued.issuerKid }] }, placeholders: [] },
    aud,
    `${aud}/vct/identity`,
    NOW,
  );
  if (accepted.jti !== swiftIssued.jti || accepted.disclosures.length !== 1) {
    throw new Error("typescript did not accept the swift batch credential");
  }
  console.log("batch: typescript accepted the swift credential");

  const issuer = await generateTestIssuerKeyPair();
  const issuerJwk = await exportPublicJwk(issuer.publicKey);
  issuerJwk.kid = await jwkThumbprint(issuerJwk);
  const holder = await generateHolderKeyPair();
  const holderJwk = await exportPublicJwk(holder.publicKey);
  const credential = await issueSdJwtVc({
    issuerKey: issuer.privateKey,
    issuerKid: issuerJwk.kid,
    iss: aud,
    vct: `${aud}/vct/identity`,
    iat: NOW,
    exp: NOW + 86_400,
    holderPublicJwk: holderJwk,
    holderBinding: "software",
    subject: didJwk(holderJwk),
    selectivelyDisclosable: { age_over_18: true },
    decoyCount: 7,
    status: { idx: 0, uri: `${aud}/statuslists/list-1` },
    credentialId: crypto.randomUUID(),
  });
  const swiftAccepted = await run(bin, ["batch-accept"], {
    compact: credential.compact,
    keyId: "holder",
    x: holderJwk.x,
    y: holderJwk.y,
    iss: aud,
    vct: `${aud}/vct/identity`,
    now: NOW,
    issuerX: issuerJwk.x,
    issuerY: issuerJwk.y,
    issuerKid: issuerJwk.kid,
    placeholder: false,
  });
  if (swiftAccepted.jti !== credential.credentialId || swiftAccepted.disclosureCount !== 1) {
    throw new Error("swift did not accept the typescript batch credential");
  }
  console.log("batch: swift accepted the typescript credential");

  const ids = [
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3",
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4",
  ];
  const copies = ids.map((jti, index) => ({ jti, revoked: index === 2 }));
  let assigned = {};
  let batch = batchState(copies);
  for (const audience of ["https://verifier-a.example.test", "https://verifier-b.example.test"]) {
    const next = selectPairwise(batch, audience, 0);
    const swift = await run(bin, ["batch-select"], { copies, assigned, audience, revoked: false });
    if (swift.jti !== next.selection.jti || swift.needsRefill !== next.selection.needsRefill) {
      throw new Error("pairwise selection differs");
    }
    if (!sameAssignment(swift.assigned, next.batch.assignedAudience)) {
      throw new Error("pairwise assignment differs");
    }
    batch = next.batch;
    assigned = swift.assigned;
  }
  console.log("batch: pairwise selection matches");
}

function sameAssignment(left, right) {
  const leftKeys = Object.keys(left).sort();
  const rightKeys = Object.keys(right).sort();
  return leftKeys.length === rightKeys.length && leftKeys.every((key, index) => key === rightKeys[index] && left[key] === right[key]);
}

function signingInput(jwt) {
  const parts = jwt.split(".");
  return `${parts[0]}.${parts[1]}`;
}

function batchState(copies) {
  return {
    batchId: "00000000-0000-4000-8000-000000000001",
    issuer: "https://issuer.example.test",
    vct: "https://issuer.example.test/vct/identity",
    copies: copies.map((copy) => ({
      jti: copy.jti,
      holderKeyId: "k",
      sdJwt: "header.payload.sig",
      disclosures: [],
      statusURI: "https://issuer.example.test/statuslists/1",
      statusIndex: 0,
      revoked: copy.revoked,
      exp: Number.MAX_SAFE_INTEGER,
    })),
    assignedAudience: {},
    revoked: false,
  };
}

function run(binary, args, stdin) {
  return new Promise((resolve, reject) => {
    const child = spawn(binary, args, { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", () => {});
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.on("error", () => reject(new Error("could not start CrossCheck")));
    child.on("close", () => {
      let parsed;
      try {
        parsed = JSON.parse(stdout);
      } catch {
        reject(new Error("cross output was not JSON"));
        return;
      }
      if (parsed.ok === false) {
        reject(new Error(typeof parsed.code === "string" ? parsed.code : "cross failed"));
        return;
      }
      resolve(parsed);
    });
    child.stdin.end(stdin === undefined ? "" : JSON.stringify(stdin));
  });
}
