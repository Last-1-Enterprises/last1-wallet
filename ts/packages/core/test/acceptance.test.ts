import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  Holder,
  MemoryKeyStore,
  TestIssuer,
  WalletError,
  collectPrivateJwks,
  decryptBackup,
  didJwk,
  generateRecoveryPhrase,
  importPrivateJwk,
  importPublicJwk,
  bytesToBase64Url,
  presentSdJwt,
  sha256Base64Url,
  signJwt,
  verifyJwt,
  verifyPresentation,
  type OfflineCache,
} from "../src/index.js";
import { issueCredentialOmittingKid } from "../src/issuer/testIssuer.js";

const NOW = 1_700_000_000;
const ISS = "https://issuer.example.test";
const STATUS_URI = "https://issuer.example.test/statuslists/1";
const VCT = "https://credentials.example.test/proof-of-age";
const VERIFIER_A = "https://verifier-a.example.test";
const VERIFIER_B = "https://verifier-b.example.test";
const CLAIMS = {
  age_over_18: true,
  name: "Casey Example",
  birth_date: "1900-01-01",
  email: "casey.example@example.test",
  locality: "Example City",
};
const HIDDEN = ["Casey Example", "1900-01-01", "casey.example@example.test", "Example City"];

describe("acceptance", () => {
  it("1 TS test issuer issues, the holder presents, and a separate verifier accepts", async () => {
    const { holder, issuer, credential, presentation } = await issuedPresentation(VERIFIER_A, "nonce-a");
    assert.equal(holder.list()[0]?.used, true);
    const verified = await verifyPresentation(presentation, await options(issuer, VERIFIER_A, "nonce-a"));
    assert.equal(verified.ok, true);
    assert.equal(verified.claims.age_over_18, true);
    assert.equal(verified.issuer, ISS);
    assert.equal(verified.subject.startsWith("did:jwk:"), true);
    assert.notEqual(verified.holderJwk.pub, issuer.jwks.keys[0]?.pub);
    const again = await verifyPresentation(JSON.parse(JSON.stringify(presentation)) as string, await options(issuer, VERIFIER_A, "nonce-a"));
    assert.equal(again.credentialId, credential.credentialId);
  });

  it("2 presents age_over_18 only", async () => {
    const { presentation, issuer } = await issuedPresentation(VERIFIER_A, "nonce-disclosure");
    const verified = await verifyPresentation(presentation, await options(issuer, VERIFIER_A, "nonce-disclosure"));
    assert.equal(verified.disclosureCount, 1);
    assert.equal(verified.claims.age_over_18, true);
    for (const name of ["name", "birth_date", "email", "locality"]) {
      assert.equal(Object.hasOwn(verified.claims, name), false);
    }
    for (const hidden of HIDDEN) assert.equal(presentation.includes(hidden), false);
    assert.equal(JSON.stringify(verified.claims).includes("Casey Example"), false);
  });

  it("3 gives two verifiers presentations with no shared identifiers", async () => {
    const issuer = await fixtureIssuer();
    const holder = await Holder.create({ keys: new MemoryKeyStore() });
    const [first, second] = await holder.issueBatch(issuer, batch());
    const left = await holder.present({
      credentialId: first.credentialId,
      verifierId: VERIFIER_A,
      nonce: "nonce-a",
      disclose: ["age_over_18"],
      now: NOW,
    });
    const right = await holder.present({
      credentialId: second.credentialId,
      verifierId: VERIFIER_B,
      nonce: "nonce-b",
      disclose: ["age_over_18"],
      now: NOW,
    });
    await assert.rejects(
      () => holder.present({ credentialId: first.credentialId, verifierId: VERIFIER_B, nonce: "nonce-b2", disclose: ["age_over_18"], now: NOW }),
      (error: unknown) => error instanceof WalletError && error.code === "credential_reused",
    );
    const a = await verifyPresentation(left, await options(issuer, VERIFIER_A, "nonce-a"));
    const b = await verifyPresentation(right, await options(issuer, VERIFIER_B, "nonce-b"));
    assert.notEqual(a.subject, b.subject);
    assert.notEqual(a.credentialId, b.credentialId);
    assert.notEqual(a.holderJwk.pub, b.holderJwk.pub);
    assert.notEqual(a.claims.status, undefined);
    const statusA = statusOf(a.claims);
    const statusB = statusOf(b.claims);
    assert.notEqual(statusA.idx, statusB.idx);
    const salts = new Set<string>();
    for (const record of [first, second]) {
      for (const disclosure of record.disclosures) {
        assert.equal(salts.has(disclosure.salt), false);
        salts.add(disclosure.salt);
      }
    }
    assert.equal(salts.size, first.disclosures.length + second.disclosures.length);
  });

  it("4 verifies offline with the network blocked, refreshes a stale list online, and reports stale or revoked", async () => {
    const issuer = await fixtureIssuer();
    const holder = await Holder.create({ keys: new MemoryKeyStore() });
    const [credential] = await holder.issueBatch(issuer, batch());
    const presentation = await holder.present({
      credentialId: credential.credentialId,
      verifierId: VERIFIER_A,
      nonce: "nonce-status",
      disclose: ["age_over_18"],
      now: NOW,
    });
    const originalFetch = globalThis.fetch;
    let network = 0;
    const blocked = async () => {
      network += 1;
      throw new Error("network disabled");
    };
    globalThis.fetch = blocked;
    let fetches = 0;
    const fetcher = async () => {
      fetches += 1;
      throw new Error("network disabled");
    };
    try {
      const fresh = await verifyPresentation(presentation, await options(issuer, VERIFIER_A, "nonce-status", { fetcher, maxAge: 3600, fetchedAt: NOW }));
      assert.equal(fresh.status, "valid");
      assert.equal(fetches, 0);
      assert.equal(network, 0);

      const [refreshCredential] = await holder.issueBatch(issuer, { ...batch(), count: 1 });
      if (!refreshCredential) throw new Error("expected a credential to refresh");
      const refreshPresentation = await holder.present({
        credentialId: refreshCredential.credentialId,
        verifierId: VERIFIER_A,
        nonce: "nonce-refresh",
        disclose: ["age_over_18"],
        now: NOW,
      });
      const freshToken = await issuer.statusListJwt(NOW, 3600);
      globalThis.fetch = async (input) => {
        network += 1;
        assert.equal(String(input), issuer.statusUri);
        return new Response(freshToken, { status: 200, headers: { "cache-control": "max-age=30" } });
      };
      network = 0;
      const refreshed = await verifyPresentation(refreshPresentation, {
        ...(await options(issuer, VERIFIER_A, "nonce-refresh", { maxAge: 60, fetchedAt: NOW - 10_000 })),
        offline: false,
        clock: () => NOW,
      });
      assert.equal(refreshed.status, "valid");
      assert.equal(network, 1);

      globalThis.fetch = blocked;
      network = 0;
      issuer.revoke(credential.status.idx);
      await assert.rejects(
        async () => verifyPresentation(presentation, await options(issuer, VERIFIER_A, "nonce-status", { fetcher, maxAge: 3600, fetchedAt: NOW })),
        (error: unknown) => error instanceof WalletError && error.code === "status_revoked",
      );
      assert.equal(fetches, 0);
      assert.equal(network, 0);

      await assert.rejects(
        async () => verifyPresentation(presentation, await options(issuer, VERIFIER_A, "nonce-status", { fetcher, maxAge: 60, fetchedAt: NOW - 10_000 })),
        (error: unknown) => error instanceof WalletError && error.code === "status_stale",
      );
      assert.equal(fetches, 0);
      assert.equal(network, 0);

      // Offline grace: a list past its ttl but before its exp is still read.
      const graceRevoked = { ...(await options(issuer, VERIFIER_A, "nonce-status", { fetcher, maxAge: 60, fetchedAt: NOW - 10_000 })), acceptListUntilExp: true };
      await assert.rejects(
        async () => verifyPresentation(presentation, graceRevoked),
        (error: unknown) => error instanceof WalletError && error.code === "status_revoked",
      );
      const graceValid = await verifyPresentation(refreshPresentation, {
        ...(await options(issuer, VERIFIER_A, "nonce-refresh", { fetcher, maxAge: 60, fetchedAt: NOW - 10_000 })),
        acceptListUntilExp: true,
      });
      assert.equal(graceValid.status, "valid_as_of");
      assert.equal(graceValid.statusAge, 10_000);
      const pastExp = await options(issuer, VERIFIER_A, "nonce-refresh", { fetcher, maxAge: 60, fetchedAt: NOW - 10_000 });
      pastExp.cache.statusLists[issuer.statusUri].token = await issuer.statusListJwt(NOW - 200_000, 60);
      await assert.rejects(
        async () => verifyPresentation(refreshPresentation, { ...pastExp, acceptListUntilExp: true }),
        (error: unknown) => error instanceof WalletError && error.code === "status_stale",
      );
      assert.equal(fetches, 0);
      assert.equal(network, 0);

      const shortTtl = await issuer.statusListJwt(NOW, 60);
      const longCache = await options(issuer, VERIFIER_A, "nonce-status", { fetcher, maxAge: 100_000, fetchedAt: NOW - 120 });
      longCache.cache.statusLists[issuer.statusUri].token = shortTtl;
      await assert.rejects(
        async () => verifyPresentation(presentation, longCache),
        (error: unknown) => error instanceof WalletError && error.code === "status_stale",
      );
      const longTtl = await issuer.statusListJwt(NOW, 100_000);
      const shortCache = await options(issuer, VERIFIER_A, "nonce-status", { fetcher, maxAge: 60, fetchedAt: NOW - 120 });
      shortCache.cache.statusLists[issuer.statusUri].token = longTtl;
      await assert.rejects(
        async () => verifyPresentation(presentation, shortCache),
        (error: unknown) => error instanceof WalletError && error.code === "status_revoked",
      );
      assert.equal(fetches, 0);
      assert.equal(network, 0);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it("5 a fixture server dump cannot produce a valid KB-JWT", async () => {
    const env = { NODE_ENV: "test", DATABASE_URL: "postgres://fixture.example.test/wallet", ISSUER_KID: "test-issuer" };
    const issuer = await TestIssuer.create({ iss: ISS, statusUri: STATUS_URI, env });
    const keys = new MemoryKeyStore();
    const holder = await Holder.create({ keys });
    const [credential] = await holder.issueBatch(issuer, batch());
    assert.equal(await keys.nonExportable(credential.holderKeyId), false);
    await issuer.statusListJwt(NOW, 3600);
    const presentation = await holder.present({
      credentialId: credential.credentialId,
      verifierId: VERIFIER_A,
      nonce: "nonce-dump",
      disclose: ["age_over_18"],
      now: NOW,
    });
    const dump = issuer.dump();
    const serialized = JSON.stringify(dump);
    assert.equal(serialized.includes("holderPrivateKey"), false);
    assert.equal(serialized.includes(process.env.HOME ?? "___home_not_set___"), false);
    const privateKeys = collectPrivateJwks(dump);
    assert.ok(privateKeys.length >= 1);
    const holderKey = importPublicJwk(credential.boundPublicJwk);
    const tilde = presentation.lastIndexOf("~");
    const sdPart = presentation.slice(0, tilde + 1);
    const sdHash = await sha256Base64Url(sdPart);
    for (const privateJwk of privateKeys) {
      const attacker = importPrivateJwk(privateJwk);
      const forgedKb = await signJwt(
        { alg: "ML-DSA-65", typ: "kb+jwt" },
        { iat: NOW, aud: VERIFIER_A, nonce: "nonce-dump", sd_hash: sdHash },
        attacker,
      );
      await assert.rejects(
        () => verifyJwt(forgedKb, holderKey, { typ: "kb+jwt" }),
        (error: unknown) => error instanceof WalletError && error.code === "signature_invalid",
      );
      await verifyJwt(forgedKb, importPublicJwk(issuer.jwks.keys[0]!), { typ: "kb+jwt" });
      await assert.rejects(
        async () => verifyPresentation(`${sdPart}${forgedKb}`, await options(issuer, VERIFIER_A, "nonce-dump")),
        (error: unknown) => error instanceof WalletError && error.code === "signature_invalid",
      );
    }
    const verified = await verifyPresentation(presentation, await options(issuer, VERIFIER_A, "nonce-dump"));
    assert.equal(verified.ok, true);
  });

  it("7 restores from a recovery phrase and from a PRF key with new holder keys", async () => {
    const issuer = await fixtureIssuer();
    const keys = new MemoryKeyStore();
    const holder = await Holder.create({ keys });
    const [credential] = await holder.issueBatch(issuer, { ...batch(), count: 1 });
    if (!credential) throw new Error("expected one credential");
    const phrase = await generateRecoveryPhrase();
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const phraseBundle = await holder.exportBackup(NOW, { kind: "bip39", phrase });
    const prfBundle = await holder.exportBackup(NOW, { kind: "prf", prf });
    assert.equal(collectPrivateJwks(phraseBundle).length, 0);
    assert.equal(collectPrivateJwks(await decryptBackup(phraseBundle, { kind: "bip39", phrase })).length, 0);
    const oldKeyId = credential.holderKeyId;
    const oldPub = credential.devicePublicJwk.pub;

    await holder.wipe();
    await assert.rejects(() => keys.getPrivateKey(oldKeyId), (error: unknown) => error instanceof WalletError && error.code === "not_found");
    const fromPhrase = await holder.restoreBackup(phraseBundle, { kind: "bip39", phrase });
    assert.equal(fromPhrase.length, 1);
    assert.equal(fromPhrase[0]?.needsReissue, true);
    assert.equal(fromPhrase[0]?.sdJwt, credential.sdJwt);
    assert.notEqual(fromPhrase[0]?.devicePublicJwk.pub, oldPub);
    assert.notEqual(fromPhrase[0]?.holderKeyId, oldKeyId);
    assert.deepEqual(fromPhrase[0]?.disclosures.map((entry) => entry.digest), credential.disclosures.map((entry) => entry.digest));
    await assert.rejects(
      () => holder.present({ credentialId: credential.credentialId, verifierId: VERIFIER_A, nonce: "n", disclose: ["age_over_18"], now: NOW }),
      (error: unknown) => error instanceof WalletError && error.code === "needs_reissue",
    );

    await holder.wipe();
    const fromPrf = await holder.restoreBackup(prfBundle, { kind: "prf", prf });
    assert.equal(fromPrf[0]?.needsReissue, true);
    assert.equal(fromPrf[0]?.credentialId, credential.credentialId);
    assert.notEqual(fromPrf[0]?.devicePublicJwk.pub, fromPhrase[0]?.devicePublicJwk.pub);
    assert.notEqual(fromPrf[0]?.devicePublicJwk.pub, credential.boundPublicJwk.pub);
  });

  it("rejects a wrong aud, a wrong nonce, a tampered sd_hash, an expired or future KB-JWT, a replayed nonce, and a disclosed cnf", async () => {
    const { issuer, presentation } = await issuedPresentation(VERIFIER_A, "nonce-negative");
    const base = await options(issuer, VERIFIER_A, "nonce-negative");
    let replayCalls = 0;
    await assert.rejects(
      () => verifyPresentation(presentation, {
        ...base,
        expectedAud: "https://other.example.test",
        nonceReplay: () => {
          replayCalls += 1;
          return false;
        },
      }),
      (error: unknown) => error instanceof WalletError && error.code === "aud_mismatch",
    );
    assert.equal(replayCalls, 0);
    await assert.rejects(
      () => verifyPresentation(presentation, { ...base, expectedNonce: "other-nonce" }),
      (error: unknown) => error instanceof WalletError && error.code === "nonce_mismatch",
    );

    const swappedPair = await issueOnly();
    const two = await swappedPair.holder.present({
      credentialId: swappedPair.credential.credentialId,
      verifierId: VERIFIER_A,
      nonce: "nonce-swap",
      disclose: ["age_over_18", "locality"],
      now: NOW,
    });
    const parts = two.split("~");
    const kb = parts.pop();
    const issuerJwt = parts.shift();
    const swapped = [issuerJwt, parts[1], parts[0], kb].join("~");
    await assert.rejects(
      async () => verifyPresentation(swapped, await options(swappedPair.issuer, VERIFIER_A, "nonce-swap")),
      (error: unknown) => error instanceof WalletError && error.code === "sd_hash_mismatch",
    );

    const old = await issueOnly();
    const expired = await old.holder.present({
      credentialId: old.credential.credentialId,
      verifierId: VERIFIER_A,
      nonce: "nonce-old",
      disclose: ["age_over_18"],
      now: NOW - 1_000,
    });
    await assert.rejects(
      async () => verifyPresentation(expired, await options(old.issuer, VERIFIER_A, "nonce-old")),
      (error: unknown) => error instanceof WalletError && error.code === "key_binding_invalid",
    );
    const ahead = await issueOnly();
    const future = await ahead.holder.present({
      credentialId: ahead.credential.credentialId,
      verifierId: VERIFIER_A,
      nonce: "nonce-future",
      disclose: ["age_over_18"],
      now: NOW + 120,
    });
    await assert.rejects(
      async () => verifyPresentation(future, await options(ahead.issuer, VERIFIER_A, "nonce-future")),
      (error: unknown) => error instanceof WalletError && error.code === "iat_in_future",
    );

    const seen = new Set<string>();
    const replayOptions = {
      ...(await options(issuer, VERIFIER_A, "nonce-negative")),
      nonceReplay: (nonce: string) => {
        if (seen.has(nonce)) return false;
        seen.add(nonce);
        return true;
      },
    };
    assert.equal((await verifyPresentation(presentation, replayOptions)).ok, true);
    await assert.rejects(
      () => verifyPresentation(presentation, replayOptions),
      (error: unknown) => error instanceof WalletError && error.code === "nonce_replay",
    );

    const cnf = bytesToBase64Url(new TextEncoder().encode(JSON.stringify(["c2FsdC1jbmYtZXhhbXBsZQ", "cnf", { jwk: { kty: "EC" } }])));
    const pieces = presentation.split("~");
    const binding = pieces.pop();
    await assert.rejects(
      () => verifyPresentation(`${pieces.join("~")}~${cnf}~${binding}`, base),
      (error: unknown) => error instanceof WalletError && error.code === "malformed",
    );
  });

  it("requires kid for a Last1 credential and rejects the sd-jwt profile for it", async () => {
    const issuer = await fixtureIssuer();
    const keys = new MemoryKeyStore();
    const key = await keys.generate({ binding: "software" });
    const issued = await issueCredentialOmittingKid(issuer, {
      vct: VCT,
      iat: NOW,
      exp: NOW + 86_400,
      holderPublicJwk: key.publicJwk,
      holderBinding: "software",
      subject: key.did,
      selectivelyDisclosable: CLAIMS,
    });
    assert.equal(didJwk(key.publicJwk), key.did);
    const presented = await presentSdJwt({
      sdJwt: issued.sdJwt,
      disclosures: issued.disclosures,
      disclose: ["age_over_18"],
      holderPrivateKey: await keys.getPrivateKey(key.id),
      aud: VERIFIER_A,
      nonce: "nonce-kid",
      iat: NOW,
    });
    const base = await options(issuer, VERIFIER_A, "nonce-kid");
    await assert.rejects(
      () => verifyPresentation(presented.presentation, base),
      (error: unknown) => error instanceof WalletError && error.code === "malformed",
    );
    await assert.rejects(
      () => verifyPresentation(presented.presentation, { ...base, profile: "sd-jwt" }),
      (error: unknown) => error instanceof WalletError && error.code === "profile_mismatch",
    );
  });

  it("rejects the sd-jwt profile for a Last1 credential that includes kid", async () => {
    const { presentation, issuer } = await issuedPresentation(VERIFIER_A, "nonce-profile");
    const base = await options(issuer, VERIFIER_A, "nonce-profile");
    await assert.rejects(
      () => verifyPresentation(presentation, { ...base, profile: "sd-jwt" }),
      (error: unknown) => error instanceof WalletError && error.code === "profile_mismatch",
    );
    const verified = await verifyPresentation(presentation, base);
    assert.equal(verified.status, "valid");
  });
});

async function fixtureIssuer(): Promise<TestIssuer> {
  return TestIssuer.create({
    iss: ISS,
    statusUri: STATUS_URI,
    env: { NODE_ENV: "test", DATABASE_URL: "postgres://fixture.example.test/wallet" },
  });
}

function batch() {
  return { count: 2, vct: VCT, now: NOW, lifetimeSeconds: 86_400, selectivelyDisclosable: CLAIMS };
}

async function issueOnly() {
  const issuer = await fixtureIssuer();
  const holder = await Holder.create({ keys: new MemoryKeyStore() });
  const [credential] = await holder.issueBatch(issuer, { ...batch(), count: 1 });
  if (!credential) throw new Error("expected one credential");
  return { issuer, holder, credential };
}

async function issuedPresentation(aud: string, nonce: string) {
  const issuer = await fixtureIssuer();
  const holder = await Holder.create({ keys: new MemoryKeyStore() });
  const [credential] = await holder.issueBatch(issuer, { ...batch(), count: 1 });
  const presentation = await holder.present({
    credentialId: credential.credentialId,
    verifierId: aud,
    nonce,
    disclose: ["age_over_18"],
    now: NOW,
  });
  return { holder, issuer, credential, presentation };
}

async function options(
  issuer: TestIssuer,
  aud: string,
  nonce: string,
  freshness: { fetcher?: () => Promise<never>; maxAge?: number; fetchedAt?: number } = {},
) {
  const maxAge = freshness.maxAge ?? 3600;
  const token = await issuer.statusListJwt(NOW, maxAge);
  const cache: OfflineCache = {
    jwksByIssuer: { [issuer.iss]: issuer.jwks },
    statusLists: {
      [issuer.statusUri]: { token, fetchedAt: freshness.fetchedAt ?? NOW, maxAge },
    },
  };
  return {
    expectedAud: aud,
    expectedNonce: nonce,
    now: NOW,
    jwksByIssuer: cache.jwksByIssuer,
    cache,
    expectedVct: VCT,
    offline: true as const,
    fetcher: freshness.fetcher,
  };
}

function statusOf(claims: Record<string, unknown>): { idx: number; uri: string } {
  const status = claims.status as { status_list: { idx: number; uri: string } };
  return status.status_list;
}
