import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { bytesToBase64Url, utf8ToBase64Url } from "../src/encoding.js";
import { WalletError } from "../src/errors.js";
import { exportPublicJwk, generateHolderKeyPair, generateTestIssuerKeyPair, signMlDsa65 } from "../src/mldsa.js";
import { didJwk, jwkThumbprint } from "../src/jwk.js";
import { signJwt } from "../src/jwt.js";
import { issueSdJwtVc } from "../src/sdjwt/issue.js";
import { encodeStatusList } from "../src/status/list.js";
import {
  acceptBatchCredential,
  applyCachedStatus,
  batchCredentialRequest,
  batchSizeFromIssuerMetadata,
  batchRevokePath,
  cachedCopyStatus,
  issueIdentityBatch,
  issuerOrigin,
  BatchStateError,
  KeyDeletionError,
  markBatchRevoked,
  needsRefill,
  openID4VCIProof,
  postBatchRevocation,
  rejectStoredCopies,
  selectPairwise,
  statusListsForBatches,
  sweepUnusableCopies,
  validateHolderProof,
  type CredentialBatch,
  type IssuerTrust,
  type OpenID4VCITransport,
} from "../src/openid4vci/batch.js";

const NOW = 1_700_000_000;
const ORIGIN = "https://auth.last1.id";
const VCT = `${ORIGIN}/vct/identity`;
const NONCE = "dummyNonceValue12";

describe("openid4vci batch issuance", () => {
  it("builds one proof per holder key and keeps the signing input public", async () => {
    const holder = await generateHolderKeyPair();
    const jwk = await exportPublicJwk(holder.publicKey);
    const proof = await openID4VCIProof("key-1", jwk, holder.privateKey, `${ORIGIN}/`, NONCE, NOW);
    const checked = await validateHolderProof(proof.jwt, ORIGIN, NONCE, NOW);
    assert.equal(checked.pub, jwk.pub);
    assert.equal(proof.jwt.split(".").length, 3);
    const header = JSON.parse(Buffer.from(proof.jwt.split(".")[0], "base64url").toString("utf8")) as { jwk: Record<string, string> };
    assert.deepEqual(Object.keys(header.jwk).sort(), ["alg", "kty", "pub"]);
    assert.equal(header.jwk.priv, undefined);
    assert.equal(header.jwk.d, undefined);
  });

  it("rejects a private proof jwk, a short nonce, and the wrong audience", async () => {
    const holder = await generateHolderKeyPair();
    const jwk = await exportPublicJwk(holder.publicKey);
    const header = { alg: "ML-DSA-65", typ: "openid4vci-proof+jwt", jwk: { ...jwk, priv: "secret" } };
    const payload = { aud: ORIGIN, iat: NOW, nonce: NONCE };
    const signingInput = `${utf8ToBase64Url(JSON.stringify(header))}.${utf8ToBase64Url(JSON.stringify(payload))}`;
    const signature = signMlDsa65(holder.privateKey, new TextEncoder().encode(signingInput));
    const jwt = `${signingInput}.${bytesToBase64Url(signature)}`;
    await assert.rejects(validateHolderProof(jwt, ORIGIN, NONCE, NOW), (error: unknown) => {
      assert.equal((error as WalletError).code, "invalid_proof");
      return true;
    });
    await assert.rejects(openID4VCIProof("key-1", jwk, holder.privateKey, ORIGIN, "short", NOW), (error: unknown) => {
      assert.equal((error as WalletError).code, "invalid_nonce");
      return true;
    });
    const proof = await openID4VCIProof("key-1", jwk, holder.privateKey, ORIGIN, NONCE, NOW);
    await assert.rejects(validateHolderProof(proof.jwt, "https://verifier.example.test", NONCE, NOW), (error: unknown) => {
      assert.equal((error as WalletError).code, "invalid_aud");
      return true;
    });
    assert.throws(() => issuerOrigin(`${ORIGIN}/openid4vci`), (error: unknown) => (error as WalletError).code === "malformed");
  });

  it("issues a batch against a mock, binds each copy to its own key, and presents pairwise", async () => {
    const issuer = await generateTestIssuerKeyPair();
    const issuerJwk = await exportPublicJwk(issuer.publicKey);
    issuerJwk.kid = await jwkThumbprint(issuerJwk);
    const trust: IssuerTrust = { keysByIssuer: { [ORIGIN]: [issuerJwk] }, placeholders: [] };
    let noncePosts = 0;
    const transport: OpenID4VCITransport = {
      async post(path, body, bearer) {
        assert.equal(bearer, "session-token");
        if (path === "/openid4vci/nonce") {
          noncePosts += 1;
          return jsonResponse({ c_nonce: NONCE, nonce: NONCE, c_nonce_expires_in: 300 });
        }
        assert.equal(path, "/openid4vci/credential");
        const request = JSON.parse(new TextDecoder().decode(body ?? new Uint8Array())) as {
          credential_configuration_id: string;
          proofs: { jwt: string[] };
        };
        assert.equal(request.credential_configuration_id, "identity");
        assert.equal(request.proofs.jwt.length, 4);
        const credentials = [];
        for (let index = 0; index < request.proofs.jwt.length; index += 1) {
          const jwk = await validateHolderProof(request.proofs.jwt[index] ?? "", ORIGIN, NONCE, NOW);
          const issued = await issueSdJwtVc({
            issuerKey: issuer.privateKey,
            issuerKid: issuerJwk.kid ?? "",
            iss: ORIGIN,
            vct: VCT,
            iat: NOW - 120,
            exp: NOW + 86_400,
            holderPublicJwk: jwk,
            holderBinding: "software",
            subject: didJwk(jwk),
            selectivelyDisclosable: { age_over_18: true },
            decoyCount: 7,
            status: { idx: index, uri: `${ORIGIN}/statuslists/list-1` },
            credentialId: crypto.randomUUID(),
          });
          assert.equal(issued.payload.holder_binding, "software");
          assert.equal((issued.payload._sd as string[]).length, 8);
          credentials.push({ credential: issued.compact });
        }
        return jsonResponse({ batch_id: crypto.randomUUID(), credentials });
      },
    };
    const batch = await issueIdentityBatch({
      origin: ORIGIN,
      bearer: "session-token",
      count: 4,
      now: NOW,
      advertisedBatchSize: 4,
      vct: VCT,
      transport,
      trust,
      makeKey: async () => {
        const holder = await generateHolderKeyPair();
        return { keyId: crypto.randomUUID(), jwk: await exportPublicJwk(holder.publicKey), key: holder.privateKey };
      },
    });
    assert.equal(noncePosts, 1);
    assert.equal(batch.copies.length, 4);
    assert.equal(new Set(batch.copies.map((copy) => copy.holderKeyId)).size, 4);
    assert.equal(new Set(batch.copies.map((copy) => copy.jti)).size, 4);

    const first = selectPairwise(batch, "https://verifier-a.example.test", NOW);
    const again = selectPairwise(first.batch, "https://verifier-a.example.test", NOW);
    assert.equal(again.selection.jti, first.selection.jti);
    assert.equal(first.selection.needsRefill, false);
    const second = selectPairwise(again.batch, "https://verifier-b.example.test", NOW);
    assert.notEqual(second.selection.jti, first.selection.jti);
    const third = selectPairwise(second.batch, "https://verifier-c.example.test", NOW);
    assert.equal(third.selection.needsRefill, true);

    const firstCopy = batch.copies[0];
    const secondCopy = batch.copies[1];
    assert.ok(firstCopy && secondCopy);
    const compact = `${firstCopy.sdJwt}~${firstCopy.disclosures.join("~")}~`;
    await assert.rejects(
      acceptBatchCredential(compact, { keyId: secondCopy.holderKeyId, jwk: publicJwkFromCopy(batch, 1) }, trust, ORIGIN, VCT, NOW),
      (error: unknown) => (error as WalletError).code === "invalid_proof",
    );
  });

  it("rejects a placeholder issuer and a batch that is too large", async () => {
    const issuer = await generateTestIssuerKeyPair();
    const issuerJwk = await exportPublicJwk(issuer.publicKey);
    issuerJwk.kid = await jwkThumbprint(issuerJwk);
    const holder = await generateHolderKeyPair();
    const holderJwk = await exportPublicJwk(holder.publicKey);
    const issued = await issueSdJwtVc({
      issuerKey: issuer.privateKey,
      issuerKid: issuerJwk.kid ?? "",
      iss: "https://last1.id",
      vct: "https://last1.id/vct/identity",
      iat: NOW,
      exp: NOW + 86_400,
      holderPublicJwk: holderJwk,
      holderBinding: "software",
      includeHolderBinding: false,
      subject: didJwk(holderJwk),
      selectivelyDisclosable: {},
      status: { idx: 0, uri: "https://last1.id/statuslists/list-1" },
      credentialId: crypto.randomUUID(),
    });
    const placeholder: IssuerTrust = {
      keysByIssuer: { "https://last1.id": [issuerJwk] },
      placeholders: ["https://last1.id"],
    };
    await assert.rejects(
      acceptBatchCredential(issued.compact, { keyId: "holder", jwk: holderJwk }, placeholder, "https://last1.id", issued.payload.vct as string, NOW),
      (error: unknown) => (error as WalletError).code === "untrusted_issuer",
    );
    assert.throws(() => batchCredentialRequest(Array.from({ length: 21 }, () => "proof")), (error: unknown) => {
      return (error as WalletError).code === "batch_too_large";
    });
  });

  it("reads batch_size from issuer metadata and caps it at 20", async () => {
    assert.equal(batchSizeFromIssuerMetadata({ credential_issuer: ORIGIN }), 1);
    assert.equal(batchSizeFromIssuerMetadata({ batch_credential_issuance: {} }), 1);
    assert.equal(batchSizeFromIssuerMetadata({ batch_credential_issuance: { batch_size: 1 } }), 1);
    assert.equal(batchSizeFromIssuerMetadata({ batch_credential_issuance: { batch_size: 10 } }), 10);
    assert.equal(batchSizeFromIssuerMetadata({ batch_credential_issuance: { batch_size: 25 } }), 20);
    let omittedProofs = 0;
    const omitted: OpenID4VCITransport = {
      async post(path) {
        if (path === "/openid4vci/nonce") {
          return { status: 200, body: new TextEncoder().encode('{"c_nonce":"dummyNonceValue12","nonce":"dummyNonceValue12"}') };
        }
        return { status: 500, body: new Uint8Array() };
      },
    };
    await assert.rejects(
      issueIdentityBatch({
        origin: ORIGIN,
        bearer: "session-token",
        count: 3,
        now: NOW,
        vct: VCT,
        transport: omitted,
        trust: { keysByIssuer: {}, placeholders: [] },
        makeKey: async () => {
          omittedProofs += 1;
          const holder = await generateHolderKeyPair();
          return { keyId: crypto.randomUUID(), jwk: await exportPublicJwk(holder.publicKey), key: holder.privateKey };
        },
      }),
      (error: unknown) => (error as WalletError).code === "server_error",
    );
    assert.equal(omittedProofs, 1);
    let proofCount = 0;
    const transport: OpenID4VCITransport = {
      async post(path, body) {
        if (path === "/openid4vci/nonce") {
          return { status: 200, body: new TextEncoder().encode('{"c_nonce":"dummyNonceValue12","nonce":"dummyNonceValue12"}') };
        }
        const request = JSON.parse(new TextDecoder().decode(body ?? new Uint8Array())) as { proofs?: { jwt?: string[] } };
        proofCount = request.proofs?.jwt?.length ?? 0;
        return { status: 500, body: new Uint8Array() };
      },
    };
    await assert.rejects(
      issueIdentityBatch({
        origin: ORIGIN,
        bearer: "session-token",
        count: 3,
        now: NOW,
        advertisedBatchSize: 2,
        vct: VCT,
        transport,
        trust: { keysByIssuer: {}, placeholders: [] },
        makeKey: async () => {
          const holder = await generateHolderKeyPair();
          return { keyId: crypto.randomUUID(), jwk: await exportPublicJwk(holder.publicKey), key: holder.privateKey };
        },
      }),
      (error: unknown) => (error as WalletError).code === "server_error",
    );
    assert.equal(proofCount, 2);
  });

  it("marks a copy revoked from the signed status cache and from a batch revoke", async () => {
    const issuer = await generateTestIssuerKeyPair();
    const issuerJwk = await exportPublicJwk(issuer.publicKey);
    issuerJwk.kid = await jwkThumbprint(issuerJwk);
    const holder = await generateHolderKeyPair();
    const holderJwk = await exportPublicJwk(holder.publicKey);
    const statusURI = `${ORIGIN}/statuslists/list-1`;
    const issued = await issueSdJwtVc({
      issuerKey: issuer.privateKey,
      issuerKid: issuerJwk.kid ?? "",
      iss: ORIGIN,
      vct: VCT,
      iat: NOW,
      exp: NOW + 86_400,
      holderPublicJwk: holderJwk,
      holderBinding: "software",
      subject: didJwk(holderJwk),
      selectivelyDisclosable: { age_over_18: true },
      status: { idx: 1, uri: statusURI },
      credentialId: crypto.randomUUID(),
    });
    const trust: IssuerTrust = { keysByIssuer: { [ORIGIN]: [issuerJwk] }, placeholders: [] };
    const copy = await acceptBatchCredential(issued.compact, { keyId: "holder", jwk: holderJwk }, trust, ORIGIN, VCT, NOW);
    const lst = await encodeStatusList([0, 1]);
    const token = await signJwt(
      { alg: "ML-DSA-65", typ: "statuslist+jwt", kid: issuerJwk.kid },
      { iss: ORIGIN, sub: statusURI, iat: NOW, exp: NOW + 86_400, ttl: 300, status_list: { bits: 1, lst } },
      issuer.privateKey,
    );
    const batch: CredentialBatch = {
      batchId: crypto.randomUUID(),
      issuer: ORIGIN,
      vct: VCT,
      copies: [copy, { ...copy, jti: crypto.randomUUID(), statusIndex: 0, holderKeyId: "other" }],
      assignedAudience: {},
      revoked: false,
    };
    const revoked = await applyCachedStatus(batch, { [statusURI]: { token, fetchedAt: NOW, maxAge: 300 } }, [issuerJwk], NOW);
    assert.equal(revoked.copies[0]?.revoked, true);
    assert.equal(revoked.copies[1]?.revoked, false);
    const stale = await applyCachedStatus(batch, { [statusURI]: { token, fetchedAt: NOW - 301, maxAge: 300 } }, [issuerJwk], NOW);
    assert.equal(stale.copies[0]?.revoked, false);
    const selected = selectPairwise(revoked, "https://verifier-a.example.test", NOW);
    assert.equal(selected.selection.jti, revoked.copies[1]?.jti);
    const cleared = markBatchRevoked(selected.batch);
    assert.equal(cleared.revoked, true);
    assert.equal(cleared.copies.every((item) => item.revoked), true);
    assert.throws(() => selectPairwise(cleared, "https://verifier-a.example.test", NOW), (error: unknown) => (error as WalletError).code === "revoked");

    const transport: OpenID4VCITransport = {
      async post(path, body, bearer) {
        assert.equal(path, batchRevokePath(batch.batchId));
        assert.equal(bearer, "session-token");
        assert.equal(new TextDecoder().decode(body ?? new Uint8Array()), "{}");
        return jsonResponse({ batch_id: batch.batchId, status: "revoked" });
      },
    };
    await postBatchRevocation(ORIGIN, batch.batchId, "session-token", transport);
  });

  it("deletes holder keys when issuance fails and when a copy cannot be presented", async () => {
    const deleted: string[] = [];
    const keys = { deleteHolderKey(keyId: string) { deleted.push(keyId); } };
    const holder = await generateHolderKeyPair();
    const holderJwk = await exportPublicJwk(holder.publicKey);
    const transport: OpenID4VCITransport = {
      async post(path) {
        if (path === "/openid4vci/nonce") return jsonResponse({ c_nonce: NONCE, nonce: NONCE });
        return { status: 500, body: new Uint8Array() };
      },
    };
    await assert.rejects(
      issueIdentityBatch({
        origin: ORIGIN,
        bearer: "session-token",
        count: 1,
        now: NOW,
        vct: VCT,
        transport,
        trust: { keysByIssuer: {}, placeholders: [] },
        deleteKeys: keys,
        makeKey: async () => ({ keyId: "created-key", jwk: holderJwk, key: holder.privateKey }),
      }),
      (error: unknown) => (error as WalletError).code === "server_error",
    );
    assert.deepEqual(deleted, ["created-key"]);

    const issuer = await generateTestIssuerKeyPair();
    const issuerJwk = await exportPublicJwk(issuer.publicKey);
    issuerJwk.kid = await jwkThumbprint(issuerJwk);
    const issued = await issueSdJwtVc({
      issuerKey: issuer.privateKey,
      issuerKid: issuerJwk.kid ?? "",
      iss: ORIGIN,
      vct: VCT,
      iat: NOW,
      exp: NOW + 86_400,
      holderPublicJwk: holderJwk,
      holderBinding: "software",
      subject: didJwk(holderJwk),
      selectivelyDisclosable: {},
      status: { idx: 4, uri: `${ORIGIN}/statuslists/list-1` },
      credentialId: crypto.randomUUID(),
    });
    const trust: IssuerTrust = { keysByIssuer: { [ORIGIN]: [issuerJwk] }, placeholders: [] };
    const copy = await acceptBatchCredential(issued.compact, { keyId: "expired-key", jwk: holderJwk }, trust, ORIGIN, VCT, NOW);
    const batch: CredentialBatch = {
      batchId: crypto.randomUUID(),
      issuer: ORIGIN,
      vct: VCT,
      copies: [{ ...copy, exp: NOW }],
      assignedAudience: {},
      revoked: false,
    };
    assert.equal(needsRefill(batch, NOW), true);
    const expiredDeleted: string[] = [];
    assert.throws(
      () => selectPairwise(batch, "https://verifier-a.example.test", NOW, 0, { deleteHolderKey(keyId) { expiredDeleted.push(keyId); } }),
      (error: unknown) => (error as WalletError).code === "batch_exhausted",
    );
    assert.deepEqual(expiredDeleted, ["expired-key"]);
    const revokedDeleted: string[] = [];
    markBatchRevoked(batch, { deleteHolderKey(keyId) { revokedDeleted.push(keyId); } });
    assert.deepEqual(revokedDeleted, ["expired-key"]);
  });

  it("revokes only the copy whose status list says revoked", async () => {
    const issuer = await generateTestIssuerKeyPair();
    const issuerJwk = await exportPublicJwk(issuer.publicKey);
    issuerJwk.kid = await jwkThumbprint(issuerJwk);
    const holder = await generateHolderKeyPair();
    const other = await generateHolderKeyPair();
    const holderJwk = await exportPublicJwk(holder.publicKey);
    const otherJwk = await exportPublicJwk(other.publicKey);
    const trust: IssuerTrust = { keysByIssuer: { [ORIGIN]: [issuerJwk] }, placeholders: [] };
    const firstURI = `${ORIGIN}/statuslists/list-1`;
    const secondURI = `${ORIGIN}/statuslists/list-2`;
    const revokedIssue = await issueSdJwtVc({
      issuerKey: issuer.privateKey,
      issuerKid: issuerJwk.kid ?? "",
      iss: ORIGIN,
      vct: VCT,
      iat: NOW,
      exp: NOW + 86_400,
      holderPublicJwk: holderJwk,
      holderBinding: "software",
      subject: didJwk(holderJwk),
      selectivelyDisclosable: {},
      status: { idx: 0, uri: firstURI },
      credentialId: crypto.randomUUID(),
    });
    const liveIssue = await issueSdJwtVc({
      issuerKey: issuer.privateKey,
      issuerKid: issuerJwk.kid ?? "",
      iss: ORIGIN,
      vct: VCT,
      iat: NOW,
      exp: NOW + 86_400,
      holderPublicJwk: otherJwk,
      holderBinding: "software",
      subject: didJwk(otherJwk),
      selectivelyDisclosable: {},
      status: { idx: 0, uri: secondURI },
      credentialId: crypto.randomUUID(),
    });
    const first = await acceptBatchCredential(revokedIssue.compact, { keyId: "one", jwk: holderJwk }, trust, ORIGIN, VCT, NOW);
    const second = await acceptBatchCredential(liveIssue.compact, { keyId: "two", jwk: otherJwk }, trust, ORIGIN, VCT, NOW);
    const batch: CredentialBatch = {
      batchId: crypto.randomUUID(),
      issuer: ORIGIN,
      vct: VCT,
      copies: [first, second],
      assignedAudience: {},
      revoked: false,
    };
    const lists = statusListsForBatches([batch], trust).map((item) => item.uri);
    assert.deepEqual(new Set(lists), new Set([firstURI, secondURI]));
    const lst = await encodeStatusList([1]);
    const token = await signJwt(
      { alg: "ML-DSA-65", typ: "statuslist+jwt", kid: issuerJwk.kid },
      { iss: ORIGIN, sub: firstURI, iat: NOW, exp: NOW + 86_400, ttl: 300, status_list: { bits: 1, lst } },
      issuer.privateKey,
    );
    const deleted: string[] = [];
    const checked = await applyCachedStatus(batch, { [firstURI]: { token, fetchedAt: NOW, maxAge: 300 } }, [issuerJwk], NOW, {
      deleteHolderKey(keyId) { deleted.push(keyId); },
    });
    assert.equal(checked.copies[0]?.revoked, true);
    assert.equal(checked.copies[1]?.revoked, false);
    assert.deepEqual(deleted, ["one"]);
    const selected = selectPairwise(checked, "https://verifier-a.example.test", NOW);
    assert.equal(selected.selection.jti, second.jti);
    const foreign = await issueSdJwtVc({
      issuerKey: issuer.privateKey,
      issuerKid: issuerJwk.kid ?? "",
      iss: ORIGIN,
      vct: VCT,
      iat: NOW,
      exp: NOW + 86_400,
      holderPublicJwk: holderJwk,
      holderBinding: "software",
      subject: didJwk(holderJwk),
      selectivelyDisclosable: {},
      status: { idx: 0, uri: "https://evil.example/statuslists/list-1" },
      credentialId: crypto.randomUUID(),
    });
    await assert.rejects(
      acceptBatchCredential(foreign.compact, { keyId: "foreign", jwk: holderJwk }, trust, ORIGIN, VCT, NOW),
      (error: unknown) => (error as WalletError).code === "malformed",
    );
  });

  it("rejects duplicate ids, limits new audiences, and skips a bad status token", async () => {
    const issuer = await generateTestIssuerKeyPair();
    const issuerJwk = await exportPublicJwk(issuer.publicKey);
    issuerJwk.kid = await jwkThumbprint(issuerJwk);
    const holder = await generateHolderKeyPair();
    const holderJwk = await exportPublicJwk(holder.publicKey);
    const trust: IssuerTrust = { keysByIssuer: { [ORIGIN]: [issuerJwk] }, placeholders: [] };
    const issued = await issueSdJwtVc({
      issuerKey: issuer.privateKey,
      issuerKid: issuerJwk.kid ?? "",
      iss: ORIGIN,
      vct: VCT,
      iat: NOW,
      exp: NOW + 86_400,
      holderPublicJwk: holderJwk,
      holderBinding: "software",
      subject: didJwk(holderJwk),
      selectivelyDisclosable: {},
      status: { idx: 3, uri: `${ORIGIN}/statuslists/list-1` },
      credentialId: crypto.randomUUID(),
    });
    const copy = await acceptBatchCredential(issued.compact, { keyId: "holder", jwk: holderJwk }, trust, ORIGIN, VCT, NOW);
    const batch: CredentialBatch = {
      batchId: crypto.randomUUID(),
      issuer: ORIGIN,
      vct: VCT,
      copies: [copy, { ...copy, holderKeyId: "other" }],
      assignedAudience: {},
      revoked: false,
    };
    assert.throws(() => rejectStoredCopies([batch]), (error: unknown) => (error as WalletError).code === "duplicate_jti");
    const slot: CredentialBatch = {
      ...batch,
      copies: [copy, { ...copy, jti: crypto.randomUUID(), holderKeyId: "other" }],
    };
    assert.throws(() => rejectStoredCopies([slot]), (error: unknown) => (error as WalletError).code === "duplicate_status");
    const spaced: CredentialBatch = {
      ...batch,
      copies: [copy, { ...copy, jti: crypto.randomUUID(), holderKeyId: "second", statusIndex: 4 }],
    };
    const first = selectPairwise(spaced, "https://verifier-a.example.test", NOW, 60);
    assert.throws(
      () => selectPairwise(first.batch, "https://verifier-b.example.test", NOW + 10, 60),
      (error: unknown) => (error as WalletError).code === "audience_rate_limited",
    );
    const damaged = await applyCachedStatus(first.batch, { [copy.statusURI]: { token: "not-a-jwt", fetchedAt: NOW, maxAge: 300 } }, [issuerJwk], NOW);
    assert.equal(damaged.copies.every((item) => item.statusUnreadable), true);
    assert.equal(damaged.copies.some((item) => item.revoked), false);
  });

  it("keeps an assigned copy after its status can be read again", () => {
    const live = sample(1, "live");
    const spare = sample(2, "spare");
    const first = selectPairwise({ ...emptyBatch(), copies: [live, spare] }, "https://verifier-a.example.test", NOW);
    assert.equal(first.selection.jti, live.jti);
    const unreadable = {
      ...first.batch,
      copies: first.batch.copies.map((copy) => (copy.jti === live.jti ? { ...copy, statusUnreadable: true } : copy)),
    };
    assert.throws(
      () => selectPairwise(unreadable, "https://verifier-a.example.test", NOW),
      (error: unknown) => (error as WalletError).code === "status_unreadable",
    );
    const readable = {
      ...unreadable,
      copies: unreadable.copies.map((copy) => ({ ...copy, statusUnreadable: false })),
    };
    const other = selectPairwise(readable, "https://verifier-b.example.test", NOW);
    assert.equal(other.selection.jti, spare.jti);
    const again = selectPairwise(other.batch, "https://verifier-a.example.test", NOW);
    assert.equal(again.selection.jti, live.jti);
  });

  it("does not reassign an unreadable copy and keeps a failed delete burned", async () => {
    const live = sample(1, "live");
    const unread = { ...sample(2, "blur"), statusUnreadable: true };
    const deleted: string[] = [];
    const first = selectPairwise(
      { ...emptyBatch(), copies: [unread, live] },
      "https://verifier-a.example.test",
      NOW,
      0,
      { deleteHolderKey(keyId) { deleted.push(keyId); } },
    );
    assert.equal(first.selection.jti, live.jti);
    assert.equal(deleted.length, 0);
    const assigned = first.batch.copies.map((copy) => (copy.jti === live.jti ? { ...copy, statusUnreadable: true } : copy));
    assert.throws(
      () => selectPairwise({ ...first.batch, copies: assigned }, "https://verifier-a.example.test", NOW),
      (error: unknown) => {
        assert.ok(error instanceof BatchStateError);
        assert.equal(error.code, "status_unreadable");
        assert.equal(error.batch.assignedAudience["https://verifier-a.example.test"], live.jti);
        assert.equal(error.batch.copies.some((copy) => copy.holderKeyId === "blur"), true);
        return true;
      },
    );
    const burned = { ...live, revoked: true };
    const replacement = sample(3, "other");
    const spare = sample(6, "spare");
    assert.throws(
      () => selectPairwise(
        {
          ...emptyBatch(),
          copies: [burned, replacement, spare],
          assignedAudience: { "https://verifier-a.example.test": burned.jti },
          assignedJtis: [burned.jti],
        },
        "https://verifier-b.example.test",
        NOW,
        0,
        { deleteHolderKey() { throw new WalletError("keychain", "could not delete the holder key"); } },
      ),
      (error: unknown) => {
        assert.ok(error instanceof KeyDeletionError);
        assert.equal(error.batch.assignedAudience["https://verifier-b.example.test"], replacement.jti);
        assert.equal(error.batch.copies.some((copy) => copy.jti === burned.jti), false);
        assert.equal(error.batch.assignedJtis?.includes(burned.jti), true);
        return true;
      },
    );
    const old = sample(4, "old");
    const current = sample(5, "current");
    const stored = {
      ...emptyBatch(),
      copies: [old, current],
      assignedAudience: { "https://verifier-a.example.test": current.jti },
      assignedJtis: [old.jti, current.jti],
    };
    const swept = sweepUnusableCopies(stored, NOW, { deleteHolderKey(keyId) { deleted.push(keyId); } });
    assert.equal(swept, undefined);
    assert.deepEqual(deleted, ["old"]);
    assert.deepEqual(stored.copies.map((copy) => copy.holderKeyId), ["current"]);
    assert.equal(await cachedCopyStatus(live, {}, [], NOW), "not_checked");
    assert.equal(
      await cachedCopyStatus(live, { [live.statusURI]: { token: "stale", fetchedAt: NOW - 50, maxAge: 10 } }, [], NOW),
      "not_checked",
    );
  });
});

function sample(index: number, keyId: string) {
  return {
    jti: `aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa${index}`,
    holderKeyId: keyId,
    sdJwt: "header.payload.sig",
    disclosures: [],
    statusURI: `${ORIGIN}/statuslists/list-1`,
    statusIndex: index,
    revoked: false,
    exp: NOW + 3_600,
  };
}

function emptyBatch(): CredentialBatch {
  return {
    batchId: "00000000-0000-4000-8000-000000000009",
    issuer: ORIGIN,
    vct: VCT,
    copies: [],
    assignedAudience: {},
    assignedJtis: [],
    revoked: false,
  };
}

function jsonResponse(value: unknown) {
  return { status: 200, body: new TextEncoder().encode(JSON.stringify(value)) };
}

function publicJwkFromCopy(batch: CredentialBatch, index: number) {
  const copy = batch.copies[index];
  if (!copy) throw new Error("missing copy");
  const payload = JSON.parse(Buffer.from(copy.sdJwt.split(".")[1] ?? "", "base64url").toString("utf8")) as {
    cnf: { jwk: { pub: string } };
  };
  return { kty: "AKP" as const, alg: "ML-DSA-65" as const, pub: payload.cnf.jwk.pub };
}
