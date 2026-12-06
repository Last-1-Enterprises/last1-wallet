import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { bytesToBase64Url, utf8ToBase64Url } from "../src/encoding.js";
import { WalletError } from "../src/errors.js";
import { Holder, MemoryKeyStore, TestIssuer, assertPublicJwk, decodeJwt, signJwt, verifyJwt, verifyPresentation } from "../src/index.js";
import { generateHolderKeyPair, generateTestIssuerKeyPair, ML_DSA_65_SIGNATURE_BYTES } from "../src/mldsa.js";

const NOW = 1_700_000_000;
const ISS = "https://issuer.example.test";
const STATUS_URI = "https://issuer.example.test/statuslists/1";
const VCT = "https://credentials.example.test/proof-of-age";
const AUD = "https://verifier-a.example.test";

describe("JOSE allowlist", () => {
  it("rejects ES256, RS256, and alg none on issuer, holder, and status tokens", async () => {
    const issuer = await TestIssuer.create({ iss: ISS, statusUri: STATUS_URI });
    const holder = await Holder.create({ keys: new MemoryKeyStore() });
    const [credential] = await holder.issueBatch(issuer, {
      count: 1,
      vct: VCT,
      now: NOW,
      lifetimeSeconds: 86_400,
      selectivelyDisclosable: { age_over_18: true },
    });
    const presentation = await holder.present({
      credentialId: credential.credentialId,
      verifierId: AUD,
      nonce: "nonce-alg",
      disclose: ["age_over_18"],
      now: NOW,
    });
    const token = await issuer.statusListJwt(NOW, 3600);
    const options = {
      expectedAud: AUD,
      expectedNonce: "nonce-alg",
      expectedVct: VCT,
      now: NOW,
      jwksByIssuer: { [ISS]: issuer.jwks },
      cache: {
        jwksByIssuer: { [ISS]: issuer.jwks },
        statusLists: { [STATUS_URI]: { token, fetchedAt: NOW, maxAge: 3600 } },
      },
      offline: true as const,
    };
    const verified = await verifyPresentation(presentation, options);
    assert.equal(verified.ok, true);
    assert.equal(decodeJwt(presentation.split("~")[0] ?? "").header.alg, "ML-DSA-65");
    assert.equal(decodeJwt(presentation.split("~").at(-1) ?? "").header.alg, "ML-DSA-65");
    assert.equal(decodeJwt(token).header.alg, "ML-DSA-65");
    assert.equal(decodeJwt(token).signature.length, ML_DSA_65_SIGNATURE_BYTES);

    const dummySig = bytesToBase64Url(new Uint8Array(1).fill(1));
    const issuerKey = (await generateTestIssuerKeyPair()).publicKey;
    for (const alg of ["ES256", "RS256", "none"]) {
      const forged = compactJwt({ alg, typ: "dc+sd-jwt" }, { iss: ISS, vct: VCT }, dummySig);
      await assert.rejects(
        () => verifyJwt(forged, issuerKey, { typ: "dc+sd-jwt" }),
        (error: unknown) => error instanceof WalletError && error.code === "alg_invalid",
      );
    }
  });

  it("rejects an EC cnf.jwk and does not confuse alg with a different key", async () => {
    assert.throws(
      () =>
        assertPublicJwk({
          kty: "EC",
          crv: "P-256",
          x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          y: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          alg: "ES256",
        }),
      (error: unknown) => error instanceof WalletError && error.code === "alg_invalid",
    );
    const holder = await generateHolderKeyPair();
    const other = await generateHolderKeyPair();
    const kb = await signJwt(
      { alg: "ML-DSA-65", typ: "kb+jwt" },
      { aud: AUD, nonce: "n", iat: NOW, sd_hash: "x" },
      holder.privateKey,
    );
    await assert.rejects(
      () => verifyJwt(kb, other.publicKey, { typ: "kb+jwt" }),
      (error: unknown) => error instanceof WalletError && error.code === "signature_invalid",
    );
    await verifyJwt(kb, holder.publicKey, { typ: "kb+jwt" });
  });
});

function compactJwt(header: Record<string, unknown>, payload: Record<string, unknown>, signature: string): string {
  return `${utf8ToBase64Url(JSON.stringify(header))}.${utf8ToBase64Url(JSON.stringify(payload))}.${signature}`;
}
