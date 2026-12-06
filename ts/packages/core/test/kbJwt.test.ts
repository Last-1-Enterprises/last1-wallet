import assert from "node:assert/strict";
import { createHash, createPublicKey, timingSafeEqual, verify, type KeyObject } from "node:crypto";
import { describe, it } from "node:test";
import { base64UrlToUtf8 } from "../src/encoding.js";
import { exportPublicJwk, generateHolderKeyPair, generateTestIssuerKeyPair } from "../src/es256.js";
import { didJwk, jwkThumbprint } from "../src/jwk.js";
import { verifyJwt } from "../src/jwt.js";
import { issueSdJwtVc } from "../src/sdjwt/issue.js";
import { presentSdJwt } from "../src/sdjwt/present.js";

const ISSUER = "https://auth.last1.id";
const AUD = "https://verifier.example";
const NONCE = "presentation-nonce-1";
const NOW = 1_763_000_000;

/**
 * KB-JWT shape Last1 ID's presentation check accepts.
 * Independent port pinned to last1.id 8c3affd3e59a7d9937df8d07edcb4ea651dec3b4.
 * The port below must keep every failure code that check returns.
 */
describe("KB-JWT presentation check", () => {
  it("uses the kb+jwt header, claim order, and sd_hash", async () => {
    const issuer = await generateTestIssuerKeyPair();
    const issuerJwk = await exportPublicJwk(issuer.publicKey);
    issuerJwk.kid = await jwkThumbprint(issuerJwk);
    const holder = await generateHolderKeyPair();
    const holderJwk = await exportPublicJwk(holder.publicKey);
    const issued = await issueSdJwtVc({
      issuerKey: issuer.privateKey,
      issuerKid: issuerJwk.kid ?? "",
      iss: ISSUER,
      vct: `${ISSUER}/vct/identity`,
      iat: NOW - 120,
      exp: NOW + 86_400,
      holderPublicJwk: holderJwk,
      holderBinding: "software",
      subject: didJwk(holderJwk),
      selectivelyDisclosable: { email_verified: true },
      status: { idx: 3, uri: `${ISSUER}/statuslists/00000000-0000-4000-8000-000000000003` },
      credentialId: "00000000-0000-4000-8000-000000000177",
    });
    assert.equal(issued.payload.holder_binding, "software");
    assert.equal(issued.compact.endsWith("~"), true);

    const presented = await presentSdJwt({
      sdJwt: issued.sdJwt,
      disclosures: issued.disclosures,
      disclose: ["email_verified"],
      holderPrivateKey: holder.privateKey,
      aud: AUD,
      nonce: NONCE,
      iat: NOW,
    });
    assert.equal(presented.sdJwtPart.endsWith("~"), true);
    assert.equal(presented.presentation.startsWith(presented.sdJwtPart), true);
    const digest = createHash("sha256").update(presented.sdJwtPart).digest("base64url");
    assert.equal(digest, presented.sdHash);

    const kb = presented.presentation.slice(presented.sdJwtPart.length);
    const [headerPart, payloadPart, signaturePart] = kb.split(".");
    assert.ok(headerPart && payloadPart && signaturePart);
    assert.equal(base64UrlToUtf8(headerPart), JSON.stringify({ alg: "ES256", typ: "kb+jwt" }));
    assert.equal(
      base64UrlToUtf8(payloadPart),
      JSON.stringify({ aud: AUD, nonce: NONCE, iat: NOW, sd_hash: digest }),
    );
    const verified = await verifyJwt(kb, holder.publicKey, { typ: "kb+jwt" });
    assert.equal(typeof verified.payload.aud, "string");
    assert.equal(verified.payload.aud, AUD);
    assert.equal(verified.payload.nonce, NONCE);
    assert.equal(verified.payload.iat, NOW);
    assert.equal(NOW - Number(verified.payload.iat) > 600, false);
    assert.equal(Number(verified.payload.iat) > NOW + 60, false);
    const left = Buffer.from(String(verified.payload.sd_hash));
    const right = Buffer.from(digest);
    assert.equal(left.length, right.length);
    assert.equal(timingSafeEqual(left, right), true);

    const stale = await presentSdJwt({
      sdJwt: issued.sdJwt,
      disclosures: issued.disclosures,
      disclose: ["email_verified"],
      holderPrivateKey: holder.privateKey,
      aud: AUD,
      nonce: NONCE,
      iat: NOW - 601,
    });
    const stalePayload = JSON.parse(base64UrlToUtf8(stale.presentation.slice(stale.sdJwtPart.length).split(".")[1] ?? ""));
    assert.equal(NOW - stalePayload.iat > 600, true);
    const edge = await presentSdJwt({
      sdJwt: issued.sdJwt,
      disclosures: issued.disclosures,
      disclose: ["email_verified"],
      holderPrivateKey: holder.privateKey,
      aud: AUD,
      nonce: NONCE,
      iat: NOW - 600,
    });
    const edgePayload = JSON.parse(base64UrlToUtf8(edge.presentation.slice(edge.sdJwtPart.length).split(".")[1] ?? ""));
    assert.equal(NOW - edgePayload.iat > 600, false);
  });

  it("passes the inlined presentation check", async () => {
    const issuer = await generateTestIssuerKeyPair();
    const issuerJwk = await exportPublicJwk(issuer.publicKey);
    const holder = await generateHolderKeyPair();
    const holderJwk = await exportPublicJwk(holder.publicKey);
    const issued = await issueSdJwtVc({
      issuerKey: issuer.privateKey,
      issuerKid: issuerJwk.kid ?? "",
      iss: ISSUER,
      vct: `${ISSUER}/vct/identity`,
      iat: NOW - 120,
      exp: NOW + 86_400,
      holderPublicJwk: holderJwk,
      holderBinding: "software",
      subject: didJwk(holderJwk),
      selectivelyDisclosable: { email_verified: true },
      status: { idx: 3, uri: `${ISSUER}/statuslists/00000000-0000-4000-8000-000000000003` },
      credentialId: "00000000-0000-4000-8000-000000000177",
    });
    const presented = await presentSdJwt({
      sdJwt: issued.sdJwt,
      disclosures: issued.disclosures,
      disclose: ["email_verified"],
      holderPrivateKey: holder.privateKey,
      aud: AUD,
      nonce: NONCE,
      iat: NOW,
    });
    const issuerKey = importPublicJwk(issuerJwk)?.key;
    assert.ok(issuerKey);
    const checked = verifySdjwtPresentation({
      presentation: presented.presentation,
      issuerKey,
      expectedAud: AUD,
      expectedNonce: NONCE,
      nowSec: NOW,
    });
    assert.equal(checked.ok, true);
    if (checked.ok) {
      assert.equal(checked.holderBinding, "software");
      assert.equal(checked.cnf.x, holderJwk.x);
      assert.equal(checked.cnf.y, holderJwk.y);
    }
    const unbound = await issueSdJwtVc({
      issuerKey: issuer.privateKey,
      issuerKid: issuerJwk.kid ?? "",
      iss: ISSUER,
      vct: `${ISSUER}/vct/identity`,
      iat: NOW - 120,
      exp: NOW + 86_400,
      holderPublicJwk: holderJwk,
      holderBinding: "software",
      includeHolderBinding: false,
      subject: didJwk(holderJwk),
      selectivelyDisclosable: { email_verified: true },
      status: { idx: 4, uri: `${ISSUER}/statuslists/00000000-0000-4000-8000-000000000003` },
      credentialId: "00000000-0000-4000-8000-000000000178",
    });
    const unboundPresentation = await presentSdJwt({
      sdJwt: unbound.sdJwt,
      disclosures: unbound.disclosures,
      disclose: ["email_verified"],
      holderPrivateKey: holder.privateKey,
      aud: AUD,
      nonce: NONCE,
      iat: NOW,
    });
    assert.deepEqual(
      verifySdjwtPresentation({
        presentation: unboundPresentation.presentation,
        issuerKey,
        expectedAud: AUD,
        expectedNonce: NONCE,
        nowSec: NOW,
      }),
      { ok: false, code: "bad_holder_binding" },
    );
    assert.deepEqual(
      verifySdjwtPresentation({
        presentation: presented.sdJwtPart,
        issuerKey,
        expectedAud: AUD,
        expectedNonce: NONCE,
        nowSec: NOW,
      }),
      { ok: false, code: "missing_kb" },
    );
  });
});

/**
 * Independent port of Last1 ID's SD-JWT presentation check.
 * Pinned to last1.id commit 8c3affd3e59a7d9937df8d07edcb4ea651dec3b4,
 * the revision that last set these presentation-check bytes.
 * Helpers are inlined here; they are not copies of Last1 ID source.
 */
type PresentationCode =
  | "malformed"
  | "bad_issuer"
  | "missing_cnf"
  | "selective_cnf"
  | "missing_kb"
  | "bad_kb"
  | "sd_hash_mismatch"
  | "bad_holder_binding";

type PresentationResult =
  | { ok: true; holderBinding: "hardware" | "software"; cnf: { kty: "EC"; crv: "P-256"; x: string; y: string } }
  | { ok: false; code: PresentationCode };

const KB_FUTURE_SKEW_SECONDS = 60;
const KB_MAX_AGE_SECONDS = 600;
const P256_P = BigInt("0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
const P256_B = BigInt("0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");

function verifySdjwtPresentation(input: {
  presentation: string;
  issuerKey: KeyObject;
  expectedAud: string;
  expectedNonce: string;
  nowSec: number;
}): PresentationResult {
  if (input.presentation.includes(" ") || input.presentation.includes("\n")) return { ok: false, code: "malformed" };
  const parts = input.presentation.split("~");
  if (parts.length < 2 || parts[0].split(".").length !== 3) return { ok: false, code: "malformed" };
  const kbJwt = parts[parts.length - 1] ?? "";
  if (kbJwt.split(".").length !== 3) return { ok: false, code: "missing_kb" };
  const disclosures = parts.slice(1, -1);
  if (disclosures.some((part) => part.length === 0 || part.includes("."))) return { ok: false, code: "malformed" };
  if (disclosures.some((disclosure) => decodeDisclosure(disclosure)?.[1] === "cnf")) return { ok: false, code: "selective_cnf" };
  const issuerJwt = verifyEs256Jwt(parts[0], input.issuerKey, "dc+sd-jwt");
  if (!issuerJwt) return { ok: false, code: "bad_issuer" };
  const cnf = cnfJwk(issuerJwt.payload.cnf);
  if (!cnf) return { ok: false, code: "missing_cnf" };
  const holderBinding = issuerJwt.payload.holder_binding;
  if (holderBinding !== "hardware" && holderBinding !== "software") return { ok: false, code: "bad_holder_binding" };
  const holder = importPublicJwk(cnf);
  if (!holder) return { ok: false, code: "missing_cnf" };
  const kb = verifyEs256Jwt(kbJwt, holder.key, "kb+jwt");
  if (!kb) return { ok: false, code: "bad_kb" };
  if (typeof kb.payload.aud !== "string" || kb.payload.aud !== input.expectedAud) return { ok: false, code: "bad_kb" };
  if (typeof kb.payload.nonce !== "string" || kb.payload.nonce !== input.expectedNonce) return { ok: false, code: "bad_kb" };
  const iat = kb.payload.iat;
  if (typeof iat !== "number" || !Number.isFinite(iat)) return { ok: false, code: "bad_kb" };
  if (iat > input.nowSec + KB_FUTURE_SKEW_SECONDS) return { ok: false, code: "bad_kb" };
  if (input.nowSec - iat > KB_MAX_AGE_SECONDS) return { ok: false, code: "bad_kb" };
  const expectedHash = createHash("sha256").update(compactSdJwt(parts[0], disclosures)).digest("base64url");
  if (typeof kb.payload.sd_hash !== "string" || !sameString(kb.payload.sd_hash, expectedHash)) {
    return { ok: false, code: "sd_hash_mismatch" };
  }
  return { ok: true, holderBinding, cnf: holder.jwk };
}

function compactSdJwt(issuerJwt: string, disclosures: readonly string[]): string {
  return [issuerJwt, ...disclosures, ""].join("~");
}

function decodeDisclosure(disclosure: string): unknown[] | null {
  try {
    const parsed = JSON.parse(Buffer.from(disclosure, "base64url").toString("utf8")) as unknown;
    return Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function cnfJwk(cnf: unknown): { kty: "EC"; crv: "P-256"; x: string; y: string } | null {
  if (!cnf || typeof cnf !== "object" || Array.isArray(cnf)) return null;
  return importPublicJwk((cnf as { jwk?: unknown }).jwk)?.jwk ?? null;
}

function importPublicJwk(value: unknown): { key: KeyObject; jwk: { kty: "EC"; crv: "P-256"; x: string; y: string } } | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const jwk = value as Record<string, unknown>;
  if (["d", "p", "q", "dp", "dq", "qi", "k", "priv"].some((member) => member in jwk)) return null;
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") return null;
  const x = Buffer.from(jwk.x, "base64url");
  const y = Buffer.from(jwk.y, "base64url");
  if (!p256PointOnCurve(x, y)) return null;
  try {
    return {
      key: createPublicKey({ key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, format: "jwk" }),
      jwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
    };
  } catch {
    return null;
  }
}

function p256PointOnCurve(x: Buffer, y: Buffer): boolean {
  if (x.length !== 32 || y.length !== 32) return false;
  const xN = BigInt(`0x${x.toString("hex")}`);
  const yN = BigInt(`0x${y.toString("hex")}`);
  if (xN >= P256_P || yN >= P256_P) return false;
  const mod = (value: bigint) => {
    const remainder = value % P256_P;
    return remainder >= 0n ? remainder : remainder + P256_P;
  };
  const y2 = mod(yN * yN);
  const rhs = mod(mod(mod(xN * xN) * xN) + mod(-3n * xN) + P256_B);
  return y2 === rhs;
}

function verifyEs256Jwt(token: string, publicKey: KeyObject, expectedTyp: string): { payload: Record<string, unknown> } | null {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) return null;
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as Record<string, unknown>;
    payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (header.alg !== "ES256" || header.typ !== expectedTyp) return null;
  const signature = Buffer.from(parts[2], "base64url");
  if (signature.length !== 64) return null;
  const ok = verify("sha256", Buffer.from(`${parts[0]}.${parts[1]}`), { key: publicKey, dsaEncoding: "ieee-p1363" }, signature);
  return ok ? { payload } : null;
}

function sameString(left: string, right: string): boolean {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}
