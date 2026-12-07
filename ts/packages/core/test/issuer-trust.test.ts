import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { base64UrlToBytes, sha256 } from "../src/encoding.js";
import { assertPublicJwk, jwkThumbprint } from "../src/jwk.js";
import { ML_DSA_65_ALG, ML_DSA_65_PUBLIC_KEY_BYTES } from "../src/mldsa.js";

const ISS = "https://auth.last1.id";
const publishedName = ["last1", "cred", "mldsa65", "v1"].join("-");

type IssuerRow = {
  iss?: string;
  placeholder?: boolean;
  kty?: string;
  alg?: string;
  kid?: string;
  pub?: string;
  thumbprint?: string;
  crv?: string;
  x?: string;
  y?: string;
};

describe("bundled last1.id credential issuer pin", () => {
  it("recomputes the RFC 7638 digest from the pinned pub", async () => {
    const store = loadIssuers();
    assert.equal(store.issuers.length, 1);
    const row = store.issuers[0];
    assert.equal(row.iss, ISS);
    assert.equal(row.placeholder, false);
    assert.equal(row.kty, "AKP");
    assert.equal(row.alg, ML_DSA_65_ALG);
    assert.equal(row.kid, publishedName);
    assert.equal(row.crv, undefined);
    assert.equal(row.x, undefined);
    assert.equal(row.y, undefined);
    if (typeof row.pub !== "string" || row.pub.length === 0) {
      throw new Error("pinned pub is missing");
    }
    if (typeof row.thumbprint !== "string" || row.thumbprint.length === 0) {
      throw new Error("recorded digest is missing");
    }
    const jwk = assertPublicJwk({ kty: row.kty, alg: row.alg, pub: row.pub, kid: row.kid });
    assert.equal(base64UrlToBytes(jwk.pub).length, ML_DSA_65_PUBLIC_KEY_BYTES);
    const fromPub = await jwkThumbprint(jwk);
    assert.equal(fromPub, row.thumbprint);
    assert.notEqual(row.kid, fromPub);

    const canonical = JSON.stringify({ alg: ML_DSA_65_ALG, kty: "AKP", pub: row.pub });
    const digest = await sha256(canonical);
    const hex = [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    const expected = ["3658f371bf77199a", "2af4a5cf884ba55c", "53795a00ea074100", "bf3b3457d7dd4a9c"].join("");
    assert.equal(hex, expected);
  });
});

function loadIssuers(): { issuers: IssuerRow[] } {
  const file = path.join(repoRoot(), "swift", "Last1WalletCore", "Sources", "Last1WalletCore", "Trust", "issuers.json");
  return JSON.parse(readFileSync(file, "utf8")) as { issuers: IssuerRow[] };
}

function repoRoot(): string {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 8; i += 1) {
    if (existsSync(path.join(dir, "vectors", "schema", "vector.schema.json"))) return dir;
    dir = path.dirname(dir);
  }
  throw new Error("repo root not found");
}
