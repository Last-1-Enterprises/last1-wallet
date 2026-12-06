import { toArrayBuffer } from "./encoding.js";
import { WalletError } from "./errors.js";
import { canonicalPublicJwk, publicJwkFromWebCrypto } from "./jwk.js";
import type { PrivateJwk, PublicJwk } from "./types.js";

const ECDSA = { name: "ECDSA", namedCurve: "P-256" } as const;
const SIGN = { name: "ECDSA", hash: "SHA-256" } as const;

export async function generateHolderKeyPair(): Promise<CryptoKeyPair> {
  const pair = await crypto.subtle.generateKey(ECDSA, false, ["sign", "verify"]);
  if (pair.privateKey.extractable !== false) {
    throw new WalletError("export_forbidden", "holder private key must be non-extractable");
  }
  return pair;
}

/** Test-issuer key. Extractable so the fixture dump can prove the server key is not the holder key. */
export async function generateTestIssuerKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(ECDSA, true, ["sign", "verify"]);
}

export async function exportPublicJwk(key: CryptoKey, kid?: string): Promise<PublicJwk> {
  const exported = await crypto.subtle.exportKey("jwk", key);
  const jwk = publicJwkFromWebCrypto(exported);
  return canonicalPublicJwk({ ...jwk, kid });
}

export async function importPublicJwk(jwk: PublicJwk): Promise<CryptoKey> {
  if ("d" in jwk) throw new WalletError("export_forbidden", "refusing to import a holder private key as a verifier key");
  return crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, alg: "ES256", ext: true, key_ops: ["verify"] },
    ECDSA,
    true,
    ["verify"],
  );
}

export async function importPrivateJwk(jwk: PrivateJwk): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d, alg: "ES256", ext: true, key_ops: ["sign"] },
    ECDSA,
    true,
    ["sign"],
  );
}

export async function exportPrivateJwk(key: CryptoKey, kid?: string): Promise<PrivateJwk> {
  if (!key.extractable) throw new WalletError("export_forbidden", "private key is not extractable");
  const exported = await crypto.subtle.exportKey("jwk", key);
  if (!exported.d || !exported.x || !exported.y) {
    throw new WalletError("export_forbidden", "JWK export did not include private key material");
  }
  const out: PrivateJwk = { kty: "EC", crv: "P-256", x: exported.x, y: exported.y, d: exported.d };
  if (kid) out.kid = kid;
  return out;
}

export async function signEs256(key: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  const signature = new Uint8Array(await crypto.subtle.sign(SIGN, key, toArrayBuffer(data)));
  if (signature.length !== 64) {
    throw new WalletError("alg_invalid", "ES256 signature must be 64 bytes");
  }
  return signature;
}

export async function verifyEs256(key: CryptoKey, data: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (signature.length !== 64) return false;
  return crypto.subtle.verify(SIGN, key, toArrayBuffer(signature), toArrayBuffer(data));
}
