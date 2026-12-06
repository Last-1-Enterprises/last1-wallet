import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { randomBytes as nobleRandomBytes } from "@noble/post-quantum/utils.js";
import { base64UrlToBytes, bytesToBase64Url } from "./encoding.js";
import { WalletError } from "./errors.js";
import type { PrivateJwk, PublicJwk } from "./types.js";

/**
 * RFC 9964 (formerly draft-ietf-cose-dilithium-11) ML-DSA for JOSE/COSE.
 * Compact JWS `alg` is `ML-DSA-65`. JWK `kty` is `AKP`. `pub` is the 1952-byte
 * public key, `priv` is the 32-byte seed, both base64url. Signatures are 3309
 * bytes. `ctx` MUST be the empty string.
 */
export const ML_DSA_65_ALG = "ML-DSA-65" as const;
export const AKP_KTY = "AKP" as const;
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;
export const ML_DSA_65_SEED_BYTES = 32;

export type Mldsa65Key = {
  seed: Uint8Array;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
};

export type Mldsa65KeyPair = {
  publicKey: Uint8Array;
  privateKey: Mldsa65Key;
};

function generateKeyPair(): Mldsa65KeyPair {
  const seed = nobleRandomBytes(ML_DSA_65_SEED_BYTES);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  requirePublicKeySize(publicKey);
  return { publicKey, privateKey: { seed, publicKey, secretKey } };
}

/** Browser and Node holder key. The seed is software material and is extractable. */
export async function generateHolderKeyPair(): Promise<Mldsa65KeyPair> {
  return generateKeyPair();
}

/** Test-issuer key. Extractable so the fixture dump can prove the server key is not the holder key. */
export async function generateTestIssuerKeyPair(): Promise<Mldsa65KeyPair> {
  return generateKeyPair();
}

export function exportPublicJwk(key: Mldsa65Key | Uint8Array, kid?: string): PublicJwk {
  const publicKey = key instanceof Uint8Array ? key : key.publicKey;
  requirePublicKeySize(publicKey);
  const out: PublicJwk = { kty: AKP_KTY, alg: ML_DSA_65_ALG, pub: bytesToBase64Url(publicKey) };
  if (kid) out.kid = kid;
  return out;
}

export function importPublicJwk(jwk: PublicJwk): Uint8Array {
  if ("priv" in jwk || "d" in jwk) {
    throw new WalletError("export_forbidden", "refusing to import a holder private key as a verifier key");
  }
  return publicKeyBytes(jwk);
}

export function importPrivateJwk(jwk: PrivateJwk): Mldsa65Key {
  if (jwk.kty !== AKP_KTY || jwk.alg !== ML_DSA_65_ALG || typeof jwk.priv !== "string" || typeof jwk.pub !== "string") {
    throw new WalletError("alg_invalid", "only ML-DSA-65 AKP private JWKs are accepted");
  }
  let seed: Uint8Array;
  let expected: Uint8Array;
  try {
    seed = base64UrlToBytes(jwk.priv);
    expected = base64UrlToBytes(jwk.pub);
  } catch {
    throw new WalletError("alg_invalid", "AKP key members must be base64url");
  }
  if (seed.length !== ML_DSA_65_SEED_BYTES) {
    throw new WalletError("malformed", "ML-DSA-65 priv must be a 32-byte seed");
  }
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  requirePublicKeySize(publicKey);
  if (expected.length !== ML_DSA_65_PUBLIC_KEY_BYTES || !equalBytes(publicKey, expected)) {
    throw new WalletError("alg_invalid", "AKP pub does not match the seed");
  }
  return { seed, publicKey, secretKey };
}

export function exportPrivateJwk(key: Mldsa65Key, kid?: string): PrivateJwk {
  const out: PrivateJwk = {
    kty: AKP_KTY,
    alg: ML_DSA_65_ALG,
    pub: bytesToBase64Url(key.publicKey),
    priv: bytesToBase64Url(key.seed),
  };
  if (kid) out.kid = kid;
  return out;
}

export function signMlDsa65(key: Mldsa65Key, data: Uint8Array): Uint8Array {
  const signature = ml_dsa65.sign(data, key.secretKey);
  if (signature.length !== ML_DSA_65_SIGNATURE_BYTES) {
    throw new WalletError("alg_invalid", `ML-DSA-65 signatures are ${ML_DSA_65_SIGNATURE_BYTES} bytes`);
  }
  return signature;
}

export function verifyMlDsa65(publicKey: Uint8Array, data: Uint8Array, signature: Uint8Array): boolean {
  if (signature.length !== ML_DSA_65_SIGNATURE_BYTES) return false;
  if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_BYTES) return false;
  try {
    return ml_dsa65.verify(signature, data, publicKey);
  } catch {
    return false;
  }
}

export function keyFromSeed(seed: Uint8Array): Mldsa65Key {
  if (seed.length !== ML_DSA_65_SEED_BYTES) {
    throw new WalletError("malformed", "ML-DSA-65 priv must be a 32-byte seed");
  }
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  requirePublicKeySize(publicKey);
  return { seed, publicKey, secretKey };
}

function publicKeyBytes(jwk: PublicJwk): Uint8Array {
  if (jwk.kty !== AKP_KTY || jwk.alg !== ML_DSA_65_ALG || typeof jwk.pub !== "string") {
    throw new WalletError("alg_invalid", "only ML-DSA-65 AKP public JWKs are accepted");
  }
  let pub: Uint8Array;
  try {
    pub = base64UrlToBytes(jwk.pub);
  } catch {
    throw new WalletError("alg_invalid", "AKP pub must be base64url");
  }
  requirePublicKeySize(pub);
  return pub;
}

function requirePublicKeySize(publicKey: Uint8Array): void {
  if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new WalletError("alg_invalid", `ML-DSA-65 public keys are ${ML_DSA_65_PUBLIC_KEY_BYTES} bytes`);
  }
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) diff |= left[i]! ^ right[i]!;
  return diff === 0;
}
