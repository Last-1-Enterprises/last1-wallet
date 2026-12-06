import { base64UrlToBytes, sha256Base64Url, utf8ToBase64Url } from "./encoding.js";
import { WalletError } from "./errors.js";
import { AKP_KTY, ML_DSA_65_ALG, ML_DSA_65_PUBLIC_KEY_BYTES } from "./mldsa.js";
import type { PrivateJwk, PublicJwk } from "./types.js";

export function canonicalPublicJwk(jwk: { kty?: string; alg?: string; pub: string; kid?: string }): PublicJwk {
  const out: PublicJwk = { kty: AKP_KTY, alg: ML_DSA_65_ALG, pub: jwk.pub };
  if (jwk.kid) out.kid = jwk.kid;
  return out;
}

export function assertPublicJwk(value: unknown): PublicJwk {
  if (!value || typeof value !== "object") {
    throw new WalletError("malformed", "JWK must be an object");
  }
  const jwk = value as Record<string, unknown>;
  if ("d" in jwk || "priv" in jwk || "p" in jwk || "q" in jwk || "n" in jwk || "k" in jwk) {
    throw new WalletError("export_forbidden", "private key material is not a public JWK");
  }
  if (jwk.kty !== AKP_KTY || jwk.alg !== ML_DSA_65_ALG || typeof jwk.pub !== "string") {
    throw new WalletError("alg_invalid", "only ML-DSA-65 AKP public JWKs are accepted");
  }
  let pub: Uint8Array;
  try {
    pub = base64UrlToBytes(jwk.pub);
  } catch {
    throw new WalletError("alg_invalid", "AKP pub must be base64url");
  }
  if (pub.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new WalletError("alg_invalid", `ML-DSA-65 public keys are ${ML_DSA_65_PUBLIC_KEY_BYTES} bytes`);
  }
  return canonicalPublicJwk({
    pub: jwk.pub,
    kid: typeof jwk.kid === "string" ? jwk.kid : undefined,
  });
}

/**
 * did:jwk form used as the per-verifier holder identifier.
 * Member order is fixed: kty, alg, pub. No private members, no whitespace.
 * The community did:jwk draft does not pin JSON member order; this profile does.
 */
export function didJwk(jwk: PublicJwk): string {
  const canonical = canonicalPublicJwk(jwk);
  const json = JSON.stringify({
    kty: canonical.kty,
    alg: canonical.alg,
    pub: canonical.pub,
  });
  return `did:jwk:${utf8ToBase64Url(json)}`;
}

/** RFC 7638 AKP thumbprint from RFC 9964. Lexicographic members: alg, kty, pub. */
export async function jwkThumbprint(jwk: PublicJwk): Promise<string> {
  const json = JSON.stringify({ alg: ML_DSA_65_ALG, kty: AKP_KTY, pub: jwk.pub });
  return sha256Base64Url(json);
}

export function isPrivateJwk(value: unknown): value is PrivateJwk {
  if (!value || typeof value !== "object") return false;
  const jwk = value as Record<string, unknown>;
  return jwk.kty === AKP_KTY && jwk.alg === ML_DSA_65_ALG && typeof jwk.priv === "string" && typeof jwk.pub === "string";
}

export function collectPrivateJwks(value: unknown, out: PrivateJwk[] = []): PrivateJwk[] {
  if (Array.isArray(value)) {
    for (const entry of value) collectPrivateJwks(entry, out);
    return out;
  }
  if (!value || typeof value !== "object") return out;
  if (isPrivateJwk(value)) out.push(value);
  for (const entry of Object.values(value as Record<string, unknown>)) collectPrivateJwks(entry, out);
  return out;
}

export function samePublicJwk(left: PublicJwk, right: PublicJwk): boolean {
  return left.kty === right.kty && left.alg === right.alg && left.pub === right.pub;
}
