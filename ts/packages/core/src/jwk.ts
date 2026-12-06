import { sha256Base64Url, utf8ToBase64Url } from "./encoding.js";
import { WalletError } from "./errors.js";
import type { PrivateJwk, PublicJwk } from "./types.js";

export function canonicalPublicJwk(jwk: { x: string; y: string; kid?: string }): PublicJwk {
  const out: PublicJwk = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  if (jwk.kid) out.kid = jwk.kid;
  return out;
}

export function assertPublicJwk(value: unknown): PublicJwk {
  if (!value || typeof value !== "object") {
    throw new WalletError("malformed", "JWK must be an object");
  }
  const jwk = value as Record<string, unknown>;
  if ("d" in jwk) {
    throw new WalletError("export_forbidden", "private key material is not a public JWK");
  }
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new WalletError("alg_invalid", "only P-256 public JWKs are accepted");
  }
  return canonicalPublicJwk({
    x: jwk.x,
    y: jwk.y,
    kid: typeof jwk.kid === "string" ? jwk.kid : undefined,
  });
}

export function publicJwkFromWebCrypto(exported: JsonWebKey): PublicJwk {
  return assertPublicJwk(exported);
}

/**
 * did:jwk form used as the per-verifier holder identifier.
 * Member order is fixed: kty, crv, x, y. No private members, no whitespace.
 * The community did:jwk draft does not pin JSON member order; this profile does.
 */
export function didJwk(jwk: PublicJwk): string {
  const canonical = canonicalPublicJwk(jwk);
  const json = JSON.stringify({
    kty: canonical.kty,
    crv: canonical.crv,
    x: canonical.x,
    y: canonical.y,
  });
  return `did:jwk:${utf8ToBase64Url(json)}`;
}

/** RFC 7638 EC thumbprint. Lexicographic members: crv, kty, x, y. */
export async function jwkThumbprint(jwk: PublicJwk): Promise<string> {
  const json = JSON.stringify({ crv: "P-256", kty: "EC", x: jwk.x, y: jwk.y });
  return sha256Base64Url(json);
}

export function isPrivateJwk(value: unknown): value is PrivateJwk {
  if (!value || typeof value !== "object") return false;
  const jwk = value as Record<string, unknown>;
  return jwk.kty === "EC" && jwk.crv === "P-256" && typeof jwk.d === "string" && typeof jwk.x === "string" && typeof jwk.y === "string";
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
