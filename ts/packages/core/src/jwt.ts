import { base64UrlToBytes, base64UrlToUtf8, bytesToBase64Url, utf8ToBase64Url } from "./encoding.js";
import { WalletError } from "./errors.js";
import {
  ML_DSA_65_ALG,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  signMlDsa65,
  verifyMlDsa65,
  type Mldsa65Key,
} from "./mldsa.js";

export type JwtHeader = { alg: string; typ?: string; kid?: string };

export type DecodedJwt = {
  header: JwtHeader;
  payload: Record<string, unknown>;
  signingInput: string;
  signature: Uint8Array;
};

/** RFC 9964 (formerly draft-ietf-cose-dilithium-11). Credential JOSE accepts only ML-DSA-65. */
const ALLOWED_ALGS: Set<string> = new Set([ML_DSA_65_ALG]);

function jsonObject(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new WalletError("malformed", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

export function requireAllowedAlg(alg: string): void {
  if (alg === "none") throw new WalletError("alg_invalid", "alg none is rejected");
  if (!ALLOWED_ALGS.has(alg)) throw new WalletError("alg_invalid", "only ML-DSA-65 is accepted");
}

export function decodeJwt(token: string): DecodedJwt {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
    throw new WalletError("malformed", "JWT must have three non-empty segments");
  }
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  let signature: Uint8Array;
  try {
    header = jsonObject(JSON.parse(base64UrlToUtf8(parts[0])), "JWT header");
    payload = jsonObject(JSON.parse(base64UrlToUtf8(parts[1])), "JWT payload");
    signature = base64UrlToBytes(parts[2]);
  } catch (error) {
    if (error instanceof WalletError) throw error;
    throw new WalletError("malformed", "JWT segments are not base64url JSON");
  }
  if (typeof header.alg !== "string" || header.alg.length === 0) {
    throw new WalletError("alg_invalid", "JWT alg is missing");
  }
  if (header.alg === "none") throw new WalletError("alg_invalid", "alg none is rejected");
  return {
    header: header as JwtHeader,
    payload,
    signingInput: `${parts[0]}.${parts[1]}`,
    signature,
  };
}

export async function signJwt(
  header: { alg: "ML-DSA-65"; typ: string; kid?: string; jwk?: unknown },
  payload: Record<string, unknown>,
  key: Mldsa65Key,
): Promise<string> {
  if (header.alg !== ML_DSA_65_ALG) throw new WalletError("alg_invalid", "only ML-DSA-65 is implemented");
  const signingInput = `${utf8ToBase64Url(JSON.stringify(header))}.${utf8ToBase64Url(JSON.stringify(payload))}`;
  const signature = signMlDsa65(key, new TextEncoder().encode(signingInput));
  return `${signingInput}.${bytesToBase64Url(signature)}`;
}

export async function verifyJwt(token: string, publicKey: Uint8Array, expected?: { typ?: string }): Promise<DecodedJwt> {
  const decoded = decodeJwt(token);
  requireAllowedAlg(decoded.header.alg);
  if (expected?.typ && decoded.header.typ !== expected.typ) {
    throw new WalletError("typ_invalid", `expected typ ${expected.typ}`);
  }
  if (decoded.signature.length !== ML_DSA_65_SIGNATURE_BYTES) {
    throw new WalletError("signature_invalid", `ML-DSA-65 signatures are ${ML_DSA_65_SIGNATURE_BYTES} bytes`);
  }
  if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new WalletError("alg_invalid", `ML-DSA-65 public keys are ${ML_DSA_65_PUBLIC_KEY_BYTES} bytes`);
  }
  const ok = verifyMlDsa65(publicKey, new TextEncoder().encode(decoded.signingInput), decoded.signature);
  if (!ok) throw new WalletError("signature_invalid", "ML-DSA-65 signature did not verify");
  return decoded;
}
