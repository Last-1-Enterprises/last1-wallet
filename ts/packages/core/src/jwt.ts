import { base64UrlToBytes, base64UrlToUtf8, bytesToBase64Url, utf8ToBase64Url } from "./encoding.js";
import { WalletError } from "./errors.js";
import { signEs256, verifyEs256 } from "./es256.js";

export type JwtHeader = { alg: string; typ?: string; kid?: string };

export type DecodedJwt = {
  header: JwtHeader;
  payload: Record<string, unknown>;
  signingInput: string;
  signature: Uint8Array;
};

function jsonObject(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new WalletError("malformed", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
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
  header: { alg: "ES256"; typ: string; kid?: string },
  payload: Record<string, unknown>,
  key: CryptoKey,
): Promise<string> {
  if (header.alg !== "ES256") throw new WalletError("alg_invalid", "only ES256 is implemented");
  const signingInput = `${utf8ToBase64Url(JSON.stringify(header))}.${utf8ToBase64Url(JSON.stringify(payload))}`;
  const signature = await signEs256(key, new TextEncoder().encode(signingInput));
  return `${signingInput}.${bytesToBase64Url(signature)}`;
}

export async function verifyJwt(token: string, key: CryptoKey, expected?: { typ?: string }): Promise<DecodedJwt> {
  const decoded = decodeJwt(token);
  if (decoded.header.alg !== "ES256") throw new WalletError("alg_invalid", "only ES256 is accepted");
  if (expected?.typ && decoded.header.typ !== expected.typ) {
    throw new WalletError("typ_invalid", `expected typ ${expected.typ}`);
  }
  const ok = await verifyEs256(key, new TextEncoder().encode(decoded.signingInput), decoded.signature);
  if (!ok) throw new WalletError("signature_invalid", "ES256 signature did not verify");
  return decoded;
}
