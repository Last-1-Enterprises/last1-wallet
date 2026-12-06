import { base64UrlToUtf8, bytesToBase64Url, sha256Base64Url } from "../encoding.js";
import { WalletError } from "../errors.js";
import { randomBytes } from "../encoding.js";
import type { DisclosureRecord } from "../types.js";

/** RFC 9901 §4.2.3: hash the US-ASCII disclosure string, then base64url the digest. */
export async function digestDisclosure(disclosure: string): Promise<string> {
  return sha256Base64Url(disclosure);
}

export function decodeDisclosure(disclosure: string): unknown[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(base64UrlToUtf8(disclosure));
  } catch {
    throw new WalletError("malformed", "disclosure is not base64url JSON");
  }
  if (!Array.isArray(parsed)) throw new WalletError("malformed", "disclosure must be a JSON array");
  return parsed;
}

export function randomSalt(): string {
  return bytesToBase64Url(randomBytes(16));
}

export async function createObjectDisclosure(name: string, value: unknown, salt = randomSalt()): Promise<DisclosureRecord> {
  if (name === "_sd" || name === "...") throw new WalletError("malformed", "claim name is reserved");
  const disclosure = bytesToBase64Url(new TextEncoder().encode(JSON.stringify([salt, name, value])));
  const digest = await digestDisclosure(disclosure);
  return { name, salt, disclosure, digest };
}

/** RFC 9901 §4.3.1. Always ends with '~'. */
export function sdHashInput(issuerJwt: string, disclosures: readonly string[]): string {
  return [...[issuerJwt], ...disclosures, ""].join("~");
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

export function isEllipsis(value: unknown): value is { "...": string } {
  if (!isRecord(value)) return false;
  const keys = Object.keys(value);
  return keys.length === 1 && keys[0] === "..." && typeof value["..."] === "string";
}
