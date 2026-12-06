import { WalletError } from "../errors.js";
import { decodeDisclosure, digestDisclosure, isEllipsis, isRecord } from "./disclosure.js";

/**
 * RFC 9901 §7.1 steps 3 through 5. Signature checking is separate.
 * Digests with no matching disclosure are decoys or undisclosed claims and are removed.
 * A disclosure that is not referenced, directly or through another disclosure, is rejected.
 */
export async function reconstructClaims(payload: unknown, disclosures: readonly string[]): Promise<Record<string, unknown>> {
  if (!isRecord(payload)) throw new WalletError("malformed", "SD-JWT payload must be an object");
  const byDigest = new Map<string, unknown[]>();
  for (const disclosure of disclosures) {
    const digest = await digestDisclosure(disclosure);
    if (byDigest.has(digest)) throw new WalletError("disclosure_mismatch", "duplicate disclosure");
    byDigest.set(digest, decodeDisclosure(disclosure));
  }

  const seen: string[] = [];
  walkDigests(payload, seen);
  for (const decoded of byDigest.values()) walkDigests(decoded[decoded.length - 1], seen);
  const unique = new Set(seen);
  if (unique.size !== seen.length) throw new WalletError("disclosure_mismatch", "digest value is repeated");

  const used = new Set<string>();
  const processed = processNode(structuredClone(payload), byDigest, used);
  if (!isRecord(processed)) throw new WalletError("malformed", "processed payload must be an object");
  if (used.size !== byDigest.size) {
    throw new WalletError("disclosure_mismatch", "a disclosure was not referenced by any digest");
  }
  delete processed._sd_alg;
  return processed;
}

function walkDigests(node: unknown, found: string[]): void {
  if (Array.isArray(node)) {
    for (const entry of node) {
      if (isEllipsis(entry)) found.push(entry["..."]);
      else walkDigests(entry, found);
    }
    return;
  }
  if (!isRecord(node)) return;
  if (Array.isArray(node._sd)) {
    for (const digest of node._sd) {
      if (typeof digest !== "string") throw new WalletError("malformed", "_sd entries must be strings");
      found.push(digest);
    }
  }
  for (const [key, value] of Object.entries(node)) {
    if (key === "_sd") continue;
    walkDigests(value, found);
  }
}

function processNode(node: unknown, byDigest: Map<string, unknown[]>, used: Set<string>): unknown {
  if (Array.isArray(node)) {
    const out: unknown[] = [];
    for (const entry of node) {
      if (isEllipsis(entry)) {
        const decoded = takeDisclosure(entry["..."], byDigest, used, 2);
        if (!decoded) continue;
        out.push(processNode(decoded[1], byDigest, used));
      } else {
        out.push(processNode(entry, byDigest, used));
      }
    }
    return out;
  }
  if (!isRecord(node)) return node;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(node)) {
    if (key === "_sd" || key === "_sd_alg") continue;
    out[key] = processNode(value, byDigest, used);
  }
  if (Array.isArray(node._sd)) {
    for (const digest of node._sd) {
      if (typeof digest !== "string") throw new WalletError("malformed", "_sd entries must be strings");
      const decoded = takeDisclosure(digest, byDigest, used, 3);
      if (!decoded) continue;
      const name = decoded[1];
      if (typeof name !== "string" || name === "_sd" || name === "...") {
        throw new WalletError("disclosure_mismatch", "disclosure claim name is reserved");
      }
      if (typeof decoded[0] !== "string") throw new WalletError("malformed", "disclosure salt must be a string");
      if (Object.prototype.hasOwnProperty.call(out, name)) {
        throw new WalletError("disclosure_mismatch", "disclosure collides with an existing claim");
      }
      out[name] = processNode(decoded[2], byDigest, used);
    }
  }
  return out;
}

function takeDisclosure(
  digest: string,
  byDigest: Map<string, unknown[]>,
  used: Set<string>,
  expectedLength: number,
): unknown[] | undefined {
  const decoded = byDigest.get(digest);
  if (!decoded) return undefined;
  if (decoded.length !== expectedLength) {
    throw new WalletError("disclosure_mismatch", "disclosure has the wrong number of elements");
  }
  used.add(digest);
  return decoded;
}
