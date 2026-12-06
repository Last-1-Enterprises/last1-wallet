import { base64UrlToBytes, bytesToBase64Url } from "../encoding.js";
import { WalletError } from "../errors.js";
import { MAX_INFLATED_BYTES, deflateZlib, inflateZlib } from "../zlib.js";

export type StatusValue = 0 | 1;

/** draft-ietf-oauth-status-list-21 §4.1. bits = 1, packed from the least significant bit. */
export function packStatusBits(values: readonly number[]): Uint8Array {
  if (values.length === 0) return new Uint8Array([0]);
  const out = new Uint8Array(Math.ceil(values.length / 8));
  for (let index = 0; index < values.length; index += 1) {
    const value = values[index];
    if (value !== 0 && value !== 1) throw new WalletError("status_invalid", "1-bit status must be 0 or 1");
    if (value === 1) out[Math.floor(index / 8)] |= 1 << (index % 8);
  }
  return out;
}

export function readPackedBit(bytes: Uint8Array, index: number): StatusValue {
  if (!Number.isInteger(index) || index < 0) throw new WalletError("status_invalid", "status index is invalid");
  const byteIndex = Math.floor(index / 8);
  if (byteIndex >= bytes.length) throw new WalletError("status_invalid", "status index is outside the list");
  return ((bytes[byteIndex] >> (index % 8)) & 1) === 1 ? 1 : 0;
}

export async function encodeStatusList(values: readonly number[]): Promise<string> {
  return bytesToBase64Url(await deflateZlib(packStatusBits(values)));
}

export async function statusAt(lst: string, index: number): Promise<StatusValue> {
  let compressed: Uint8Array;
  try {
    compressed = base64UrlToBytes(lst);
  } catch {
    throw new WalletError("malformed", "status list lst is not base64url");
  }
  return readPackedBit(await inflateZlib(compressed, MAX_INFLATED_BYTES), index);
}

/**
 * A cached list is stale when it is older than its max-age.
 * Equality with max-age is still fresh. draft-ietf-oauth-status-list-21 uses the `ttl`
 * claim for this duration and says it takes priority over HTTP Cache-Control.
 */
export function isStatusStale(fetchedAt: number, maxAge: number, now: number): boolean {
  if (!Number.isFinite(fetchedAt) || !Number.isFinite(maxAge) || maxAge < 0) {
    throw new WalletError("malformed", "status cache freshness is invalid");
  }
  return now - fetchedAt > maxAge;
}
