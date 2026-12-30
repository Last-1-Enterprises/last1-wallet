import { sha256 } from "../encoding.js";
import { WalletError } from "../errors.js";
import { ROOM_WORDS } from "./wordList.js";

/**
 * The exact bytes the phone signs for each room action: the record's name and
 * every value in this order, each with its length in front (four bytes,
 * big-endian). Times are whole Unix seconds as decimal digits.
 * Swift twin: RoomRecord.swift.
 */
export type RoomValueType = "service" | "id" | "text" | "digest" | "number";

const signed = { signed_at: "number", expires_at: "number" } as const;
const about = { service: "service", room: "id" } as const;
const assistant = (side: string) => ({
  [`${side}_client`]: "text",
  [`${side}_return_address`]: "text",
  [`${side}_words_matched_at`]: "number",
}) as const;

export const ROOM_RECORDS: Readonly<Record<string, Readonly<Record<string, RoomValueType>>>> = {
  "last1-room-approval-v1": {
    ...about, proposal: "id", recipient: "id", commitment: "digest", decision: "text", rulebook: "digest", ...signed,
  },
  "last1-room-open-v1": {
    ...about, guest_name: "text", guest_email: "text", purpose: "text", length_seconds: "number", see_first: "text",
    rulebook: "digest", ...signed,
  },
  "last1-room-extend-v1": { ...about, request: "id", ends_at: "number", ...signed },
  "last1-room-continue-v1": { ...about, request: "id", delivered: "number", ...signed },
  "last1-room-confirm-handshake-v1": { ...about, request: "id", handshake: "digest", ...signed },
  "last1-room-guest-email-v1": { ...about, request: "id", guest_email: "text", ...signed },
  "last1-room-see-first-off-v1": { ...about, request: "id", ...signed },
  // Signed with the reading key.
  "last1-room-request-v1": { service: "service", method: "text", path: "text", body: "digest", request: "id", ...signed },
  // Not signed itself. The confirmation signs its SHA-256.
  "last1-room-handshake-v1": {
    room: "id", approval_fingerprint: "digest", guest: "id", guest_name: "text", guest_email: "text", email_verified_at: "number",
    ...assistant("your"), ...assistant("guest"),
  },
};

export type RoomValue = string | number | Uint8Array;

/** Refuses a record with a missing, extra or wrongly shaped value. */
export function encodeRoomRecord(name: string, values: Readonly<Record<string, RoomValue>>): Uint8Array {
  const fields = Object.hasOwn(ROOM_RECORDS, name) ? ROOM_RECORDS[name] : undefined;
  if (!fields) throw new WalletError("malformed", "that record does not exist");
  const names = Object.keys(fields);
  if (Object.keys(values).length !== names.length) throw new WalletError("malformed", "the record has other fields");
  const parts = [new TextEncoder().encode(name), ...names.map((field) => encodeValue(fields[field]!, values[field], field))];
  const out = new Uint8Array(parts.reduce((total, part) => total + 4 + part.length, 0));
  const view = new DataView(out.buffer);
  let at = 0;
  for (const part of parts) {
    view.setUint32(at, part.length);
    out.set(part, at + 4);
    at += 4 + part.length;
  }
  return out;
}

function encodeValue(type: RoomValueType, value: RoomValue | undefined, field: string): Uint8Array {
  const ok = type === "digest" ? value instanceof Uint8Array && value.length === 32
    : type === "number" ? Number.isSafeInteger(value) && (value as number) >= 0
    : typeof value === "string" && (type === "text"
      || (type === "id" && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value))
      || (type === "service" && /^https:\/\/[a-z0-9.-]+$/.test(value)));
  if (!ok) throw new WalletError("malformed", `${field} is not valid`);
  return value instanceof Uint8Array ? value : new TextEncoder().encode(String(value));
}

/** The room's four words, from the bytes of its handshake record. */
export async function roomWords(handshake: Uint8Array): Promise<string[]> {
  const label = new TextEncoder().encode("last1-room-words-v1");
  const input = new Uint8Array(label.length + handshake.length);
  input.set(label);
  input.set(handshake, label.length);
  const hash = await sha256(input);
  const bits = hash.slice(0, 5).reduce((value, byte) => value * 256n + BigInt(byte), 0n);
  return [30n, 20n, 10n, 0n].map((shift) => ROOM_WORDS[Number((bits >> shift) & 1023n)]!);
}

/** How a room key is named: the role is part of it, so keys can't be swapped. */
export async function roomKeyDigest(role: "approval" | "reading", publicKey: Uint8Array): Promise<Uint8Array> {
  const label = new TextEncoder().encode(`last1-room-key-v1:${role}:`);
  const input = new Uint8Array(label.length + publicKey.length);
  input.set(label);
  input.set(publicKey, label.length);
  return sha256(input);
}

/** The short form both the iPhone and the service's configuration show. */
export async function roomKeyFingerprint(role: "approval" | "reading", publicKey: Uint8Array): Promise<string> {
  const digest = await roomKeyDigest(role, publicKey);
  const hex = Array.from(digest.slice(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return hex.match(/.{4}/g)!.join(" ");
}
