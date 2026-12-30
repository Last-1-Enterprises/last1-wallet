import { sha256 } from "../encoding.js";
import { WalletError } from "../errors.js";

/**
 * What "the same text" means in a room, down to the byte. The phone signs a
 * commitment to the text, and the room recalculates it, so both must agree.
 * Swift twin: swift/Last1WalletCore/Sources/Last1WalletCore/Rooms/RoomText.swift.
 * Both run vectors/room/room-v1.json.
 */
export const ROOM_TEXT_MAX_CHARACTERS = 4_000;
export const ROOM_SALT_BYTES = 32;
const COMMITMENT_LABEL = "last1-room-text-v1";

/** Fixed ranges, not Unicode categories, so an update can't make two sides disagree. */
const REFUSED: ReadonlyArray<readonly [number, number]> = [
  [0x0000, 0x0009], [0x000b, 0x001f], [0x007f, 0x00a0], [0x00ad, 0x00ad], [0x034f, 0x034f],
  [0x061c, 0x061c], [0x115f, 0x1160], [0x1680, 0x1680], [0x17b4, 0x17b5], [0x180b, 0x180f],
  [0x2000, 0x200f], [0x2028, 0x202f], [0x205f, 0x206f], [0x2800, 0x2800], [0x3000, 0x3000],
  [0x3164, 0x3164], [0xd800, 0xf8ff], [0xfdd0, 0xfdef], [0xfe00, 0xfe0f], [0xfeff, 0xfeff],
  [0xffa0, 0xffa0], [0xfff0, 0xfffb], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0x13430, 0x1343f],
  [0xe0000, 0x10ffff],
];

function isRefused(value: number): boolean {
  return (value & 0xfffe) === 0xfffe || REFUSED.some(([from, to]) => value >= from && value <= to);
}

/** Null when the text can be signed as it is, otherwise what is wrong. */
export function roomTextProblem(text: string): "empty" | "too_long" | "hidden_character" | "edge_space" | "not_nfc" | null {
  const points = Array.from(text, (character) => character.codePointAt(0)!);
  if (points.length === 0) return "empty";
  if (points.length > ROOM_TEXT_MAX_CHARACTERS) return "too_long";
  if (points.some(isRefused)) return "hidden_character";
  if (/^[ \n]|[ \n]$/.test(text)) return "edge_space";
  if (text !== text.normalize("NFC")) return "not_nfc";
  return null;
}

/**
 * Tidies text once, when it is proposed or typed. The result can still be
 * refused. Nobody repairs text after that.
 */
export function normalizeRoomText(text: string): string {
  return text
    .replace(/\r\n|[\r\u2028\u2029]/g, "\n")
    .replace(/[\t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]/g, " ")
    // Joins emoji into one picture. They show side by side without it.
    .replace(/(?<=\p{Emoji}|\ufe0f)\u200d/gu, "")
    // Emoji style marks. The emoji shows without them.
    .replace(/[\ufe0e\ufe0f]/g, "")
    .replace(/^[ \n]+|[ \n]+$/g, "")
    .normalize("NFC");
}

/** SHA-256 of the label, 32 random bytes and the text. */
export async function roomTextCommitment(text: string, salt: Uint8Array): Promise<Uint8Array> {
  if (salt.length !== ROOM_SALT_BYTES) throw new WalletError("malformed", "the random bytes must be 32 bytes");
  const problem = roomTextProblem(text);
  if (problem) throw new WalletError("text_refused", problem);
  const encoder = new TextEncoder();
  const label = encoder.encode(COMMITMENT_LABEL);
  const body = encoder.encode(text);
  const input = new Uint8Array(label.length + salt.length + body.length);
  input.set(label);
  input.set(salt, label.length);
  input.set(body, label.length + salt.length);
  return sha256(input);
}
