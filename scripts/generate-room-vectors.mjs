// Writes vectors/room/room-v1.json from the TypeScript reference. The Swift
// tests run the same file. Run after building ts/packages/core.
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import {
  encodeRoomRecord, normalizeRoomText, roomKeyFingerprint, roomTextCommitment, roomTextProblem, roomWords,
} from "../ts/packages/core/dist/src/index.js";

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const sha = (text) => new Uint8Array(createHash("sha256").update(text).digest());
const SERVICE = "https://rooms.example.com";
const ROOM = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
const REQUEST = "11111111-2222-4333-8444-555555555555";
const GUEST = "66666666-7777-4888-9999-aaaaaaaaaaaa";
const about = { service: SERVICE, room: ROOM };
const signed = { signed_at: 1800000000, expires_at: 1800000120 };
const salt = sha("salt");
const rulebook = sha("rules");

const texts = [
  ["plain", "Hello Alex. Would Tuesday at 10 work?"],
  ["line breaks", "First line\n\nSecond line"],
  ["accents", "Café, naïve, Zürich, Đà Nẵng"],
  ["emoji", "See you there 🎉👍🏽"],
  ["right to left", "שלום, مرحبا"],
  ["japanese", "会議は火曜日です。"],
  ["markup stays text", "**bold** <b>x</b> [link](https://example.com)"],
  ["longest", "a".repeat(4000)],
  ["empty", ""],
  ["too long", "a".repeat(4001)],
  ["decomposed accent", "Cafe\u0301"],
  ["space at the start", " Hello"],
  ["line break at the end", "Hello\n"],
  ["tab", "a\tb"],
  ["carriage return", "a\r\nb"],
  ["zero width space", "a\u200bb"],
  ["zero width joiner", "👩\u200d💻"],
  ["direction override", "abc\u202edef"],
  ["direction isolate", "abc\u2066def\u2069"],
  ["no-break space", "a\u00a0b"],
  ["soft hyphen", "a\u00adb"],
  ["line separator", "a\u2028b"],
  ["byte order mark", "\ufeffabc"],
  ["emoji style mark", "❤\ufe0f"],
  ["hidden tag letters", "abc\u{e0061}\u{e0062}"],
  ["private use", "a\ue000b"],
  ["noncharacter", "a\u{1ffff}b"],
  ["hangul filler", "a\u3164b"],
];

const typed = [
  "  Hello\t there \r\n", "Cafe\u0301", "a\r\nb\rc\u2028d", "👩\u200d💻 ❤\ufe0f", "a\u200bb", "x\u00a0y\u3000z", "\n\n",
];

const assistants = {
  your_client: "https://assistant.example/client", your_return_address: "https://assistant.example/callback", your_words_matched_at: 1799999400,
  guest_client: "dcr_4f0c", guest_return_address: "https://other.example/callback", guest_words_matched_at: 1799999700,
};
const handshake = {
  room: ROOM, approval_fingerprint: sha("approval key"), guest: GUEST, guest_name: "Alex Rivera", guest_email: "alex@example.com",
  email_verified_at: 1799999000, ...assistants,
};
const handshakeBytes = encodeRoomRecord("last1-room-handshake-v1", handshake);

const records = {
  "last1-room-approval-v1": {
    ...about, proposal: REQUEST, recipient: GUEST, commitment: await roomTextCommitment(texts[0][1], salt), decision: "deliver", rulebook, ...signed,
  },
  "last1-room-open-v1": {
    ...about, guest_name: "Alex Rivera", guest_email: "alex@example.com", purpose: "Find a time for a call", length_seconds: 172800,
    see_first: "on", rulebook, ...signed,
  },
  "last1-room-extend-v1": { ...about, request: REQUEST, ends_at: 1800172800, ...signed },
  "last1-room-continue-v1": { ...about, request: REQUEST, delivered: 10, ...signed },
  "last1-room-confirm-handshake-v1": { ...about, request: REQUEST, handshake: sha(handshakeBytes), ...signed },
  "last1-room-guest-email-v1": { ...about, request: REQUEST, guest_email: "alex@example.org", ...signed },
  "last1-room-see-first-off-v1": { ...about, request: REQUEST, ...signed },
  "last1-room-request-v1": { service: SERVICE, method: "GET", path: `/v1/rooms/${ROOM}`, body: sha(""), request: REQUEST, ...signed },
};
const plain = (values) => Object.fromEntries(Object.entries(values).map(([k, v]) => [k, v instanceof Uint8Array ? hex(v) : v]));
const key = new Uint8Array(1952).fill(7);

const file = {
  note: "Made by scripts/generate-room-vectors.mjs. Byte strings are hex.",
  salt: hex(salt),
  texts: await Promise.all(texts.map(async ([name, text]) => {
    const problem = roomTextProblem(text);
    return { name, text, problem, commitment: problem ? null : hex(await roomTextCommitment(text, salt)) };
  })),
  typed: typed.map((text) => ({ text, normalized: normalizeRoomText(text) })),
  records: Object.entries(records).map(([name, values]) => ({ name, values: plain(values), bytes: hex(encodeRoomRecord(name, values)) })),
  handshake: { values: plain(handshake), bytes: hex(handshakeBytes), words: await roomWords(handshakeBytes) },
  keys: {
    public_key: hex(key),
    approval: await roomKeyFingerprint("approval", key),
    reading: await roomKeyFingerprint("reading", key),
  },
};
mkdirSync(new URL("../vectors/room/", import.meta.url), { recursive: true });
writeFileSync(
  new URL("../vectors/room/room-v1.json", import.meta.url),
  // Escaped, so hidden characters in the examples can be seen in a diff.
  JSON.stringify(file, null, 2).replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`) + "\n",
);
