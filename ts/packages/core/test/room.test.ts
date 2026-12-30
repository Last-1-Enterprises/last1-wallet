import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  encodeRoomRecord, normalizeRoomText, roomKeyFingerprint, roomTextCommitment, roomTextProblem, roomWords, WalletError, type RoomValue,
} from "../src/index.js";
import { ROOM_WORDS } from "../src/room/wordList.js";

type Values = Record<string, string | number>;
const file = JSON.parse(readFileSync(vectorPath(), "utf8")) as {
  salt: string;
  texts: Array<{ name: string; text: string; problem: string | null; commitment: string | null }>;
  typed: Array<{ text: string; normalized: string }>;
  records: Array<{ name: string; values: Values; bytes: string }>;
  handshake: { values: Values; bytes: string; words: string[] };
  keys: { public_key: string; approval: string; reading: string };
};
const bytes = (hex: string) => new Uint8Array(Buffer.from(hex, "hex"));
const hex = (value: Uint8Array) => Buffer.from(value).toString("hex");
const read = (values: Values): Record<string, RoomValue> => Object.fromEntries(
  Object.entries(values).map(([key, value]) => [key, typeof value === "string" && /^[0-9a-f]{64}$/.test(value) ? bytes(value) : value]),
);

describe("rooms", () => {
  it("accepts and refuses the shared example texts", async () => {
    for (const example of file.texts) {
      assert.equal(roomTextProblem(example.text), example.problem, example.name);
      if (example.commitment) {
        assert.equal(hex(await roomTextCommitment(example.text, bytes(file.salt))), example.commitment, example.name);
      } else {
        await assert.rejects(() => roomTextCommitment(example.text, bytes(file.salt)), WalletError);
      }
    }
    for (const example of file.typed) assert.equal(normalizeRoomText(example.text), example.normalized);
  });

  it("makes the shared record bytes, and a different name or value makes other bytes", async () => {
    const seen = new Set<string>();
    for (const record of file.records) {
      assert.equal(hex(encodeRoomRecord(record.name, read(record.values))), record.bytes, record.name);
      seen.add(record.bytes);
    }
    assert.equal(seen.size, file.records.length);
    const handshake = encodeRoomRecord("last1-room-handshake-v1", read(file.handshake.values));
    assert.equal(hex(handshake), file.handshake.bytes);
    assert.deepEqual(await roomWords(handshake), file.handshake.words);
  });

  it("changing any handshake value changes the four words", async () => {
    for (const [field, value] of Object.entries(read(file.handshake.values))) {
      let other: RoomValue;
      if (typeof value === "number") other = value + 1;
      else if (typeof value === "string") other = /^[0-9a-f-]{36}$/.test(value) ? value.replace(/.$/, "0") : `${value}x`;
      else other = value.map((byte, index) => (index === 0 ? byte ^ 1 : byte));
      const changed = encodeRoomRecord("last1-room-handshake-v1", { ...read(file.handshake.values), [field]: other });
      assert.notDeepEqual(await roomWords(changed), file.handshake.words, field);
    }
  });

  it("refuses missing, extra and misshapen values", () => {
    const { name, values } = file.records[0]!;
    const good = read(values);
    const { proposal: _proposal, ...missing } = good;
    assert.throws(() => encodeRoomRecord(name, missing));
    assert.throws(() => encodeRoomRecord(name, { ...missing, other: "x" }));
    assert.throws(() => encodeRoomRecord(name, { ...good, extra: "x" }));
    assert.throws(() => encodeRoomRecord(name, { ...good, room: String(good.room).toUpperCase() }));
    assert.throws(() => encodeRoomRecord(name, { ...good, commitment: new Uint8Array(31) }));
    assert.throws(() => encodeRoomRecord(name, { ...good, service: "https://rooms.example.com/x" }));
    assert.throws(() => encodeRoomRecord("toString", good));
  });

  it("names keys by role, and has 1,024 distinct words", async () => {
    const key = bytes(file.keys.public_key);
    assert.equal(await roomKeyFingerprint("approval", key), file.keys.approval);
    assert.equal(await roomKeyFingerprint("reading", key), file.keys.reading);
    assert.notEqual(file.keys.approval, file.keys.reading);
    assert.equal(new Set(ROOM_WORDS).size, 1024);
  });
});

function vectorPath(): string {
  let directory = path.dirname(fileURLToPath(import.meta.url));
  while (!existsSync(path.join(directory, "vectors", "room"))) {
    const parent = path.dirname(directory);
    if (parent === directory) throw new Error("vectors/room not found");
    directory = parent;
  }
  return path.join(directory, "vectors", "room", "room-v1.json");
}
