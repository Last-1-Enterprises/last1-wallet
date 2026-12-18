// node --test browser/chrome/test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  b64url, fromB64url, deriveKey, handleFor, keyFromPairing, newKeyPair, open, seal, strongPassword,
} from "../src/desktopCrypto.js";

const vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));
const hex = (text) => Uint8Array.from(text.match(/../g).map((h) => parseInt(h, 16)));

test("pairing round trip: the computer gets the key the phone made", async () => {
  const { encapsulationKey, decapsulationKey } = newKeyPair();
  // Phone side.
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(encapsulationKey);
  const phoneKey = await deriveKey(sharedSecret, encapsulationKey);
  const hello = await seal(phoneKey, "hello", { v: 1, token: "t", account: "a" });
  // Computer side.
  const key = await keyFromPairing(cipherText, decapsulationKey, encapsulationKey);
  assert.deepEqual(key, phoneKey);
  assert.deepEqual(await open(key, "hello", hello), { v: 1, token: "t", account: "a" });
});

test("a sealed value only opens for its own purpose", async () => {
  const key = crypto.getRandomValues(new Uint8Array(32));
  const sealed = await seal(key, "reply|abc", { ok: true });
  await assert.rejects(open(key, "reply|abd", sealed));
  await assert.rejects(open(key, "request", sealed));
  const bytes = fromB64url(sealed);
  bytes[bytes.length - 1] ^= 1;
  await assert.rejects(open(key, "reply|abc", b64url(bytes)));
});

test("fixed vectors match (the wallet checks the same file)", async () => {
  const { encapsulationKey, decapsulationKey } = newKeyPair(hex(vectors.generation_seed));
  assert.equal(await handleFor(encapsulationKey), vectors.handle);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(encapsulationKey, hex(vectors.encapsulation_seed));
  assert.equal(b64url(cipherText), vectors.kem_ciphertext);
  const key = await keyFromPairing(cipherText, decapsulationKey, encapsulationKey);
  assert.equal(b64url(sharedSecret), vectors.kem_output);
  assert.deepEqual(await deriveKey(sharedSecret, encapsulationKey), key);
  assert.equal(b64url(key), vectors.aes_material);
  assert.equal(await seal(key, vectors.purpose, vectors.value, hex(vectors.nonce)), vectors.sealed);
  assert.deepEqual(await open(key, vectors.purpose, vectors.sealed), vectors.value);
  assert.equal(b64url(encapsulationKey), vectors.ek);
});

test("generated passwords use every character set", () => {
  for (let i = 0; i < 50; i += 1) {
    const value = strongPassword();
    assert.equal(value.length, 20);
    assert.match(value, /[a-z]/);
    assert.match(value, /[A-Z]/);
    assert.match(value, /[2-9]/);
    assert.match(value, /[-_.!@#]/);
  }
});
