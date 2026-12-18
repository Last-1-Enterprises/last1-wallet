// Desktop approval crypto, version 1. Must match the phone
// (DesktopCrypto.swift) and docs/DESKTOP_APPROVAL.md in last1.id.
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

export const VERSION = "last1-desktop-v1";

const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64url(bytes) {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64url(text) {
  const raw = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) out[i] = raw.charCodeAt(i);
  return out;
}

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

/** A new ML-KEM-768 key pair for pairing. */
export function newKeyPair(seed) {
  const { publicKey, secretKey } = ml_kem768.keygen(seed);
  return { encapsulationKey: publicKey, decapsulationKey: secretKey };
}

export async function handleFor(encapsulationKey) {
  return b64url(await sha256(encapsulationKey));
}

/** HKDF-SHA256(ikm = shared secret, salt = sha256(ek), info = VERSION) -> 32 bytes. */
export async function deriveKey(sharedSecret, encapsulationKey) {
  const ikm = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: await sha256(encapsulationKey), info: enc.encode(VERSION) },
    ikm,
    256,
  );
  return new Uint8Array(bits);
}

export async function keyFromPairing(kemCiphertext, decapsulationKey, encapsulationKey) {
  const shared = ml_kem768.decapsulate(kemCiphertext, decapsulationKey);
  return deriveKey(shared, encapsulationKey);
}

function aad(purpose) {
  return enc.encode(`${VERSION}|${purpose}`);
}

/** AES-256-GCM, output b64url(nonce || ciphertext || tag). */
export async function seal(rawKey, purpose, value, nonce = crypto.getRandomValues(new Uint8Array(12))) {
  const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt"]);
  const plain = enc.encode(JSON.stringify(value));
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad(purpose) }, key, plain));
  const out = new Uint8Array(nonce.length + body.length);
  out.set(nonce, 0);
  out.set(body, nonce.length);
  return b64url(out);
}

export async function open(rawKey, purpose, sealed) {
  const bytes = fromB64url(sealed);
  if (bytes.length < 12 + 16) throw new Error("sealed value too short");
  const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes.slice(0, 12), additionalData: aad(purpose) },
    key,
    bytes.slice(12),
  );
  return JSON.parse(dec.decode(plain));
}

/** 20 characters with at least one lower, upper, digit and symbol. Same sets as the wallet. */
export function strongPassword(length = 20) {
  if (!Number.isInteger(length) || length < 4 || length > 128) throw new RangeError("length must be 4 to 128");
  const sets = ["abcdefghijkmnopqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", "-_.!@#"];
  const all = sets.join("");
  // A uniform integer in [0, n) by rejection sampling (n <= 256), so no
  // value is more likely than another.
  const below = (n) => {
    const limit = 256 - (256 % n);
    for (;;) {
      const [byte] = crypto.getRandomValues(new Uint8Array(1));
      if (byte < limit) return byte % n;
    }
  };
  const pick = (set) => set[below(set.length)];
  const chars = sets.map(pick);
  while (chars.length < length) chars.push(pick(all));
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = below(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}
