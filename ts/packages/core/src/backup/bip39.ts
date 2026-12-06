import { sha256, toArrayBuffer } from "../encoding.js";
import { WalletError } from "../errors.js";
import { BIP39_ENGLISH } from "./wordlist.js";

const WORD_INDEX = new Map(BIP39_ENGLISH.map((word, index) => [word, index]));

export async function entropyToMnemonic(entropy: Uint8Array): Promise<string> {
  const checksumBits = checksumLength(entropy.length);
  const hash = await sha256(entropy);
  let bits = bytesToBits(entropy);
  bits += hash[0].toString(2).padStart(8, "0").slice(0, checksumBits);
  const words: string[] = [];
  for (let offset = 0; offset < bits.length; offset += 11) {
    words.push(BIP39_ENGLISH[Number.parseInt(bits.slice(offset, offset + 11), 2)] ?? "");
  }
  if (words.some((word) => word.length === 0)) throw new WalletError("malformed", "mnemonic index was out of range");
  return words.join(" ");
}

export async function mnemonicToEntropy(mnemonic: string): Promise<Uint8Array> {
  const words = mnemonic.normalize("NFKD").trim().split(/\s+/u);
  if (![12, 15, 18, 21, 24].includes(words.length)) throw new WalletError("checksum", "recovery phrase word count is invalid");
  let bits = "";
  for (const word of words) {
    const index = WORD_INDEX.get(word);
    if (index === undefined) throw new WalletError("checksum", "recovery phrase has a word that is not in the English list");
    bits += index.toString(2).padStart(11, "0");
  }
  const checksumBits = bits.length / 33;
  const entropy = bitsToBytes(bits.slice(0, bits.length - checksumBits));
  const hash = await sha256(entropy);
  const expected = hash[0].toString(2).padStart(8, "0").slice(0, checksumBits);
  if (expected !== bits.slice(bits.length - checksumBits)) throw new WalletError("checksum", "recovery phrase checksum is invalid");
  return entropy;
}

export async function mnemonicToSeed(mnemonic: string, passphrase = ""): Promise<Uint8Array> {
  const normalized = mnemonic.normalize("NFKD").trim().replace(/\s+/gu, " ");
  await mnemonicToEntropy(normalized);
  const material = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(new TextEncoder().encode(normalized)),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const salt = new TextEncoder().encode(`mnemonic${passphrase.normalize("NFKD")}`);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-512", salt: toArrayBuffer(salt), iterations: 2048 },
    material,
    512,
  );
  return new Uint8Array(bits);
}

export async function generateRecoveryPhrase(): Promise<string> {
  return entropyToMnemonic(crypto.getRandomValues(new Uint8Array(32)));
}

function checksumLength(byteLength: number): number {
  if (![16, 20, 24, 28, 32].includes(byteLength)) throw new WalletError("malformed", "entropy length is invalid");
  return (byteLength * 8) / 32;
}

function bytesToBits(bytes: Uint8Array): string {
  let bits = "";
  for (const byte of bytes) bits += byte.toString(2).padStart(8, "0");
  return bits;
}

function bitsToBytes(bits: string): Uint8Array {
  if (bits.length % 8 !== 0) throw new WalletError("malformed", "entropy bit length is invalid");
  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  return out;
}