import { base64UrlToBytes, bytesToBase64Url, randomBytes, toArrayBuffer } from "../encoding.js";
import { WalletError } from "../errors.js";
import { collectPrivateJwks } from "../jwk.js";
import type { CredentialRecord, DisclosureRecord, HolderBinding, PublicJwk, StatusRef } from "../types.js";
import { mnemonicToSeed } from "./bip39.js";

const BACKUP_INFO = "last1-wallet-backup-v1";

export type BackupCredential = {
  credentialId: string;
  sdJwt: string;
  disclosures: DisclosureRecord[];
  boundPublicJwk: PublicJwk;
  holderDid: string;
  holderBinding: HolderBinding;
  status: StatusRef;
  vct: string;
  iss: string;
  used: boolean;
};

export type BackupPlaintext = {
  v: 1;
  exportedAt: number;
  credentials: BackupCredential[];
};

export type BackupBundle = {
  v: 1;
  format: "last1-wallet-backup";
  kdf: "hkdf-sha256";
  ikm: "bip39" | "prf";
  salt: string;
  iv: string;
  ciphertext: string;
};

export async function exportBackup(records: readonly CredentialRecord[], exportedAt: number, ikm: BackupIkm): Promise<BackupBundle> {
  const plaintext: BackupPlaintext = {
    v: 1,
    exportedAt,
    credentials: records.map(toBackupCredential),
  };
  if (collectPrivateJwks(plaintext).length !== 0) {
    throw new WalletError("export_forbidden", "backup plaintext contained a private key");
  }
  return seal(plaintext, ikm);
}

export async function decryptBackup(bundle: BackupBundle, ikm: BackupIkm): Promise<BackupPlaintext> {
  if (bundle.v !== 1 || bundle.format !== "last1-wallet-backup" || bundle.kdf !== "hkdf-sha256") {
    throw new WalletError("malformed", "unknown backup format");
  }
  if (bundle.ikm !== ikm.kind) throw new WalletError("decrypt_failed", "backup key type does not match");
  const key = await deriveBackupKey(ikm, base64UrlToBytes(bundle.salt));
  try {
    const plain = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(base64UrlToBytes(bundle.iv)),
        additionalData: new TextEncoder().encode(BACKUP_INFO),
      },
      key,
      toArrayBuffer(base64UrlToBytes(bundle.ciphertext)),
    );
    const parsed = JSON.parse(new TextDecoder().decode(plain)) as BackupPlaintext;
    if (parsed.v !== 1 || !Array.isArray(parsed.credentials)) throw new WalletError("malformed", "backup payload is invalid");
    if (collectPrivateJwks(parsed).length !== 0) throw new WalletError("export_forbidden", "backup contained a private key");
    return parsed;
  } catch (error) {
    if (error instanceof WalletError) throw error;
    throw new WalletError("decrypt_failed", "backup could not be opened");
  }
}

export type BackupIkm = { kind: "bip39"; phrase: string } | { kind: "prf"; prf: Uint8Array };

export function toBackupCredential(record: CredentialRecord): BackupCredential {
  return {
    credentialId: record.credentialId,
    sdJwt: record.sdJwt,
    disclosures: record.disclosures,
    boundPublicJwk: { kty: "EC", crv: "P-256", x: record.boundPublicJwk.x, y: record.boundPublicJwk.y },
    holderDid: record.holderDid,
    holderBinding: record.holderBinding,
    status: { idx: record.status.idx, uri: record.status.uri },
    vct: record.vct,
    iss: record.iss,
    used: record.used,
  };
}

async function seal(plaintext: BackupPlaintext, ikm: BackupIkm): Promise<BackupBundle> {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await deriveBackupKey(ikm, salt);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: new TextEncoder().encode(BACKUP_INFO) },
      key,
      toArrayBuffer(new TextEncoder().encode(JSON.stringify(plaintext))),
    ),
  );
  return {
    v: 1,
    format: "last1-wallet-backup",
    kdf: "hkdf-sha256",
    ikm: ikm.kind,
    salt: bytesToBase64Url(salt),
    iv: bytesToBase64Url(iv),
    ciphertext: bytesToBase64Url(ciphertext),
  };
}

async function deriveBackupKey(ikm: BackupIkm, salt: Uint8Array): Promise<CryptoKey> {
  const input = ikm.kind === "bip39" ? await mnemonicToSeed(require24(ikm.phrase)) : requirePrf(ikm.prf);
  const material = await crypto.subtle.importKey("raw", toArrayBuffer(input), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: toArrayBuffer(salt), info: new TextEncoder().encode(BACKUP_INFO) },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function require24(phrase: string): string {
  const words = phrase.normalize("NFKD").trim().split(/\s+/u);
  if (words.length !== 24) throw new WalletError("checksum", "backup recovery phrases are 24 words");
  return words.join(" ");
}

function requirePrf(prf: Uint8Array): Uint8Array {
  if (prf.byteLength < 32) throw new WalletError("malformed", "PRF output must be at least 32 bytes");
  return prf;
}
