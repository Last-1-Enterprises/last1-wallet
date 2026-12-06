import { bytesToBase64Url, base64UrlToBytes, randomBytes, toArrayBuffer } from "../encoding.js";
import { WalletError } from "../errors.js";
import type { CredentialRecord } from "../types.js";

export const PASSPHRASE_ITERATIONS = 600_000;
const VAULT_INFO = "last1-wallet-vault-v2";

export type VaultKdf = "pbkdf2-sha256" | "hkdf-sha256-prf";

export type VaultBlob = {
  v: 2;
  kdf: VaultKdf;
  salt: string;
  iterations?: number;
  iv: string;
  ciphertext: string;
};

export interface VaultBlobStore {
  read(): Promise<string | null>;
  write(blob: string): Promise<void>;
  wipe(): Promise<void>;
}

export class MemoryVaultStore implements VaultBlobStore {
  private blob: string | null = null;
  async read(): Promise<string | null> {
    return this.blob;
  }
  async write(blob: string): Promise<void> {
    this.blob = blob;
  }
  async wipe(): Promise<void> {
    this.blob = null;
  }
}

type KeySource = { kind: "passphrase"; passphrase: string } | { kind: "prf"; prf: Uint8Array };

/**
 * AES-GCM additional data for the vault header.
 * Member order is fixed so a verifier and a writer hash the same bytes.
 */
export function vaultAdditionalData(header: { v: number; kdf: string; salt: string; iterations?: number }): Uint8Array {
  const ordered =
    header.iterations === undefined
      ? { v: header.v, kdf: header.kdf, salt: header.salt }
      : { v: header.v, kdf: header.kdf, salt: header.salt, iterations: header.iterations };
  return new TextEncoder().encode(JSON.stringify(ordered));
}

export class EncryptedVault {
  private constructor(
    private readonly source: KeySource,
    private readonly store: VaultBlobStore,
  ) {}

  static async createWithPassphrase(store: VaultBlobStore, passphrase: string): Promise<EncryptedVault> {
    if (passphrase.length < 8) throw new WalletError("malformed", "passphrase is too short");
    await refuseExisting(store, "replaceWithPassphrase");
    const vault = new EncryptedVault({ kind: "passphrase", passphrase }, store);
    await vault.save([]);
    return vault;
  }

  static async openWithPassphrase(store: VaultBlobStore, passphrase: string): Promise<EncryptedVault> {
    const vault = new EncryptedVault({ kind: "passphrase", passphrase }, store);
    await vault.load();
    return vault;
  }

  /** Deletes the current blob, then creates a new passphrase vault. Existing records are discarded. */
  static async replaceWithPassphrase(store: VaultBlobStore, passphrase: string): Promise<EncryptedVault> {
    await store.wipe();
    return EncryptedVault.createWithPassphrase(store, passphrase);
  }

  static async createWithPrf(store: VaultBlobStore, prf: Uint8Array): Promise<EncryptedVault> {
    await refuseExisting(store, "replaceWithPrf");
    const vault = new EncryptedVault({ kind: "prf", prf }, store);
    await vault.save([]);
    return vault;
  }

  static async openWithPrf(store: VaultBlobStore, prf: Uint8Array): Promise<EncryptedVault> {
    const vault = new EncryptedVault({ kind: "prf", prf }, store);
    await vault.load();
    return vault;
  }

  /** Deletes the current blob, then creates a new PRF vault. Existing records are discarded. */
  static async replaceWithPrf(store: VaultBlobStore, prf: Uint8Array): Promise<EncryptedVault> {
    await store.wipe();
    return EncryptedVault.createWithPrf(store, prf);
  }

  async save(records: CredentialRecord[]): Promise<void> {
    const existing = await this.readBlob();
    const salt = existing ? base64UrlToBytes(existing.salt) : randomBytes(16);
    const kdf: VaultKdf = this.source.kind === "passphrase" ? "pbkdf2-sha256" : "hkdf-sha256-prf";
    const header = {
      v: 2 as const,
      kdf,
      salt: bytesToBase64Url(salt),
      iterations: this.source.kind === "passphrase" ? PASSPHRASE_ITERATIONS : undefined,
    };
    const key = await this.derive(salt, existing);
    const iv = randomBytes(12);
    const plaintext = new TextEncoder().encode(JSON.stringify({ v: 2, records }));
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(vaultAdditionalData(header)) },
        key,
        toArrayBuffer(plaintext),
      ),
    );
    const blob: VaultBlob = {
      v: 2,
      kdf,
      salt: header.salt,
      iv: bytesToBase64Url(iv),
      ciphertext: bytesToBase64Url(ciphertext),
    };
    if (header.iterations !== undefined) blob.iterations = header.iterations;
    await this.store.write(JSON.stringify(blob));
  }

  async load(): Promise<CredentialRecord[]> {
    const blob = await this.readBlob();
    if (!blob) throw new WalletError("not_found", "vault is empty");
    const key = await this.derive(base64UrlToBytes(blob.salt), blob);
    try {
      const plain = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(base64UrlToBytes(blob.iv)),
          additionalData: toArrayBuffer(vaultAdditionalData(blob)),
        },
        key,
        toArrayBuffer(base64UrlToBytes(blob.ciphertext)),
      );
      const parsed = JSON.parse(new TextDecoder().decode(plain)) as { records?: CredentialRecord[] };
      if (!parsed || !Array.isArray(parsed.records)) throw new WalletError("malformed", "vault payload is invalid");
      return parsed.records;
    } catch (error) {
      if (error instanceof WalletError) throw error;
      throw new WalletError("decrypt_failed", "vault could not be opened");
    }
  }

  async wipe(): Promise<void> {
    await this.store.wipe();
  }

  private async readBlob(): Promise<VaultBlob | null> {
    const raw = await this.store.read();
    if (!raw) return null;
    const parsed = JSON.parse(raw) as VaultBlob;
    if (parsed.v !== 2) throw new WalletError("malformed", "unknown vault version");
    return parsed;
  }

  private async derive(salt: Uint8Array, existing: VaultBlob | null): Promise<CryptoKey> {
    if (this.source.kind === "passphrase") {
      if (existing && existing.kdf !== "pbkdf2-sha256") throw new WalletError("malformed", "vault is not passphrase-keyed");
      if (existing && existing.iterations !== PASSPHRASE_ITERATIONS) {
        throw new WalletError("malformed", "vault iterations do not match the required PBKDF2 cost");
      }
      const material = await crypto.subtle.importKey(
        "raw",
        toArrayBuffer(new TextEncoder().encode(this.source.passphrase.normalize("NFKD"))),
        "PBKDF2",
        false,
        ["deriveKey"],
      );
      return crypto.subtle.deriveKey(
        { name: "PBKDF2", hash: "SHA-256", salt: toArrayBuffer(salt), iterations: PASSPHRASE_ITERATIONS },
        material,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"],
      );
    }
    if (existing && existing.kdf !== "hkdf-sha256-prf") throw new WalletError("malformed", "vault is not PRF-keyed");
    if (this.source.prf.byteLength < 32) throw new WalletError("malformed", "PRF output must be at least 32 bytes");
    const material = await crypto.subtle.importKey("raw", toArrayBuffer(this.source.prf), "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: toArrayBuffer(salt), info: new TextEncoder().encode(VAULT_INFO) },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  }
}

async function refuseExisting(store: VaultBlobStore, replacement: string): Promise<void> {
  const existing = await store.read();
  if (existing !== null) {
    throw new WalletError("vault_exists", `vault already exists; ${replacement} replaces it and discards the current records`);
  }
}
