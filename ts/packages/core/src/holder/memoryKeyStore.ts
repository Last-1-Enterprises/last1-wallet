import { exportPublicJwk, generateHolderKeyPair } from "../es256.js";
import { WalletError } from "../errors.js";
import { didJwk } from "../jwk.js";
import type { GeneratedKey, HolderBinding, PublicJwk } from "../types.js";

type MemoryRecord = {
  privateKey: CryptoKey;
  publicJwk: PublicJwk;
  binding: HolderBinding;
};

export interface KeyStore {
  generate(options: { binding: HolderBinding }): Promise<GeneratedKey>;
  getPrivateKey(id: string): Promise<CryptoKey>;
  getPublicJwk(id: string): Promise<PublicJwk>;
  nonExportable(id: string): Promise<boolean>;
  listIds(): Promise<string[]>;
  delete(id: string): Promise<void>;
  wipe(): Promise<void>;
}

export class MemoryKeyStore implements KeyStore {
  private readonly keys = new Map<string, MemoryRecord>();

  async generate(options: { binding: HolderBinding }): Promise<GeneratedKey> {
    if (options.binding !== "software") {
      throw new WalletError("not_supported", "hardware holder keys are provided by the Swift Secure Enclave backend");
    }
    const pair = await generateHolderKeyPair();
    const publicJwk = await exportPublicJwk(pair.publicKey);
    const id = crypto.randomUUID();
    this.keys.set(id, { privateKey: pair.privateKey, publicJwk, binding: "software" });
    return { id, publicJwk, did: didJwk(publicJwk), binding: "software", extractable: false };
  }

  async getPrivateKey(id: string): Promise<CryptoKey> {
    return this.require(id).privateKey;
  }

  async getPublicJwk(id: string): Promise<PublicJwk> {
    return this.require(id).publicJwk;
  }

  async nonExportable(id: string): Promise<boolean> {
    const key = this.require(id).privateKey;
    if (key.extractable !== false) return false;
    try {
      await crypto.subtle.exportKey("jwk", key);
      return false;
    } catch {
      return true;
    }
  }

  async listIds(): Promise<string[]> {
    return [...this.keys.keys()];
  }

  async delete(id: string): Promise<void> {
    this.keys.delete(id);
  }

  async wipe(): Promise<void> {
    this.keys.clear();
  }

  private require(id: string): MemoryRecord {
    const record = this.keys.get(id);
    if (!record) throw new WalletError("not_found", "holder key is not in this store");
    return record;
  }
}
