import { exportPublicJwk, generateHolderKeyPair } from "../es256.js";
import { WalletError } from "../errors.js";
import { didJwk } from "../jwk.js";
import type { GeneratedKey, HolderBinding, PublicJwk } from "../types.js";
import type { KeyStore } from "./memoryKeyStore.js";

type StoredKey = {
  id: string;
  publicJwk: PublicJwk;
  privateKey: CryptoKey;
  binding: "software";
};

const DB_NAME = "last1-wallet";
const STORE = "keys";

export class IndexedDbKeyStore implements KeyStore {
  async generate(options: { binding: HolderBinding }): Promise<GeneratedKey> {
    if (options.binding !== "software") {
      throw new WalletError("not_supported", "hardware holder keys are provided by the Swift Secure Enclave backend");
    }
    const pair = await generateHolderKeyPair();
    const publicJwk = await exportPublicJwk(pair.publicKey);
    const id = crypto.randomUUID();
    const record: StoredKey = { id, publicJwk, privateKey: pair.privateKey, binding: "software" };
    await mutate(STORE, (store) => store.put(record));
    return { id, publicJwk, did: didJwk(publicJwk), binding: "software", extractable: false };
  }

  async getPrivateKey(id: string): Promise<CryptoKey> {
    return (await this.require(id)).privateKey;
  }

  async getPublicJwk(id: string): Promise<PublicJwk> {
    return (await this.require(id)).publicJwk;
  }

  async nonExportable(id: string): Promise<boolean> {
    const key = (await this.require(id)).privateKey;
    if (key.extractable !== false) return false;
    try {
      await crypto.subtle.exportKey("jwk", key);
      return false;
    } catch {
      return true;
    }
  }

  async listIds(): Promise<string[]> {
    const db = await openDb();
    const records = await request<StoredKey[]>(db.transaction(STORE, "readonly").objectStore(STORE).getAll());
    return records.map((record) => record.id);
  }

  async delete(id: string): Promise<void> {
    await mutate(STORE, (store) => store.delete(id));
  }

  async wipe(): Promise<void> {
    await mutate(STORE, (store) => store.clear());
  }

  private async require(id: string): Promise<StoredKey> {
    const db = await openDb();
    const record = await request<StoredKey | undefined>(db.transaction(STORE, "readonly").objectStore(STORE).get(id));
    if (!record) throw new WalletError("not_found", "holder key is not in this store");
    return record;
  }
}

function openDb(): Promise<IDBDatabase> {
  if (typeof indexedDB === "undefined") throw new WalletError("not_supported", "IndexedDB is not available");
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: "id" });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new WalletError("malformed", "IndexedDB open failed"));
  });
}

function request<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new WalletError("malformed", "IndexedDB request failed"));
  });
}

async function mutate(storeName: string, op: (store: IDBObjectStore) => IDBRequest): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(storeName, "readwrite");
    op(tx.objectStore(storeName));
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new WalletError("malformed", "IndexedDB write failed"));
    tx.onabort = () => reject(tx.error ?? new WalletError("malformed", "IndexedDB write aborted"));
  });
}
