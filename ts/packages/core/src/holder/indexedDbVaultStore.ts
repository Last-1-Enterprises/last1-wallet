import { WalletError } from "../errors.js";
import type { VaultBlobStore } from "./vault.js";

const DB_NAME = "last1-wallet-vault";
const STORE = "vault";
const RECORD_ID = "blob";

type VaultRow = { id: string; blob: string };

/** Vault ciphertext in IndexedDB. Separate from the holder-key database. */
export class IndexedDbVaultStore implements VaultBlobStore {
  async read(): Promise<string | null> {
    const db = await openDb();
    const row = await request<VaultRow | undefined>(db.transaction(STORE, "readonly").objectStore(STORE).get(RECORD_ID));
    return row?.blob ?? null;
  }

  async write(blob: string): Promise<void> {
    await mutate((store) => store.put({ id: RECORD_ID, blob } satisfies VaultRow));
  }

  async wipe(): Promise<void> {
    await mutate((store) => store.delete(RECORD_ID));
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

async function mutate(op: (store: IDBObjectStore) => IDBRequest): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    op(tx.objectStore(STORE));
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new WalletError("malformed", "IndexedDB write failed"));
    tx.onabort = () => reject(tx.error ?? new WalletError("malformed", "IndexedDB write aborted"));
  });
}
