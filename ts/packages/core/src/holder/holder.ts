import { exportBackup, decryptBackup, type BackupBundle, type BackupIkm } from "../backup/bundle.js";
import { importPublicJwk } from "../es256.js";
import { WalletError } from "../errors.js";
import { didJwk } from "../jwk.js";
import { verifyJwt } from "../jwt.js";
import { splitPresentation } from "../sdjwt/verify.js";
import { presentSdJwt } from "../sdjwt/present.js";
import type { CredentialRecord, HolderBinding, PublicJwk } from "../types.js";
import type { KeyStore } from "./memoryKeyStore.js";
import { EncryptedVault } from "./vault.js";
import { TestIssuer } from "../issuer/testIssuer.js";

export class Holder {
  private constructor(
    readonly keys: KeyStore,
    private records: CredentialRecord[],
    private readonly vault: EncryptedVault | null,
  ) {}

  static async create(options: { keys: KeyStore; vault?: EncryptedVault }): Promise<Holder> {
    const records = options.vault ? await options.vault.load() : [];
    return new Holder(options.keys, records, options.vault ?? null);
  }

  list(): readonly CredentialRecord[] {
    return this.records.map((record) => structuredClone(record));
  }

  async issueBatch(issuer: TestIssuer, options: {
    count: number;
    vct: string;
    now: number;
    lifetimeSeconds: number;
    selectivelyDisclosable: Record<string, unknown>;
    binding?: HolderBinding;
  }): Promise<CredentialRecord[]> {
    if (!Number.isInteger(options.count) || options.count < 1) throw new WalletError("malformed", "batch count must be positive");
    const binding = options.binding ?? "software";
    const created: CredentialRecord[] = [];
    for (let i = 0; i < options.count; i += 1) {
      const key = await this.keys.generate({ binding });
      const issued = await issuer.issue({
        vct: options.vct,
        iat: options.now,
        exp: options.now + options.lifetimeSeconds,
        holderPublicJwk: key.publicJwk,
        holderBinding: binding,
        subject: key.did,
        selectivelyDisclosable: options.selectivelyDisclosable,
      });
      const issuedParts = splitPresentation(issued.compact);
      if (issuedParts.kbJwt) throw new WalletError("malformed", "holder rejects an SD-JWT+KB from the issuer");
      await verifyJwt(issued.sdJwt, await importPublicJwk(issuer.jwks.keys[0]), { typ: "dc+sd-jwt" });
      const record: CredentialRecord = {
        credentialId: issued.credentialId,
        sdJwt: issued.sdJwt,
        disclosures: issued.disclosures,
        holderKeyId: key.id,
        devicePublicJwk: key.publicJwk,
        boundPublicJwk: issued.holderPublicJwk,
        holderDid: issued.subject,
        holderBinding: binding,
        status: issued.status,
        vct: options.vct,
        iss: issuer.iss,
        used: false,
        needsReissue: false,
      };
      this.assertUnlinkable(record);
      this.records.push(record);
      created.push(structuredClone(record));
    }
    await this.persist();
    return created;
  }

  async present(options: {
    credentialId: string;
    verifierId: string;
    nonce: string;
    disclose: readonly string[];
    now: number;
  }): Promise<string> {
    const record = this.records.find((entry) => entry.credentialId === options.credentialId);
    if (!record) throw new WalletError("not_found", "credential is not in the holder");
    if (record.needsReissue) throw new WalletError("needs_reissue", "credential needs a new device key and re-issue");
    if (record.used) throw new WalletError("credential_reused", "credential was already presented");
    if (sameJwk(record.devicePublicJwk, record.boundPublicJwk) === false) {
      throw new WalletError("needs_reissue", "device key does not match cnf.jwk");
    }
    const privateKey = await this.keys.getPrivateKey(record.holderKeyId);
    const presented = await presentSdJwt({
      sdJwt: record.sdJwt,
      disclosures: record.disclosures,
      disclose: options.disclose,
      holderPrivateKey: privateKey,
      aud: options.verifierId,
      nonce: options.nonce,
      iat: options.now,
    });
    record.used = true;
    await this.persist();
    return presented.presentation;
  }

  async exportBackup(exportedAt: number, ikm: BackupIkm): Promise<BackupBundle> {
    return exportBackup(this.records, exportedAt, ikm);
  }

  async restoreBackup(bundle: BackupBundle, ikm: BackupIkm): Promise<readonly CredentialRecord[]> {
    const plaintext = await decryptBackup(bundle, ikm);
    const restored: CredentialRecord[] = [];
    for (const credential of plaintext.credentials) {
      const key = await this.keys.generate({ binding: "software" });
      const record: CredentialRecord = {
        credentialId: credential.credentialId,
        sdJwt: credential.sdJwt,
        disclosures: credential.disclosures,
        holderKeyId: key.id,
        devicePublicJwk: key.publicJwk,
        boundPublicJwk: credential.boundPublicJwk,
        holderDid: credential.holderDid,
        holderBinding: credential.holderBinding,
        status: credential.status,
        vct: credential.vct,
        iss: credential.iss,
        used: credential.used,
        needsReissue: true,
      };
      if (didJwk(record.devicePublicJwk) === record.holderDid) {
        throw new WalletError("holder_key_reused", "restore reused the credential's original holder key");
      }
      restored.push(record);
    }
    this.records = restored;
    await this.persist();
    return this.list();
  }

  async wipe(): Promise<void> {
    this.records = [];
    await this.keys.wipe();
    if (this.vault) await this.vault.wipe();
  }

  private assertUnlinkable(record: CredentialRecord): void {
    for (const existing of this.records) {
      if (existing.credentialId === record.credentialId) throw new WalletError("holder_key_reused", "credential id reused");
      if (existing.holderDid === record.holderDid || existing.holderKeyId === record.holderKeyId) {
        throw new WalletError("holder_key_reused", "holder key reused across credentials");
      }
      if (existing.status.uri === record.status.uri && existing.status.idx === record.status.idx) {
        throw new WalletError("holder_key_reused", "status index reused");
      }
      const salts = new Set(existing.disclosures.map((entry) => entry.salt));
      if (record.disclosures.some((entry) => salts.has(entry.salt))) {
        throw new WalletError("holder_key_reused", "salt reused");
      }
    }
  }

  private async persist(): Promise<void> {
    if (this.vault) await this.vault.save(this.records);
  }
}

function sameJwk(left: PublicJwk, right: PublicJwk): boolean {
  return left.x === right.x && left.y === right.y && left.crv === right.crv && left.kty === right.kty;
}
