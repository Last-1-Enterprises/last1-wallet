export { WalletError, isWalletError } from "./errors.js";
export { bytesToBase64Url, base64UrlToBytes, sha256Base64Url, timingSafeEqual } from "./encoding.js";
export { didJwk, jwkThumbprint, canonicalPublicJwk, collectPrivateJwks, assertPublicJwk } from "./jwk.js";
export { digestDisclosure, decodeDisclosure, sdHashInput } from "./sdjwt/disclosure.js";
export { reconstructClaims } from "./sdjwt/reconstruct.js";
export { issueSdJwtVc } from "./sdjwt/issue.js";
export { presentSdJwt } from "./sdjwt/present.js";
export { verifyPresentation, splitPresentation } from "./sdjwt/verify.js";
export { packStatusBits, readPackedBit, encodeStatusList, statusAt, isStatusStale } from "./status/list.js";
export { MAX_INFLATED_BYTES } from "./zlib.js";
export { MemoryKeyStore, type KeyStore } from "./holder/memoryKeyStore.js";
export { IndexedDbKeyStore } from "./holder/indexedDbKeyStore.js";
export { IndexedDbVaultStore } from "./holder/indexedDbVaultStore.js";
export { EncryptedVault, MemoryVaultStore, PASSPHRASE_ITERATIONS, vaultAdditionalData, type VaultBlobStore } from "./holder/vault.js";
export { Holder } from "./holder/holder.js";
export { TestIssuer, type ServerDump } from "./issuer/testIssuer.js";
export { generateRecoveryPhrase, entropyToMnemonic, mnemonicToEntropy, mnemonicToSeed } from "./backup/bip39.js";
export { exportBackup, decryptBackup, type BackupBundle, type BackupIkm, type BackupPlaintext } from "./backup/bundle.js";
export {
  importPrivateJwk,
  importPublicJwk,
  exportPublicJwk,
  exportPrivateJwk,
  generateHolderKeyPair,
  generateTestIssuerKeyPair,
  signMlDsa65,
  verifyMlDsa65,
  ML_DSA_65_ALG,
  AKP_KTY,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  type Mldsa65Key,
} from "./mldsa.js";
export { samePublicJwk } from "./jwk.js";
export { signJwt, verifyJwt, decodeJwt } from "./jwt.js";
export {
  acceptBatchCredential,
  acceptBatchResponse,
  applyCachedStatus,
  batchCredentialRequest,
  batchNewAudienceInterval,
  batchSizeFromIssuerMetadata,
  batchRefillThreshold,
  batchRevokePath,
  cachedCopyStatus,
  identityCredentialConfiguration,
  issueIdentityBatch,
  issuerOrigin,
  BatchStateError,
  KeyDeletionError,
  markBatchRevoked,
  sweepUnusableCopies,
  rejectStoredCopies,
  statusListOrigin,
  statusListsForBatches,
  needsRefill,
  openID4VCIBatchDefault,
  openID4VCIBatchMax,
  openID4VCIProof,
  postBatchRevocation,
  readIssuerNonce,
  selectPairwise,
  unusedCopyCount,
  validateHolderProof,
  type BatchCopy,
  type CredentialBatch,
  type HolderProof,
  type IssuerTrust,
  type OpenID4VCITransport,
  type ProofKey,
} from "./openid4vci/batch.js";
export type {
  CredentialRecord,
  DisclosureRecord,
  GeneratedKey,
  HolderBinding,
  OfflineCache,
  PublicJwk,
  StatusCacheEntry,
  VerifyResult,
} from "./types.js";
export { normalizeRoomText, roomTextCommitment, roomTextProblem, ROOM_TEXT_MAX_CHARACTERS } from "./room/text.js";
export { encodeRoomRecord, roomKeyDigest, roomKeyFingerprint, roomWords, ROOM_RECORDS, type RoomValue } from "./room/record.js";
