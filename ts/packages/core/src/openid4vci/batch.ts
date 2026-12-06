import { base64UrlToBytes, utf8ToBase64Url, bytesToBase64Url } from "../encoding.js";
import { WalletError } from "../errors.js";
import { canonicalPublicJwk, didJwk } from "../jwk.js";
import { decodeJwt, requireAllowedAlg } from "../jwt.js";
import {
  ML_DSA_65_ALG,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  importPublicJwk,
  signMlDsa65,
  verifyMlDsa65,
  type Mldsa65Key,
} from "../mldsa.js";
import { reconstructClaims } from "../sdjwt/reconstruct.js";
import { splitPresentation } from "../sdjwt/verify.js";
import { isStatusStale, statusAt } from "../status/list.js";
import type { PublicJwk, StatusCacheEntry } from "../types.js";

/** OpenID4VCI batch issuance for the last1.id SD-JWT VC contract. Tests use fixtures and a mock. */
export const openID4VCIBatchMax = 20;
export const openID4VCIBatchDefault = 10;
export const batchRefillThreshold = 2;
export const batchNewAudienceInterval = 60;
export const identityCredentialConfiguration = "identity";

export type HolderKeyDeleting = { deleteHolderKey(keyId: string): void };

const privateJwkMembers = new Set(["d", "p", "q", "dp", "dq", "qi", "k", "priv"]);

export type OpenID4VCIResponse = { status: number; body: Uint8Array };

export type OpenID4VCITransport = {
  post(path: string, body: Uint8Array | null, bearer: string): Promise<OpenID4VCIResponse>;
};

export type IssuerTrust = {
  keysByIssuer: Record<string, PublicJwk[]>;
  placeholders: string[];
};

export type HolderProof = { keyId: string; jwk: PublicJwk; jwt: string };
export type ProofKey = { keyId: string; jwk: PublicJwk };

export type BatchCopy = {
  jti: string;
  holderKeyId: string;
  sdJwt: string;
  disclosures: string[];
  statusURI: string;
  statusIndex: number;
  revoked: boolean;
  exp: number;
  /** Set when this copy's cached status token cannot be checked. Not stored. */
  statusUnreadable?: boolean;
};

export type CredentialBatch = {
  batchId: string;
  issuer: string;
  vct: string;
  copies: BatchCopy[];
  assignedAudience: Record<string, string>;
  /** Every jti ever assigned to an audience. Revoke and errors do not make one available again. */
  assignedJtis?: string[];
  revoked: boolean;
  /** Unix time of the last new verifier audience. Zero means none yet. */
  lastNewAudienceAt?: number;
};

export type PairwiseSelection = { jti: string; needsRefill: boolean };

export class KeyDeletionError extends WalletError {
  readonly batch: CredentialBatch;

  constructor(batch: CredentialBatch) {
    super("keychain", "could not delete the holder key");
    this.batch = batch;
  }
}

/** A selection failure after the batch was updated. Callers persist `batch` before retrying. */
export class BatchStateError extends WalletError {
  readonly batch: CredentialBatch;

  constructor(code: string, message: string, batch: CredentialBatch) {
    super(code, message);
    this.batch = batch;
  }
}
export type CachedCopyStatus = "valid" | "revoked" | "not_checked";

export function issuerOrigin(origin: string): string {
  const trimmed = origin.endsWith("/") ? origin.slice(0, -1) : origin;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new WalletError("malformed", "issuer origin must be an https origin");
  }
  if (
    url.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.search !== "" ||
    url.hash !== "" ||
    (url.pathname !== "" && url.pathname !== "/")
  ) {
    throw new WalletError("malformed", "issuer origin must be an https origin");
  }
  return url.origin;
}

export function batchRevokePath(batchId: string): string {
  if (!isUuid(batchId)) throw new WalletError("malformed", "batch id must be a UUID");
  return `/openid4vci/batches/${batchId}/revoke`;
}

export async function openID4VCIProof(
  keyId: string,
  jwk: PublicJwk,
  key: Mldsa65Key,
  audience: string,
  nonce: string,
  iat: number,
): Promise<HolderProof> {
  const aud = issuerOrigin(audience);
  requireNonce(nonce);
  if (!Number.isInteger(iat) || iat <= 0) throw new WalletError("invalid_proof", "proof iat is invalid");
  const header = {
    alg: ML_DSA_65_ALG,
    typ: "openid4vci-proof+jwt",
    jwk: { kty: "AKP" as const, alg: ML_DSA_65_ALG, pub: jwk.pub },
  };
  const payload = { aud, iat, nonce };
  const signingInput = `${utf8ToBase64Url(JSON.stringify(header))}.${utf8ToBase64Url(JSON.stringify(payload))}`;
  const signature = signMlDsa65(key, new TextEncoder().encode(signingInput));
  const jwt = `${signingInput}.${bytesToBase64Url(signature)}`;
  await validateHolderProof(jwt, aud, nonce, iat);
  return { keyId, jwk: canonicalPublicJwk(jwk), jwt };
}

export async function validateHolderProof(jwt: string, audience: string, nonce: string, now: number): Promise<PublicJwk> {
  const aud = issuerOrigin(audience);
  requireNonce(nonce);
  const decoded = decodeJwt(jwt);
  try {
    requireAllowedAlg(decoded.header.alg);
  } catch {
    throw new WalletError("invalid_alg", "proof alg must be ML-DSA-65");
  }
  if (decoded.header.typ !== "openid4vci-proof+jwt") {
    throw new WalletError("invalid_proof", "proof typ must be openid4vci-proof+jwt");
  }
  const header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(jwt.split(".")[0] ?? ""))) as Record<string, unknown>;
  const jwk = proofJwk(header.jwk);
  const payloadAud = decoded.payload.aud;
  if (typeof payloadAud === "string") {
    if (payloadAud !== aud) throw new WalletError("invalid_aud", "proof aud must be the issuer origin");
  } else if (Array.isArray(payloadAud) && payloadAud.length === 1 && payloadAud[0] === aud) {
    // The issuer also accepts a one-element array. Proofs this wallet builds use a string.
  } else {
    throw new WalletError("invalid_aud", "proof aud must be the issuer origin");
  }
  if (decoded.payload.nonce !== nonce) throw new WalletError("invalid_nonce", "proof nonce does not match");
  const iat = integer(decoded.payload.iat, "proof iat");
  if (iat < now - 300 || iat > now + 60) {
    throw new WalletError("invalid_proof", "proof iat is outside the allowed window");
  }
  const ok = verifyMlDsa65(importPublicJwk(jwk), new TextEncoder().encode(decoded.signingInput), decoded.signature);
  if (!ok) throw new WalletError("invalid_proof", "proof signature did not verify");
  return jwk;
}

export function batchCredentialRequest(proofs: readonly string[]): {
  credential_configuration_id: "identity";
  proofs: { jwt: string[] };
} {
  requireBatchCount(proofs.length);
  return { credential_configuration_id: "identity", proofs: { jwt: [...proofs] } };
}

export function readIssuerNonce(body: unknown): string {
  if (!isRecord(body) || typeof body.c_nonce !== "string") {
    throw new WalletError("invalid_nonce", "c_nonce is missing");
  }
  requireNonce(body.c_nonce);
  if (typeof body.nonce === "string" && body.nonce !== body.c_nonce) {
    throw new WalletError("invalid_nonce", "nonce and c_nonce disagree");
  }
  return body.c_nonce;
}

export async function acceptBatchResponse(
  body: unknown,
  holders: readonly ProofKey[],
  trust: IssuerTrust,
  expectedIssuer: string,
  expectedVct: string,
  now: number,
): Promise<CredentialBatch> {
  const issuer = issuerOrigin(expectedIssuer);
  requireBatchCount(holders.length);
  rejectDuplicateKeys(holders.map((holder) => holder.jwk));
  if (!isRecord(body) || typeof body.batch_id !== "string" || !isUuid(body.batch_id)) {
    throw new WalletError("malformed", "batch_id must be a UUID");
  }
  if (!Array.isArray(body.credentials) || body.credentials.length !== holders.length) {
    throw new WalletError("malformed", "credential count does not match the proofs");
  }
  const copies: BatchCopy[] = [];
  for (let index = 0; index < holders.length; index += 1) {
    const row = body.credentials[index];
    if (!isRecord(row) || typeof row.credential !== "string") {
      throw new WalletError("malformed", "credential is missing");
    }
    const holder = holders[index];
    if (!holder) throw new WalletError("malformed", "credential is missing");
    copies.push(await acceptBatchCredential(row.credential, holder, trust, issuer, expectedVct, now));
  }
  const batch: CredentialBatch = {
    batchId: body.batch_id,
    issuer,
    vct: expectedVct,
    copies,
    assignedAudience: {},
    assignedJtis: [],
    revoked: false,
    lastNewAudienceAt: 0,
  };
  rejectStoredCopies([batch]);
  return batch;
}

export async function acceptBatchCredential(
  compact: string,
  holder: ProofKey,
  trust: IssuerTrust,
  expectedIssuer: string,
  expectedVct: string,
  now: number,
): Promise<BatchCopy> {
  const issuer = issuerOrigin(expectedIssuer);
  if (placeholderIssuers(trust).includes(issuer) || !pinnedKeys(trust, issuer)) {
    throw new WalletError("untrusted_issuer", "The issuer key is still a placeholder.");
  }
  if (!compact.endsWith("~") || compact.includes(" ")) {
    throw new WalletError("malformed", "credential must be a compact SD-JWT ending in ~");
  }
  const parts = splitPresentation(compact);
  if (parts.kbJwt) throw new WalletError("malformed", "a batch credential does not include a key-binding JWT");
  const unverified = decodeJwt(parts.issuerJwt);
  if (unverified.payload.iss !== issuer) {
    throw new WalletError("untrusted_issuer", "The credential issuer is not the requested origin.");
  }
  if (unverified.header.alg !== ML_DSA_65_ALG || unverified.header.typ !== "dc+sd-jwt") {
    throw new WalletError("alg_invalid", "credential must be an ML-DSA-65 dc+sd-jwt");
  }
  const kid = unverified.header.kid;
  const keys = trust.keysByIssuer[issuer] ?? [];
  const pinned = keys.find((key) => key.kid === kid);
  if (!pinned) throw new WalletError("cache_miss", "issuer JWKS does not contain the credential kid");
  const verified = verifyMlDsa65(
    importPublicJwk(pinned),
    new TextEncoder().encode(unverified.signingInput),
    unverified.signature,
  );
  if (!verified) throw new WalletError("signature_invalid", "ML-DSA-65 signature did not verify");
  if (unverified.payload._sd_alg !== "sha-256") throw new WalletError("alg_invalid", "_sd_alg must be sha-256");
  const claims = await reconstructClaims(unverified.payload, parts.disclosures);
  if (claims.vct !== expectedVct) throw new WalletError("vct_mismatch", "vct does not match the expected credential type");
  const iat = integer(claims.iat, "iat");
  const exp = integer(claims.exp, "exp");
  if (iat > now + 60) throw new WalletError("iat_in_future", "credential iat is in the future");
  if (now >= exp) throw new WalletError("expired", "credential is expired");
  const cnf = record(record(claims.cnf, "cnf").jwk, "cnf.jwk");
  if ([...privateJwkMembers].some((name) => name in cnf)) {
    throw new WalletError("invalid_proof", "cnf.jwk must be a public key");
  }
  if (cnf.pub !== holder.jwk.pub) {
    throw new WalletError("invalid_proof", "cnf.jwk does not match the proof key");
  }
  if (claims.sub !== didJwk(holder.jwk)) throw new WalletError("invalid_proof", "sub does not match the holder key");
  if (claims.holder_binding !== "hardware" && claims.holder_binding !== "software") {
    throw new WalletError("bad_holder_binding", "holder_binding must be hardware or software");
  }
  if (typeof claims.jti !== "string" || !isUuid(claims.jti)) throw new WalletError("malformed", "jti must be a UUID");
  const status = record(record(claims.status, "status").status_list, "status_list");
  if (typeof status.uri !== "string" || status.uri.length === 0) {
    throw new WalletError("malformed", "status list uri is missing");
  }
  const statusIndex = integer(status.idx, "status index");
  if (statusIndex < 0) throw new WalletError("malformed", "status index is invalid");
  if (statusListOrigin(status.uri) !== issuer) {
    throw new WalletError("malformed", "status list uri must use the issuer origin");
  }
  return {
    jti: claims.jti,
    holderKeyId: holder.keyId,
    sdJwt: parts.issuerJwt,
    disclosures: parts.disclosures,
    statusURI: status.uri,
    statusIndex,
    revoked: false,
    exp,
  };
}

export function unusedCopyCount(batch: CredentialBatch, now: number): number {
  const taken = takenJtis(batch);
  return batch.copies.filter((copy) => copyIsPresentable(copy, now) && !taken.has(copy.jti)).length;
}

export function needsRefill(batch: CredentialBatch, now: number): boolean {
  return batch.revoked || batch.copies.some((copy) => now >= copy.exp) || unusedCopyCount(batch, now) <= batchRefillThreshold;
}

export function selectPairwise(
  batch: CredentialBatch,
  audience: string,
  now: number,
  newAudienceInterval = 0,
  deleteKeys?: HolderKeyDeleting,
): { batch: CredentialBatch; selection: PairwiseSelection } {
  if (batch.revoked) throw new WalletError("revoked", "The batch is revoked.");
  const aud = verifierAudience(audience);
  const next: CredentialBatch = {
    ...batch,
    copies: batch.copies.map((copy) => ({ ...copy })),
    assignedAudience: { ...batch.assignedAudience },
    assignedJtis: [...(batch.assignedJtis ?? [])],
    lastNewAudienceAt: batch.lastNewAudienceAt ?? 0,
  };
  const deletionFailure = sweepUnusableCopies(next, now, deleteKeys);
  const current = next.assignedAudience[aud];
  const currentCopy = next.copies.find((copy) => copy.jti === current);
  if (current && currentCopy && currentCopy.statusUnreadable && !currentCopy.revoked && now < currentCopy.exp) {
    if (deletionFailure) throw new KeyDeletionError(next);
    throw new BatchStateError("status_unreadable", "The status list for this credential could not be checked.", next);
  }
  if (current && currentCopy && copyIsPresentable(currentCopy, now)) {
    if (deletionFailure) throw new KeyDeletionError(next);
    return { batch: next, selection: { jti: current, needsRefill: needsRefill(next, now) } };
  }
  const newAudience = current == null;
  const last = next.lastNewAudienceAt ?? 0;
  if (newAudience && newAudienceInterval > 0 && last > 0 && now - last < newAudienceInterval) {
    if (deletionFailure) throw new KeyDeletionError(next);
    throw new BatchStateError("audience_rate_limited", "A new verifier can be added after a short wait.", next);
  }
  const taken = takenJtis(next);
  const choice = next.copies.find((copy) => copyIsPresentable(copy, now) && !taken.has(copy.jti));
  if (!choice) {
    if (deletionFailure) throw new KeyDeletionError(next);
    throw new BatchStateError("batch_exhausted", "The identity batch needs a refill.", next);
  }
  next.assignedAudience[aud] = choice.jti;
  next.assignedJtis = rememberAssignedJti(next, choice.jti);
  if (newAudience) next.lastNewAudienceAt = now;
  if (deletionFailure) throw new KeyDeletionError(next);
  return { batch: next, selection: { jti: choice.jti, needsRefill: needsRefill(next, now) } };
}

export function markBatchRevoked(batch: CredentialBatch, keys?: HolderKeyDeleting): CredentialBatch {
  const burned: CredentialBatch = {
    ...batch,
    revoked: true,
    copies: batch.copies.map((copy) => ({ ...copy, revoked: true })),
    assignedAudience: { ...batch.assignedAudience },
    assignedJtis: [...(batch.assignedJtis ?? [])],
  };
  let failure = false;
  for (const copy of burned.copies) {
    burned.assignedJtis = rememberAssignedJti(burned, copy.jti);
    if (deleteHolderKeyReporting(copy.holderKeyId, keys)) failure = true;
  }
  if (failure) throw new KeyDeletionError(burned);
  return burned;
}

/** Removes expired, revoked, and previously assigned copies that are no longer the audience's copy. */
export function sweepUnusableCopies(batch: CredentialBatch, now: number, deleteKeys?: HolderKeyDeleting): WalletError | undefined {
  const current = new Set(Object.values(batch.assignedAudience));
  const kept: BatchCopy[] = [];
  let failure: WalletError | undefined;
  for (const copy of batch.copies) {
    const expired = now >= copy.exp;
    const superseded = !current.has(copy.jti) && takenJtis(batch).has(copy.jti);
    if (copy.revoked || expired || superseded) {
      batch.assignedJtis = rememberAssignedJti(batch, copy.jti);
      failure = failure ?? deleteHolderKeyReporting(copy.holderKeyId, deleteKeys);
      continue;
    }
    kept.push(copy);
  }
  batch.copies = kept;
  return failure;
}

/** A missing entry or a list older than its max age is `not_checked`. That copy stays presentable. */
export async function cachedCopyStatus(
  copy: BatchCopy,
  cache: Record<string, StatusCacheEntry>,
  keys: readonly PublicJwk[],
  now: number,
): Promise<CachedCopyStatus> {
  const entry = cache[copy.statusURI];
  if (!entry) return "not_checked";
  if (isStatusStale(entry.fetchedAt, entry.maxAge, now) || keys.length === 0) return "not_checked";
  const decoded = decodeJwt(entry.token);
  requireAllowedAlg(decoded.header.alg);
  if (decoded.header.typ !== "statuslist+jwt") throw new WalletError("status_invalid", "status list typ is invalid");
  const kid = decoded.header.kid;
  const pinned = keys.filter((key) => !kid || key.kid === kid);
  if (pinned.length === 0) throw new WalletError("cache_miss", "issuer JWKS does not contain the status list kid");
  let verified = false;
  for (const key of pinned) {
    if (verifyMlDsa65(importPublicJwk(key), new TextEncoder().encode(decoded.signingInput), decoded.signature)) {
      verified = true;
      break;
    }
  }
  if (!verified) throw new WalletError("signature_invalid", "ML-DSA-65 signature did not verify");
  if (decoded.payload.sub !== copy.statusURI) {
    throw new WalletError("status_invalid", "status list sub does not match the credential uri");
  }
  const list = record(decoded.payload.status_list, "status_list");
  if (list.bits !== 1 || typeof list.lst !== "string") {
    throw new WalletError("status_invalid", "status list bits must be 1");
  }
  const bit = await statusAt(list.lst, copy.statusIndex);
  return bit === 1 ? "revoked" : "valid";
}

export async function applyCachedStatus(
  batch: CredentialBatch,
  cache: Record<string, StatusCacheEntry>,
  keys: readonly PublicJwk[],
  now: number,
  deleteKeys?: HolderKeyDeleting,
): Promise<CredentialBatch> {
  const next: CredentialBatch = {
    ...batch,
    copies: [],
    assignedAudience: { ...batch.assignedAudience },
    assignedJtis: [...(batch.assignedJtis ?? [])],
  };
  let failure = false;
  for (const copy of batch.copies) {
    try {
      const status = await cachedCopyStatus(copy, cache, keys, now);
      if (status === "revoked") {
        next.assignedJtis = rememberAssignedJti(next, copy.jti);
        if (deleteHolderKeyReporting(copy.holderKeyId, deleteKeys)) failure = true;
        next.copies.push({ ...copy, revoked: true, statusUnreadable: false });
      } else {
        next.copies.push({ ...copy, statusUnreadable: false });
      }
    } catch {
      next.copies.push({ ...copy, statusUnreadable: true });
    }
  }
  if (failure) throw new KeyDeletionError(next);
  return next;
}

export async function issueIdentityBatch(options: {
  origin: string;
  bearer: string;
  count: number;
  now: number;
  /** From issuer metadata. Omitted means 1. Above 20 is capped. */
  advertisedBatchSize?: number | null;
  vct: string;
  transport: OpenID4VCITransport;
  trust: IssuerTrust;
  deleteKeys?: HolderKeyDeleting;
  makeKey: () => Promise<{ keyId: string; jwk: PublicJwk; key: Mldsa65Key }>;
}): Promise<CredentialBatch> {
  const origin = issuerOrigin(options.origin);
  const advertised = options.advertisedBatchSize ?? 1;
  const issueCount = Math.min(options.count, Math.min(advertised, openID4VCIBatchMax));
  requireBatchCount(issueCount);
  if (!options.bearer) throw new WalletError("invalid_token", "A bearer token is required.");
  const created: string[] = [];
  try {
    const nonceResponse = await options.transport.post("/openid4vci/nonce", null, options.bearer);
    if (nonceResponse.status < 200 || nonceResponse.status >= 300) throw issuerError(nonceResponse);
    const nonce = readIssuerNonce(JSON.parse(new TextDecoder().decode(nonceResponse.body)));
    const proofs: HolderProof[] = [];
    const seen = new Set<string>();
    for (let index = 0; index < issueCount; index += 1) {
      const made = await options.makeKey();
      created.push(made.keyId);
      const marker = made.jwk.pub;
      if (seen.has(marker)) throw new WalletError("duplicate_key", "each credential needs its own holder key");
      seen.add(marker);
      proofs.push(await openID4VCIProof(made.keyId, made.jwk, made.key, origin, nonce, options.now));
    }
    const request = batchCredentialRequest(proofs.map((proof) => proof.jwt));
    const issued = await options.transport.post(
      "/openid4vci/credential",
      new TextEncoder().encode(JSON.stringify(request)),
      options.bearer,
    );
    if (issued.status < 200 || issued.status >= 300) throw issuerError(issued);
    return await acceptBatchResponse(
      JSON.parse(new TextDecoder().decode(issued.body)),
      proofs.map((proof) => ({ keyId: proof.keyId, jwk: proof.jwk })),
      options.trust,
      origin,
      options.vct,
      options.now,
    );
  } catch (error) {
    for (const keyId of created) {
      try {
        options.deleteKeys?.deleteHolderKey(keyId);
      } catch {
        // The batch was not stored. The key stays until a later sweep.
      }
    }
    throw error;
  }
}

export async function postBatchRevocation(
  origin: string,
  batchId: string,
  bearer: string,
  transport: OpenID4VCITransport,
): Promise<void> {
  issuerOrigin(origin);
  if (!bearer) throw new WalletError("invalid_token", "A bearer token is required.");
  const path = batchRevokePath(batchId);
  const response = await transport.post(path, new TextEncoder().encode("{}"), bearer);
  if (response.status < 200 || response.status >= 300) throw issuerError(response);
  const body = JSON.parse(new TextDecoder().decode(response.body)) as unknown;
  if (!isRecord(body) || body.batch_id !== batchId || body.status !== "revoked") {
    throw new WalletError("malformed", "revocation response is invalid");
  }
}

/** Reads `batch_credential_issuance.batch_size`. A missing object or field means 1. Above 20 is capped. */
export function batchSizeFromIssuerMetadata(body: unknown): number {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new WalletError("malformed", "issuer metadata is not an object");
  }
  const batch = (body as Record<string, unknown>).batch_credential_issuance;
  if (batch == null) return 1;
  if (typeof batch !== "object" || Array.isArray(batch)) {
    throw new WalletError("malformed", "batch_credential_issuance is not an object");
  }
  const size = (batch as Record<string, unknown>).batch_size;
  if (size == null) return 1;
  if (typeof size !== "number" || !Number.isInteger(size)) {
    throw new WalletError("malformed", "batch_size must be an integer");
  }
  if (size < 1) throw new WalletError("malformed", "batch_size must be at least 1");
  return Math.min(size, openID4VCIBatchMax);
}

function copyIsPresentable(copy: BatchCopy, now: number): boolean {
  return !copy.revoked && !copy.statusUnreadable && now < copy.exp;
}

function takenJtis(batch: CredentialBatch): Set<string> {
  return new Set([...(batch.assignedJtis ?? []), ...Object.values(batch.assignedAudience)]);
}

function rememberAssignedJti(batch: CredentialBatch, jti: string): string[] {
  return [...new Set([...(batch.assignedJtis ?? []), jti])].sort();
}

function deleteHolderKeyReporting(keyId: string, deleteKeys?: HolderKeyDeleting): WalletError | undefined {
  try {
    deleteKeys?.deleteHolderKey(keyId);
    return undefined;
  } catch (error) {
    return error instanceof WalletError ? error : new WalletError("keychain", "could not delete the holder key");
  }
}

function pinnedKeys(trust: IssuerTrust, issuer: string): boolean {
  const keys = trust.keysByIssuer[issuer] ?? [];
  return keys.length > 0 && keys.every((key) => coordinateLength(key.pub) === ML_DSA_65_PUBLIC_KEY_BYTES);
}

function coordinateLength(value: string): number {
  try {
    return base64UrlToBytes(value).length;
  } catch {
    return 0;
  }
}

function placeholderIssuers(trust: IssuerTrust): string[] {
  return trust.placeholders.flatMap((value) => {
    try {
      return [issuerOrigin(value)];
    } catch {
      return [];
    }
  });
}

export function statusListOrigin(uri: string): string | null {
  try {
    const url = new URL(uri);
    if (url.protocol !== "https:" || url.username !== "" || url.password !== "") return null;
    return url.origin;
  } catch {
    return null;
  }
}

export type StatusListFetch = { uri: string; issuer: string };

export function statusListsForBatches(batches: readonly CredentialBatch[], trust: IssuerTrust): StatusListFetch[] {
  const placeholders = new Set(placeholderIssuers(trust));
  const seen = new Set<string>();
  const fetches: StatusListFetch[] = [];
  const add = (uri: string, issuer: string) => {
    let origin: string;
    try {
      origin = issuerOrigin(issuer);
    } catch {
      return;
    }
    if (placeholders.has(origin) || !pinnedKeys(trust, origin)) return;
    if (seen.has(uri) || statusListOrigin(uri) !== origin) return;
    seen.add(uri);
    fetches.push({ uri, issuer: origin });
  };
  for (const batch of batches) {
    for (const copy of batch.copies) add(copy.statusURI, batch.issuer);
  }
  return fetches;
}

export function rejectStoredCopies(batches: readonly CredentialBatch[]): void {
  const jtis = new Set<string>();
  const slots = new Set<string>();
  for (const batch of batches) {
    for (const copy of batch.copies) {
      if (jtis.has(copy.jti)) throw new WalletError("duplicate_jti", "a credential id is already stored");
      jtis.add(copy.jti);
      const slot = `${copy.statusURI}\n${copy.statusIndex}`;
      if (slots.has(slot)) throw new WalletError("duplicate_status", "a status index is already stored");
      slots.add(slot);
    }
  }
}

function requireBatchCount(count: number): void {
  if (count > openID4VCIBatchMax) {
    throw new WalletError("batch_too_large", `a batch can contain at most ${openID4VCIBatchMax} credentials`);
  }
  if (!Number.isInteger(count) || count < 1) {
    throw new WalletError("malformed", "a batch needs at least one credential");
  }
}

function requireNonce(nonce: string): void {
  if (nonce.length < 16 || nonce.length > 128 || nonce.includes(" ")) {
    throw new WalletError("invalid_nonce", "nonce length must be 16 to 128");
  }
}

function rejectDuplicateKeys(keys: readonly PublicJwk[]): void {
  const seen = new Set<string>();
  for (const key of keys) {
    const marker = key.pub;
    if (seen.has(marker)) throw new WalletError("duplicate_key", "each credential needs its own holder key");
    seen.add(marker);
  }
}

function verifierAudience(audience: string): string {
  if (!audience || /\s/.test(audience)) throw new WalletError("malformed", "verifier audience is invalid");
  return audience;
}

function proofJwk(value: unknown): PublicJwk {
  if (!isRecord(value)) throw new WalletError("invalid_proof", "proof jwk is missing");
  for (const name of Object.keys(value)) {
    if (privateJwkMembers.has(name)) throw new WalletError("invalid_proof", "proof jwk must be a public key");
  }
  const names = Object.keys(value).sort();
  if (names.join(",") !== "alg,kty,pub") {
    throw new WalletError("invalid_proof", "proof jwk must be an ML-DSA-65 AKP public key");
  }
  if (value.kty !== "AKP" || value.alg !== ML_DSA_65_ALG || typeof value.pub !== "string") {
    throw new WalletError("invalid_proof", "proof jwk must be an ML-DSA-65 AKP public key");
  }
  let pub: Uint8Array;
  try {
    pub = base64UrlToBytes(value.pub);
  } catch {
    throw new WalletError("invalid_proof", "proof jwk pub must be 1952 bytes");
  }
  if (pub.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new WalletError("invalid_proof", "proof jwk pub must be 1952 bytes");
  }
  return { kty: "AKP", alg: ML_DSA_65_ALG, pub: value.pub };
}

function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

function integer(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new WalletError("malformed", `${name} must be a number`);
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function record(value: unknown, name: string): Record<string, unknown> {
  if (!isRecord(value)) throw new WalletError("malformed", `${name} is missing`);
  return value;
}

function issuerError(response: OpenID4VCIResponse): WalletError {
  try {
    const parsed = JSON.parse(new TextDecoder().decode(response.body)) as unknown;
    if (isRecord(parsed) && typeof parsed.code === "string" && parsed.code.length > 0) {
      const message = typeof parsed.error_description === "string" && parsed.error_description.length > 0
        ? parsed.error_description
        : parsed.code;
      return new WalletError(parsed.code, message);
    }
  } catch (error) {
    if (error instanceof WalletError) throw error;
  }
  return new WalletError("server_error", `issuer returned ${response.status}`);
}
