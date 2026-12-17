import { sha256Base64Url, timingSafeEqual } from "../encoding.js";
import { importPublicJwk } from "../mldsa.js";
import { WalletError } from "../errors.js";
import { assertPublicJwk } from "../jwk.js";
import { decodeJwt, verifyJwt } from "../jwt.js";
import { isStatusStale, statusAt } from "../status/list.js";
import type { HolderBinding, OfflineCache, PublicJwk, VerifyResult } from "../types.js";
import { decodeDisclosure, isRecord, sdHashInput } from "./disclosure.js";
import { reconstructClaims } from "./reconstruct.js";

const KB_FUTURE_SKEW_SECONDS = 60;
const KB_MAX_AGE_SECONDS = 600;

export type PresentationProfile = "last1" | "sd-jwt";

export type VerifyOptions = {
  expectedAud: string;
  expectedNonce: string;
  /** Credential type the verifier asked for. A different vct is rejected. */
  expectedVct: string;
  now: number;
  jwksByIssuer: Record<string, { keys: PublicJwk[] }>;
  cache?: OfflineCache;
  offline: boolean;
  /**
   * last1 requires holder_binding, a Token Status List, and an issuer `kid`.
   * sd-jwt is only for the RFC 9901 Appendix A.3 vector. It skips the status list
   * and holder_binding checks. That vector has no kid, so a missing kid is accepted
   * only when the issuer JWKS has exactly one key. A credential that carries
   * holder_binding or status is rejected with profile_mismatch. Do not use sd-jwt
   * for a Last1 credential.
   */
  profile?: PresentationProfile;
  fetcher?: (uri: string) => Promise<{ token: string; maxAge: number; fetchedAt: number }>;
  /** Clock used when a status list is fetched. Defaults to the wall clock. */
  clock?: () => number;
  /**
   * Return false to reject a nonce that this verifier has already accepted.
   * The hook runs only after every other check has passed.
   */
  nonceReplay?: (nonce: string) => boolean | Promise<boolean>;
  kbMaxAgeSeconds?: number;
  kbFutureSkewSeconds?: number;
  /**
   * Offline only. A cached list past its `ttl` but before its signed `exp` is
   * still read: a set bit is `status_revoked`, a clear bit gives status
   * `valid_as_of`, and `statusAge` says how old the list is. Without it, such a
   * list fails as `status_stale`.
   */
  acceptListUntilExp?: boolean;
};

export function splitPresentation(presentation: string): { issuerJwt: string; disclosures: string[]; kbJwt: string | null } {
  if (presentation.includes(" ")) throw new WalletError("malformed", "presentation contains whitespace");
  const parts = presentation.split("~");
  if (parts.length < 2 || parts[0].split(".").length !== 3) {
    throw new WalletError("malformed", "presentation is not an SD-JWT");
  }
  let rest = parts.slice(1);
  let kbJwt: string | null = null;
  const last = rest[rest.length - 1] ?? "";
  if (last === "") {
    rest = rest.slice(0, -1);
  } else if (last.split(".").length === 3) {
    kbJwt = last;
    rest = rest.slice(0, -1);
  }
  if (rest.some((part) => part.length === 0 || part.includes("."))) {
    throw new WalletError("malformed", "presentation has an empty or invalid disclosure");
  }
  return { issuerJwt: parts[0], disclosures: rest, kbJwt };
}

export async function verifyPresentation(presentation: string, options: VerifyOptions): Promise<VerifyResult> {
  const split = splitPresentation(presentation);
  if (!split.kbJwt) throw new WalletError("key_binding_invalid", "key binding JWT is required");
  rejectSelectiveCnf(split.disclosures);

  const profile = options.profile ?? "last1";
  const issuerKey = await issuerKeyFor(split.issuerJwt, options.jwksByIssuer, profile);
  const issuerJwt = await verifyJwt(split.issuerJwt, issuerKey.crypto, { typ: "dc+sd-jwt" });
  if (issuerJwt.payload._sd_alg !== "sha-256") throw new WalletError("alg_invalid", "_sd_alg must be sha-256");
  const iss = requiredString(issuerJwt.payload.iss, "iss");
  if (iss !== issuerKey.issuer) throw new WalletError("signature_invalid", "iss does not match the JWKS entry");
  if (!isRecord(issuerJwt.payload.cnf) || !isRecord(issuerJwt.payload.cnf.jwk)) {
    throw new WalletError("malformed", "cnf.jwk must be in the issuer payload");
  }

  const claims = await reconstructClaims(issuerJwt.payload, split.disclosures);
  if (claims.vct !== options.expectedVct) throw new WalletError("vct_mismatch", "vct does not match the expected credential type");
  checkTime(claims, options.now);
  const holderJwk = holderJwkFrom(claims);
  const holderKey = importPublicJwk(holderJwk);
  await verifyKeyBinding(split, holderKey, options);
  if (profile === "sd-jwt" && ("holder_binding" in claims || "status" in claims)) {
    throw new WalletError("profile_mismatch", "sd-jwt profile cannot verify a Last1 credential");
  }

  const checkedStatus = profile === "last1" ? await checkStatus(claims, options, issuerKey.crypto) : null;
  const status = checkedStatus ? checkedStatus.status : ("not_checked" as const);
  const holderBinding = holderBindingFor(claims, profile);
  const credentialId = typeof claims.jti === "string" ? claims.jti : "";
  const subject = typeof claims.sub === "string" ? claims.sub : "";
  if (profile === "last1" && credentialId.length === 0) throw new WalletError("malformed", "jti must be a string");
  if (profile === "last1" && subject.length === 0) throw new WalletError("malformed", "sub must be a string");
  if (options.nonceReplay && (await options.nonceReplay(options.expectedNonce)) === false) {
    throw new WalletError("nonce_replay", "nonce was already used");
  }
  return {
    ok: true,
    claims,
    disclosureCount: split.disclosures.length,
    holderBinding,
    status,
    ...(checkedStatus ? { statusAge: checkedStatus.age } : {}),
    credentialId,
    subject,
    holderJwk,
    issuer: iss,
  };
}

function rejectSelectiveCnf(disclosures: readonly string[]): void {
  for (const disclosure of disclosures) {
    const decoded = decodeDisclosure(disclosure);
    if (decoded.length >= 2 && decoded[1] === "cnf") {
      throw new WalletError("malformed", "cnf cannot be selectively disclosed");
    }
  }
}

async function issuerKeyFor(
  issuerJwt: string,
  jwksByIssuer: Record<string, { keys: PublicJwk[] }>,
  profile: PresentationProfile,
): Promise<{ crypto: Uint8Array; issuer: string }> {
  const unverified = decodeJwt(issuerJwt);
  const iss = requiredString(unverified.payload.iss, "iss");
  const set = jwksByIssuer[iss];
  if (!set || set.keys.length === 0) throw new WalletError("cache_miss", "issuer JWKS does not contain the credential kid");
  const kid = unverified.header.kid;
  let jwk: PublicJwk | undefined;
  if (typeof kid === "string" && kid.length > 0) {
    jwk = set.keys.find((key) => key.kid === kid);
    if (!jwk) throw new WalletError("cache_miss", "issuer JWKS does not contain the credential kid");
  } else if (profile === "sd-jwt" && set.keys.length === 1) {
    jwk = set.keys[0];
  } else {
    throw new WalletError("malformed", "issuer JWT kid is required");
  }
  return { crypto: importPublicJwk(assertPublicJwk(jwk)), issuer: iss };
}

function checkTime(claims: Record<string, unknown>, now: number): void {
  const iat = requiredNumber(claims.iat, "iat");
  const exp = requiredNumber(claims.exp, "exp");
  if (iat > now + KB_FUTURE_SKEW_SECONDS) throw new WalletError("iat_in_future", "credential iat is in the future");
  if (now >= exp) throw new WalletError("expired", "credential is expired");
  if (typeof claims.nbf === "number" && now < claims.nbf) throw new WalletError("not_yet_valid", "credential nbf is in the future");
}

function holderJwkFrom(claims: Record<string, unknown>): PublicJwk {
  if (!isRecord(claims.cnf) || !isRecord(claims.cnf.jwk)) throw new WalletError("malformed", "cnf.jwk is required");
  return assertPublicJwk(claims.cnf.jwk);
}

function holderBindingFor(claims: Record<string, unknown>, profile: PresentationProfile): HolderBinding | null {
  const holderBinding = claims.holder_binding;
  if (holderBinding === "hardware" || holderBinding === "software") return holderBinding;
  if (profile === "last1") throw new WalletError("malformed", "holder_binding must be hardware or software");
  return null;
}

async function verifyKeyBinding(
  split: { issuerJwt: string; disclosures: string[]; kbJwt: string | null },
  holderKey: Uint8Array,
  options: VerifyOptions,
): Promise<void> {
  const kb = await verifyJwt(split.kbJwt ?? "", holderKey, { typ: "kb+jwt" });
  if (typeof kb.payload.aud !== "string") throw new WalletError("aud_mismatch", "KB-JWT aud must be a single string");
  if (kb.payload.aud !== options.expectedAud) throw new WalletError("aud_mismatch", "KB-JWT aud does not match");
  if (typeof kb.payload.nonce !== "string" || kb.payload.nonce !== options.expectedNonce) {
    throw new WalletError("nonce_mismatch", "KB-JWT nonce does not match");
  }
  const iat = requiredNumber(kb.payload.iat, "kb iat");
  const future = options.kbFutureSkewSeconds ?? KB_FUTURE_SKEW_SECONDS;
  const maxAge = options.kbMaxAgeSeconds ?? KB_MAX_AGE_SECONDS;
  if (iat > options.now + future) throw new WalletError("iat_in_future", "KB-JWT iat is in the future");
  if (options.now - iat > maxAge) throw new WalletError("key_binding_invalid", "KB-JWT iat is outside the allowed window");
  const expected = await sha256Base64Url(sdHashInput(split.issuerJwt, split.disclosures));
  if (typeof kb.payload.sd_hash !== "string" || !timingSafeEqual(kb.payload.sd_hash, expected)) {
    throw new WalletError("sd_hash_mismatch", "KB-JWT sd_hash does not match the presentation");
  }
}

async function checkStatus(
  claims: Record<string, unknown>,
  options: VerifyOptions,
  issuerKey: Uint8Array,
): Promise<{ status: "valid" | "valid_as_of"; age: number }> {
  if (!isRecord(claims.status) || !isRecord(claims.status.status_list)) {
    throw new WalletError("malformed", "status.status_list is required");
  }
  const idx = claims.status.status_list.idx;
  const uri = claims.status.status_list.uri;
  if (typeof idx !== "number" || !Number.isInteger(idx) || idx < 0) throw new WalletError("status_invalid", "status index is invalid");
  if (typeof uri !== "string" || uri.length === 0) throw new WalletError("malformed", "status uri is required");

  const entry = options.cache?.statusLists[uri];
  let token = entry?.token;
  let fetchedAt = entry?.fetchedAt;
  let maxAge = entry?.maxAge;
  let loadedFromNetwork = false;
  const rawFetcher = statusFetcher(options);
  const fetchOne = rawFetcher
    ? async (uri: string) => {
        assertStatusFetchURL(uri);
        return rawFetcher(uri);
      }
    : undefined;
  if (!token || fetchedAt === undefined || maxAge === undefined) {
    if (options.offline || !fetchOne) throw new WalletError("cache_miss", "status list is not in the offline cache");
    const fetched = await fetchOne(uri);
    token = fetched.token;
    fetchedAt = fetched.fetchedAt;
    maxAge = fetched.maxAge;
    loadedFromNetwork = true;
  }

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const statusJwt = await verifyJwt(token, issuerKey, { typ: "statuslist+jwt" });
    if (statusJwt.payload.sub !== uri) throw new WalletError("status_invalid", "status list sub does not match the credential uri");
    if (!isRecord(statusJwt.payload.status_list)) throw new WalletError("malformed", "status list claim is missing");
    if (statusJwt.payload.status_list.bits !== 1) throw new WalletError("status_invalid", "only 1-bit status lists are accepted");
    if (typeof statusJwt.payload.status_list.lst !== "string") throw new WalletError("malformed", "status list lst is missing");
    const freshness = signedTtl(statusJwt.payload.ttl) ?? maxAge;
    const stale = isStatusStale(fetchedAt, freshness, options.now);
    const expired = typeof statusJwt.payload.exp === "number" && options.now >= statusJwt.payload.exp;
    if ((stale || expired) && !options.offline && fetchOne && !loadedFromNetwork) {
      const fetched = await fetchOne(uri);
      token = fetched.token;
      fetchedAt = fetched.fetchedAt;
      maxAge = fetched.maxAge;
      loadedFromNetwork = true;
      continue;
    }
    const age = Math.max(0, options.now - fetchedAt);
    if (expired) throw new WalletError("status_stale", "status list exp has passed");
    if (stale && !(options.offline && options.acceptListUntilExp)) {
      throw new WalletError("status_stale", "status list is older than its max-age");
    }
    const bit = await statusAt(statusJwt.payload.status_list.lst, idx);
    if (bit === 1) throw new WalletError("status_revoked", "credential status index is invalid");
    return { status: stale ? "valid_as_of" : "valid", age };
  }
  throw new WalletError("status_stale", "status list is older than its max-age");
}

function statusFetcher(options: VerifyOptions): VerifyOptions["fetcher"] {
  if (options.offline) return undefined;
  if (options.fetcher) return options.fetcher;
  const clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
  return (uri: string) => fetchStatusList(uri, clock);
}

export function assertStatusFetchURL(uri: string): void {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    throw new WalletError("malformed", "status uri is invalid");
  }
  if (url.protocol === "https:") return;
  throw new WalletError("malformed", "status list fetches require https");
}

async function fetchStatusList(
  uri: string,
  clock: () => number,
): Promise<{ token: string; maxAge: number; fetchedAt: number }> {
  const response = await fetch(uri, { cache: "no-store" });
  if (!response.ok) throw new WalletError("status_invalid", "status list fetch failed");
  const token = (await response.text()).trim();
  if (token.length === 0) throw new WalletError("malformed", "status list response was empty");
  return { token, maxAge: maxAgeFromCacheControl(response.headers.get("cache-control")), fetchedAt: clock() };
}

function maxAgeFromCacheControl(header: string | null): number {
  const match = header?.match(/(?:^|,\s*)max-age=(\d+)/i);
  if (!match) return 0;
  return Number(match[1]);
}

/** draft-ietf-oauth-status-list-21: a signed ttl overrides HTTP max-age. Missing ttl keeps the cache value. */
function signedTtl(ttl: unknown): number | undefined {
  if (ttl === undefined) return undefined;
  if (typeof ttl !== "number" || !Number.isFinite(ttl) || ttl <= 0) {
    throw new WalletError("malformed", "status list ttl must be a positive number");
  }
  return ttl;
}

function requiredString(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0) throw new WalletError("malformed", `${name} must be a string`);
  return value;
}

function requiredNumber(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) throw new WalletError("malformed", `${name} must be a number`);
  return value;
}
