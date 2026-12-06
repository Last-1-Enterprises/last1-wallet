import { WalletError } from "../errors.js";
import { assertPublicJwk, canonicalPublicJwk, jwkThumbprint } from "../jwk.js";
import { signJwt } from "../jwt.js";
import type { Mldsa65Key } from "../mldsa.js";
import type { DisclosureRecord, HolderBinding, PublicJwk, StatusRef } from "../types.js";
import { createObjectDisclosure, sdHashInput } from "./disclosure.js";
import { randomBytes, sha256Base64Url } from "../encoding.js";

export type IssuedCredential = {
  compact: string;
  sdJwt: string;
  disclosures: DisclosureRecord[];
  payload: Record<string, unknown>;
  credentialId: string;
  subject: string;
  status: StatusRef;
  holderBinding: HolderBinding;
  holderPublicJwk: PublicJwk;
};

export type IssueRequest = {
  issuerKey: Mldsa65Key;
  issuerKid: string;
  iss: string;
  vct: string;
  iat: number;
  exp: number;
  holderPublicJwk: PublicJwk;
  holderBinding: HolderBinding;
  subject: string;
  selectivelyDisclosable: Record<string, unknown>;
  status: StatusRef;
  credentialId?: string;
  decoyCount?: number;
  salts?: Record<string, string>;
  /** Last1 test issuer sets this. The batch issuer contract omits it. */
  includeHolderBinding?: boolean;
};

export async function issueSdJwtVc(request: IssueRequest): Promise<IssuedCredential> {
  return issueSdJwtVcInternal(request, true);
}

/** Not exported from the package index. Tests use it to prove kid is required. */
export async function issueSdJwtVcOmittingKid(request: IssueRequest): Promise<IssuedCredential> {
  return issueSdJwtVcInternal(request, false);
}

async function issueSdJwtVcInternal(request: IssueRequest, includeKid: boolean): Promise<IssuedCredential> {
  if ("d" in request.holderPublicJwk || "priv" in request.holderPublicJwk) {
    throw new WalletError("export_forbidden", "the issuer refuses holder private key material");
  }
  assertPublicJwk(request.holderPublicJwk);
  const names = Object.keys(request.selectivelyDisclosable);
  if (new Set(names).size !== names.length) throw new WalletError("malformed", "duplicate claim name");
  const reserved = new Set(["_sd", "_sd_alg", "...", "cnf", "status", "vct", "iss", "iat", "exp", "sub", "jti", "holder_binding"]);
  for (const name of names) {
    if (reserved.has(name)) throw new WalletError("malformed", `claim ${name} cannot be selectively disclosed here`);
  }

  const disclosures: DisclosureRecord[] = [];
  for (const name of names) {
    disclosures.push(await createObjectDisclosure(name, request.selectivelyDisclosable[name], request.salts?.[name]));
  }
  const decoyCount = request.decoyCount ?? 0;
  const digests = disclosures.map((entry) => entry.digest);
  for (let i = 0; i < decoyCount; i += 1) {
    digests.push(await sha256Base64Url(randomBytes(32)));
  }
  digests.sort(compareAscii);

  const credentialId = request.credentialId ?? crypto.randomUUID();
  const payload: Record<string, unknown> = {
    vct: request.vct,
    iss: request.iss,
    sub: request.subject,
    iat: request.iat,
    exp: request.exp,
    jti: credentialId,
    cnf: { jwk: { kty: "AKP", alg: "ML-DSA-65", pub: request.holderPublicJwk.pub } },
    status: { status_list: { idx: request.status.idx, uri: request.status.uri } },
    ...(request.includeHolderBinding === false ? {} : { holder_binding: request.holderBinding }),
    _sd_alg: "sha-256",
    _sd: digests,
  };
  const header: { alg: "ML-DSA-65"; typ: string; kid?: string } = {
    alg: "ML-DSA-65",
    typ: "dc+sd-jwt",
    ...(includeKid ? { kid: request.issuerKid } : {}),
  };
  const sdJwt = await signJwt(header, payload, request.issuerKey);
  const compact = sdHashInput(sdJwt, disclosures.map((entry) => entry.disclosure));
  return {
    compact,
    sdJwt,
    disclosures,
    payload,
    credentialId,
    subject: request.subject,
    status: request.status,
    holderBinding: request.holderBinding,
    holderPublicJwk: canonicalPublicJwk(request.holderPublicJwk),
  };
}

export async function issuerKidFor(jwk: PublicJwk): Promise<string> {
  return jwkThumbprint(jwk);
}

function compareAscii(left: string, right: string): number {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}
