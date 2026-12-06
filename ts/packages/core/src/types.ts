export type HolderBinding = "hardware" | "software";

export type PublicJwk = {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  kid?: string;
  alg?: "ES256";
};

export type PrivateJwk = PublicJwk & { d: string };

export type DisclosureRecord = {
  name: string;
  salt: string;
  disclosure: string;
  digest: string;
};

export type StatusRef = {
  idx: number;
  uri: string;
};

export type CredentialRecord = {
  credentialId: string;
  sdJwt: string;
  disclosures: DisclosureRecord[];
  holderKeyId: string;
  /** Public key currently held on this device. */
  devicePublicJwk: PublicJwk;
  /** Public key inside cnf.jwk. Restore creates a new device key, so these differ. */
  boundPublicJwk: PublicJwk;
  holderDid: string;
  holderBinding: HolderBinding;
  status: StatusRef;
  vct: string;
  iss: string;
  used: boolean;
  needsReissue: boolean;
};

export type GeneratedKey = {
  id: string;
  publicJwk: PublicJwk;
  did: string;
  binding: HolderBinding;
  extractable: false;
};

export type VerifyResult = {
  ok: true;
  claims: Record<string, unknown>;
  disclosureCount: number;
  /** Null for a generic SD-JWT that has no Last1 holder_binding claim. */
  holderBinding: HolderBinding | null;
  /** not_checked when the profile does not require a Token Status List. */
  status: "valid" | "not_checked";
  credentialId: string;
  subject: string;
  holderJwk: PublicJwk;
  issuer: string;
};

export type StatusCacheEntry = {
  token: string;
  fetchedAt: number;
  maxAge: number;
};

export type OfflineCache = {
  jwksByIssuer: Record<string, { keys: PublicJwk[] }>;
  statusLists: Record<string, StatusCacheEntry>;
};
