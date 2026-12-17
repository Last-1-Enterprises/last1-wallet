export type HolderBinding = "hardware" | "software";

/**
 * Public AKP JWK for ML-DSA-65.
 * RFC 9964 (formerly draft-ietf-cose-dilithium-11) §3 and §5.
 * Member order for did:jwk is kty, alg, pub. Thumbprint members are alg, kty, pub.
 */
export type PublicJwk = {
  kty: "AKP";
  alg: "ML-DSA-65";
  pub: string;
  kid?: string;
};

/** Private AKP JWK. `priv` is the 32-byte ML-DSA seed, not the expanded secret key. */
export type PrivateJwk = PublicJwk & { priv: string };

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
  /**
   * Browser and Node holder keys are software keys. WebCrypto has no ML-DSA, so
   * the seed is stored as bytes and cannot be marked non-extractable.
   */
  extractable: true;
};

export type VerifyResult = {
  ok: true;
  claims: Record<string, unknown>;
  disclosureCount: number;
  /** Null for a generic SD-JWT that has no Last1 holder_binding claim. */
  holderBinding: HolderBinding | null;
  /**
   * not_checked when the profile does not require a Token Status List.
   * valid_as_of when an offline list past its ttl (but before exp) was read
   * with acceptListUntilExp; statusAge says how old it was.
   */
  status: "valid" | "valid_as_of" | "not_checked";
  /** Seconds since the status list was fetched, when one was read. */
  statusAge?: number;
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
