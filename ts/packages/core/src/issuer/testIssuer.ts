import { exportPrivateJwk, exportPublicJwk, generateTestIssuerKeyPair, type Mldsa65Key } from "../mldsa.js";
import { WalletError } from "../errors.js";
import { jwkThumbprint } from "../jwk.js";
import { signJwt } from "../jwt.js";
import { encodeStatusList } from "../status/list.js";
import type { DisclosureRecord, HolderBinding, PrivateJwk, PublicJwk } from "../types.js";
import { issueSdJwtVc, issueSdJwtVcOmittingKid, type IssuedCredential } from "../sdjwt/issue.js";

export type FixtureEnv = Record<string, string>;

export type ServerCredentialRow = {
  credentialId: string;
  sub: string;
  statusIdx: number;
  statusUri: string;
  holderPublicJwk: PublicJwk;
  sdJwt: string;
  disclosures: DisclosureRecord[];
  salts: string[];
};

export type ServerDump = {
  tables: {
    issuerKeys: PrivateJwk[];
    credentials: ServerCredentialRow[];
    statusLists: { uri: string; token: string }[];
  };
  env: FixtureEnv;
};

/**
 * In-process issuer used only by tests and vector generation.
 * It never accepts a holder private key. Its own key is extractable so a dump
 * can show that server key material still cannot sign a holder KB-JWT.
 */
const omitKidIssue = new WeakMap<TestIssuer, TestIssuer["issue"] extends never ? never : (options: Parameters<TestIssuer["issue"]>[0]) => Promise<IssuedCredential>>();

export async function issueCredentialOmittingKid(
  issuer: TestIssuer,
  options: Parameters<TestIssuer["issue"]>[0],
): Promise<IssuedCredential> {
  const issue = omitKidIssue.get(issuer);
  if (!issue) throw new WalletError("malformed", "issuer cannot omit kid");
  return issue(options);
}

export class TestIssuer {
  private readonly bits: number[] = [];
  private readonly rows: ServerCredentialRow[] = [];
  private statusToken = "";
  private constructor(
    readonly iss: string,
    readonly statusUri: string,
    readonly kid: string,
    private readonly privateKey: Mldsa65Key,
    private readonly publicJwk: PublicJwk,
    private readonly privateJwk: PrivateJwk,
    private readonly env: FixtureEnv,
  ) {}

  static async create(options: { iss: string; statusUri: string; env?: FixtureEnv }): Promise<TestIssuer> {
    const pair = await generateTestIssuerKeyPair();
    const thumbprint = await jwkThumbprint(exportPublicJwk(pair.publicKey));
    const publicJwk = exportPublicJwk(pair.publicKey, thumbprint);
    const privateJwk = exportPrivateJwk(pair.privateKey, thumbprint);
    const issuer = new TestIssuer(
      options.iss,
      options.statusUri,
      thumbprint,
      pair.privateKey,
      publicJwk,
      privateJwk,
      { ...(options.env ?? {}) },
    );
    omitKidIssue.set(issuer, (request) => issuer.issueCredential(request, false));
    return issuer;
  }

  get jwks(): { keys: PublicJwk[] } {
    return { keys: [{ ...this.publicJwk, alg: "ML-DSA-65", kid: this.kid }] };
  }

  async issue(options: {
    vct: string;
    iat: number;
    exp: number;
    holderPublicJwk: PublicJwk;
    holderBinding: HolderBinding;
    subject: string;
    selectivelyDisclosable: Record<string, unknown>;
    decoyCount?: number;
  }): Promise<IssuedCredential> {
    return this.issueCredential(options, true);
  }

  private async issueCredential(options: {
    vct: string;
    iat: number;
    exp: number;
    holderPublicJwk: PublicJwk;
    holderBinding: HolderBinding;
    subject: string;
    selectivelyDisclosable: Record<string, unknown>;
    decoyCount?: number;
  }, includeKid: boolean): Promise<IssuedCredential> {
    const idx = this.bits.length;
    this.bits.push(0);
    const request = {
      issuerKey: this.privateKey,
      issuerKid: this.kid,
      iss: this.iss,
      vct: options.vct,
      iat: options.iat,
      exp: options.exp,
      holderPublicJwk: options.holderPublicJwk,
      holderBinding: options.holderBinding,
      subject: options.subject,
      selectivelyDisclosable: options.selectivelyDisclosable,
      status: { idx, uri: this.statusUri },
      decoyCount: options.decoyCount,
    };
    const issued = includeKid ? await issueSdJwtVc(request) : await issueSdJwtVcOmittingKid(request);
    this.rows.push({
      credentialId: issued.credentialId,
      sub: issued.subject,
      statusIdx: idx,
      statusUri: this.statusUri,
      holderPublicJwk: issued.holderPublicJwk,
      sdJwt: issued.sdJwt,
      disclosures: issued.disclosures,
      salts: issued.disclosures.map((entry) => entry.salt),
    });
    return issued;
  }

  revoke(index: number): void {
    if (index < 0 || index >= this.bits.length) throw new WalletError("status_invalid", "cannot revoke an unissued index");
    this.bits[index] = 1;
  }

  async statusListJwt(now: number, ttlSeconds: number): Promise<string> {
    const lst = await encodeStatusList(this.bits);
    const token = await signJwt(
      { alg: "ML-DSA-65", typ: "statuslist+jwt", kid: this.kid },
      {
        iss: this.iss,
        sub: this.statusUri,
        iat: now,
        exp: now + Math.max(ttlSeconds, 1) + 86_400,
        ttl: ttlSeconds,
        status_list: { bits: 1, lst },
      },
      this.privateKey,
    );
    this.statusToken = token;
    return token;
  }

  dump(): ServerDump {
    return {
      tables: {
        issuerKeys: [this.privateJwk],
        credentials: this.rows.map((row) => structuredClone(row)),
        statusLists: this.statusToken ? [{ uri: this.statusUri, token: this.statusToken }] : [],
      },
      env: { ...this.env },
    };
  }
}
