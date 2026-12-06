import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Holder, MemoryKeyStore, TestIssuer, collectPrivateJwks, verifyPresentation } from "../ts/packages/core/dist/src/index.js";

const NOW = 1_700_000_000;
const ISS = "https://issuer.example.test";
const STATUS_URI = "https://issuer.example.test/statuslists/1";
const VCT = "https://credentials.example.test/proof-of-age";
const AUD = "https://verifier-a.example.test";
const AUD_B = "https://verifier-b.example.test";
const CLAIMS = {
  age_over_18: true,
  name: "Casey Example",
  birth_date: "1900-01-01",
  email: "casey.example@example.test",
  locality: "Example City",
};
const HIDDEN = ["Casey Example", "1900-01-01", "casey.example@example.test", "Example City"];

const issuer = await TestIssuer.create({
  iss: ISS,
  statusUri: STATUS_URI,
  env: { NODE_ENV: "test", DATABASE_URL: "postgres://fixture.example.test/wallet" },
});
const holder = await Holder.create({ keys: new MemoryKeyStore() });
const [first, second] = await holder.issueBatch(issuer, {
  count: 2,
  vct: VCT,
  now: NOW,
  lifetimeSeconds: 86_400,
  selectivelyDisclosable: CLAIMS,
});
const left = await holder.present({
  credentialId: first.credentialId,
  verifierId: AUD,
  nonce: "nonce-vector-a",
  disclose: ["age_over_18"],
  now: NOW,
});
const right = await holder.present({
  credentialId: second.credentialId,
  verifierId: AUD_B,
  nonce: "nonce-vector-b",
  disclose: ["age_over_18"],
  now: NOW,
});
const validToken = splitJwt(await issuer.statusListJwt(NOW, 3600));
const validStatus = { uri: STATUS_URI, token: validToken, fetchedAt: NOW, maxAge: 3600 };
const jwksByIssuer = { [ISS]: issuer.jwks };

await verifyPresentation(left, verifyOptions(AUD, "nonce-vector-a", validStatus));

issuer.revoke(first.status.idx);
const revokedToken = splitJwt(await issuer.statusListJwt(NOW, 3600));
const revokedStatus = { uri: STATUS_URI, token: revokedToken, fetchedAt: NOW, maxAge: 3600 };
const staleStatus = { uri: STATUS_URI, token: revokedToken, fetchedAt: NOW - 10_000, maxAge: 60 };

const file = {
  spec: "Last1 SD-JWT VC profile over RFC 9901, draft-ietf-oauth-sd-jwt-vc-26, and draft-ietf-oauth-status-list-21. Public verification material only.",
  vectors: [
    {
      id: "last1-proof-of-age-valid",
      kind: "presentation",
      presentation: splitPresentation(left),
      aud: AUD,
      nonce: "nonce-vector-a",
      now: NOW,
      jwksByIssuer,
      status: validStatus,
      expect: "valid",
      expectedVct: VCT,
      disclosureCount: 1,
      presentClaims: { age_over_18: true },
      absentClaims: ["name", "birth_date", "email", "locality"],
      absentPlaintext: HIDDEN,
    },
    {
      id: "last1-proof-of-age-revoked",
      kind: "presentation",
      presentation: splitPresentation(left),
      aud: AUD,
      nonce: "nonce-vector-a",
      now: NOW,
      jwksByIssuer,
      status: revokedStatus,
      expect: "status_revoked",
      expectedVct: VCT,
      absentPlaintext: HIDDEN,
    },
    {
      id: "last1-proof-of-age-stale",
      kind: "presentation",
      presentation: splitPresentation(left),
      aud: AUD,
      nonce: "nonce-vector-a",
      now: NOW,
      jwksByIssuer,
      status: staleStatus,
      expect: "status_stale",
      expectedVct: VCT,
      absentPlaintext: HIDDEN,
    },
    {
      id: "last1-unlinkable-pair",
      kind: "unlinkable-pair",
      expectedVct: VCT,
      now: NOW,
      jwksByIssuer,
      status: validStatus,
      left: { presentation: splitPresentation(left), aud: AUD, nonce: "nonce-vector-a" },
      right: { presentation: splitPresentation(right), aud: AUD_B, nonce: "nonce-vector-b" },
    },
  ],
};

if (collectPrivateJwks(file).length !== 0) throw new Error("generator tried to write a private key");
const outDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "vectors", "last1");
await mkdir(outDir, { recursive: true });
await writeFile(path.join(outDir, "presentations.json"), `${JSON.stringify(file, null, 2)}\n`);
console.log("wrote vectors/last1/presentations.json");

function verifyOptions(aud, nonce, status) {
  return {
    expectedAud: aud,
    expectedNonce: nonce,
    expectedVct: VCT,
    now: NOW,
    jwksByIssuer,
    cache: {
      jwksByIssuer,
      statusLists: {
        [status.uri]: { token: status.token.join("."), fetchedAt: status.fetchedAt, maxAge: status.maxAge },
      },
    },
    offline: true,
  };
}

function splitJwt(token) {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) throw new Error("expected a compact JWT");
  return parts;
}

function splitPresentation(presentation) {
  return presentation.split("~").filter((part) => part.length > 0).map((part) => (part.includes(".") ? splitJwt(part) : part));
}
