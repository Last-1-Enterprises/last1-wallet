import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { Ajv } from "ajv";
import { WalletError, decodeDisclosure, digestDisclosure, reconstructClaims, verifyPresentation } from "../src/index.js";

type VectorFile = { spec: string; vectors: Vector[] };
type Vector = Record<string, unknown> & { id: string; kind: string };

const root = repoRoot();
const files = listJson(path.join(root, "vectors")).filter(
  (file) => !file.includes(`${path.sep}schema${path.sep}`) && !file.includes(`${path.sep}backup${path.sep}`) && !file.includes(`${path.sep}room${path.sep}`),
);

describe("vectors", () => {
  it("8 validates every vector file and runs RFC 9901 plus Last1 presentations", async () => {
    const ajv = new Ajv({ allErrors: true, strict: false });
    const validate = ajv.compile(JSON.parse(readFileSync(path.join(root, "vectors", "schema", "vector.schema.json"), "utf8")));
    assert.ok(files.length >= 2, "expected RFC 9901 examples and generated Last1 presentations");
    let digests = 0;
    let presentations = 0;
    for (const file of files) {
      const data = JSON.parse(readFileSync(file, "utf8")) as VectorFile;
      assert.equal(validate(data), true, `${file} ${ajv.errorsText(validate.errors)}`);
      for (const vector of data.vectors) {
        if (vector.kind === "disclosure-digest") {
          assert.equal(await digestDisclosure(String(vector.disclosure)), vector.digest, vector.id);
          decodeDisclosure(String(vector.disclosure));
          digests += 1;
        } else if (vector.kind === "reconstruct") {
          const claims = await reconstructClaims(vector.payload, vector.disclosures as string[]);
          assert.deepEqual(claims, vector.expected, vector.id);
          for (const name of (vector.absent as string[]) ?? []) assert.equal(JSON.stringify(claims).includes(`"${name}"`), false);
        } else if (vector.kind === "presentation") {
          await checkPresentation(vector);
          presentations += 1;
        } else if (vector.kind === "unlinkable-pair") {
          await checkPair(vector);
          presentations += 1;
        } else {
          throw new Error(`unknown vector kind ${vector.kind}`);
        }
      }
    }
    assert.ok(digests >= 12);
    assert.ok(presentations >= 2);
    await assert.rejects(
      () => verifyPresentation(joinSdJwt(appendix().vectors[0]?.presentation), {
        ...presentationOptions(appendix().vectors[0] as Vector),
        profile: "last1",
      }),
      (error: unknown) => error instanceof WalletError && error.code === "malformed",
    );
    const source = appendix().vectors[0]?.jwksByIssuer as Record<string, { keys: Array<Record<string, unknown>> }>;
    const issuer = "https://pid-issuer.bund.de.example";
    const keys = source[issuer]?.keys ?? [];
    const jwksByIssuer = {
      ...source,
      [issuer]: { keys: [...keys, { ...keys[0], kid: "other-key" }] },
    };
    await assert.rejects(
      () => verifyPresentation(joinSdJwt(appendix().vectors[0]?.presentation), {
        ...presentationOptions(appendix().vectors[0] as Vector),
        jwksByIssuer: jwksByIssuer as never,
      }),
      (error: unknown) => error instanceof WalletError && error.code === "malformed",
    );
    for (const file of files) {
      const raw = readFileSync(file, "utf8");
      assert.equal(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/.test(raw), false, file);
    }
  });
});

async function checkPresentation(vector: Vector): Promise<void> {
  const presentation = joinSdJwt(vector.presentation);
  const options = presentationOptions(vector);
  if (vector.expect === "valid") {
    const verified = await verifyPresentation(presentation, options);
    if (typeof vector.disclosureCount === "number") assert.equal(verified.disclosureCount, vector.disclosureCount);
    for (const [key, value] of Object.entries((vector.presentClaims as Record<string, unknown>) ?? {})) {
      assert.deepEqual(verified.claims[key], value);
    }
    for (const name of (vector.absentClaims as string[]) ?? []) assert.equal(Object.hasOwn(verified.claims, name), false);
  } else {
    await assert.rejects(
      () => verifyPresentation(presentation, options),
      (error: unknown) => error instanceof WalletError && error.code === vector.expect,
    );
  }
  for (const hidden of (vector.absentPlaintext as string[]) ?? []) {
    assert.equal(presentation.includes(hidden), false, String(vector.id));
  }
}

async function checkPair(vector: Vector): Promise<void> {
  const verifySide = async (side: Record<string, unknown>) =>
    verifyPresentation(joinSdJwt(side.presentation), {
      ...presentationOptions(vector),
      expectedAud: String(side.aud),
      expectedNonce: String(side.nonce),
    });
  const left = await verifySide(vector.left as Record<string, unknown>);
  const right = await verifySide(vector.right as Record<string, unknown>);
  assert.notEqual(left.subject, right.subject);
  assert.notEqual(left.credentialId, right.credentialId);
  assert.notEqual(left.holderJwk.pub, right.holderJwk.pub);
  const leftIdx = (left.claims.status as { status_list: { idx: number } }).status_list.idx;
  const rightIdx = (right.claims.status as { status_list: { idx: number } }).status_list.idx;
  assert.notEqual(leftIdx, rightIdx);
}

function presentationOptions(vector: Vector) {
  const profile = vector.profile === "sd-jwt" ? ("sd-jwt" as const) : ("last1" as const);
  const status = vector.status as { uri?: string; token?: unknown; fetchedAt?: number; maxAge?: number } | undefined;
  const statusLists =
    status?.uri === undefined
      ? {}
      : { [status.uri]: { token: joinJwt(status.token), fetchedAt: Number(status.fetchedAt), maxAge: Number(status.maxAge) } };
  return {
    expectedAud: String(vector.aud ?? ""),
    expectedNonce: String(vector.nonce ?? ""),
    expectedVct: String(vector.expectedVct ?? "https://credentials.example.test/proof-of-age"),
    profile,
    now: Number(vector.now),
    jwksByIssuer: vector.jwksByIssuer as Record<string, { keys: [] }>,
    cache: {
      jwksByIssuer: vector.jwksByIssuer as Record<string, { keys: [] }>,
      statusLists,
    },
    offline: true as const,
  };
}

function joinSdJwt(value: unknown): string {
  if (typeof value === "string") return value;
  if (!Array.isArray(value)) throw new Error("expected an SD-JWT presentation");
  return value.map((part) => (Array.isArray(part) ? joinJwt(part) : part)).join("~");
}

function joinJwt(value: unknown): string {
  if (typeof value === "string") return value;
  if (!Array.isArray(value) || value.some((part) => typeof part !== "string")) throw new Error("expected a compact JWT");
  return value.join(".");
}

function appendix(): VectorFile {
  return JSON.parse(readFileSync(path.join(root, "vectors", "rfc9901", "appendix-a3.json"), "utf8")) as VectorFile;
}

function repoRoot(): string {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 8; i += 1) {
    if (existsSync(path.join(dir, "vectors", "schema", "vector.schema.json"))) return dir;
    dir = path.dirname(dir);
  }
  throw new Error("repo root not found");
}

function listJson(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) out.push(...listJson(full));
    else if (name.endsWith(".json")) out.push(full);
  }
  return out;
}
