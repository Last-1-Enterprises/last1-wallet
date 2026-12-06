import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Holder, MemoryKeyStore, TestIssuer } from "@last1/wallet-core";

const NOW = 1_700_000_000;
const ISS = "https://issuer.example.test";
const STATUS_URI = "https://issuer.example.test/statuslists/1";
const VCT = "https://credentials.example.test/proof-of-age";
const AUD = "https://verifier-a.example.test";
const NONCE = "nonce-offline";
const CLAIMS = {
  age_over_18: true,
  name: "Casey Example",
  birth_date: "1900-01-01",
  email: "casey.example@example.test",
  locality: "Example City",
};

test("acceptance 4: l1w verify --offline accepts a cached list, rejects revocation, and reports status_stale", async () => {
  const issuer = await TestIssuer.create({ iss: ISS, statusUri: STATUS_URI, env: { NODE_ENV: "test" } });
  const holder = await Holder.create({ keys: new MemoryKeyStore() });
  const [credential] = await holder.issueBatch(issuer, {
    count: 1,
    vct: VCT,
    now: NOW,
    lifetimeSeconds: 86_400,
    selectivelyDisclosable: CLAIMS,
  });
  const presentation = await holder.present({
    credentialId: credential.credentialId,
    verifierId: AUD,
    nonce: NONCE,
    disclose: ["age_over_18"],
    now: NOW,
  });

  const fresh = await writeCache(issuer, NOW, 3600);
  const ok = await runCli(presentation, fresh);
  assert.equal(ok.code, 0);
  assert.equal(ok.json.ok, true);
  assert.equal(ok.json.disclosureCount, 1);

  issuer.revoke(credential.status.idx);
  const revoked = await writeCache(issuer, NOW, 3600);
  const denied = await runCli(presentation, revoked);
  assert.equal(denied.code, 4);
  assert.equal(denied.json.code, "status_revoked");

  const stale = await writeCache(issuer, NOW - 10_000, 60);
  const old = await runCli(presentation, stale);
  assert.equal(old.code, 3);
  assert.equal(old.json.code, "status_stale");
});

async function writeCache(issuer: TestIssuer, fetchedAt: number, maxAge: number): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "l1w-"));
  const token = await issuer.statusListJwt(NOW, maxAge);
  await writeFile(path.join(dir, "jwks.json"), JSON.stringify({ issuers: { [issuer.iss]: issuer.jwks } }));
  await writeFile(
    path.join(dir, "status.json"),
    JSON.stringify({ lists: { [issuer.statusUri]: { token, fetchedAt, maxAge } } }),
  );
  await writeFile(path.join(dir, "transaction.json"), JSON.stringify({ aud: AUD, nonce: NONCE, now: NOW, vct: VCT }));
  return dir;
}

function runCli(presentation: string, cache: string): Promise<{ code: number; json: Record<string, unknown> }> {
  const cli = fileURLToPath(new URL("../src/l1w.js", import.meta.url));
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, "verify", presentation, "--offline", "--cache", cache], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (!stdout) {
        reject(new Error(`cli produced no stdout (exit ${code}): ${stderr}`));
        return;
      }
      resolve({ code: code ?? 1, json: JSON.parse(stdout) as Record<string, unknown> });
    });
  });
}
