#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import path from "node:path";
import { parseArgs } from "node:util";
import { pathToFileURL } from "node:url";
import { isWalletError, verifyPresentation, type OfflineCache, type PublicJwk } from "@last1/wallet-core";

type TransactionFile = { aud?: string; nonce?: string; now?: number; vct?: string };

export async function run(argv: string[]): Promise<{ code: number; result: Record<string, unknown> }> {
  let values: { offline?: boolean; cache?: string; aud?: string; nonce?: string; now?: string; vct?: string };
  let positionals: string[];
  try {
    const parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        offline: { type: "boolean", default: false },
        cache: { type: "string" },
        aud: { type: "string" },
        nonce: { type: "string" },
        now: { type: "string" },
        vct: { type: "string" },
      },
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (error) {
    return fail(1, "malformed", error instanceof Error ? error.message : "could not parse arguments");
  }

  if (positionals[0] !== "verify" || !positionals[1]) {
    return fail(1, "malformed", "usage: l1w verify <presentation> --offline --cache <dir> --vct <type>");
  }
  if (values.offline !== true) {
    return fail(1, "malformed", "this verifier only runs with --offline and a cache directory");
  }
  if (!values.cache) return fail(1, "malformed", "--cache is required");

  try {
    const cacheDir = values.cache;
    const jwksFile = JSON.parse(await readFile(path.join(cacheDir, "jwks.json"), "utf8")) as {
      issuers: Record<string, { keys: PublicJwk[] }>;
    };
    const statusFile = JSON.parse(await readFile(path.join(cacheDir, "status.json"), "utf8")) as {
      lists: OfflineCache["statusLists"];
    };
    const transaction = JSON.parse(await readFile(path.join(cacheDir, "transaction.json"), "utf8")) as TransactionFile;
    const aud = values.aud ?? transaction.aud;
    const nonce = values.nonce ?? transaction.nonce;
    const vct = values.vct ?? transaction.vct;
    const now = values.now !== undefined ? Number(values.now) : transaction.now;
    if (!aud || !nonce || !vct || typeof now !== "number" || !Number.isFinite(now)) {
      return fail(1, "malformed", "aud, nonce, vct, and now must be set by flags or transaction.json");
    }
    const verified = await verifyPresentation(positionals[1], {
      expectedAud: aud,
      expectedNonce: nonce,
      expectedVct: vct,
      now,
      jwksByIssuer: jwksFile.issuers,
      cache: { jwksByIssuer: jwksFile.issuers, statusLists: statusFile.lists },
      offline: true,
    });
    return { code: 0, result: { ...verified } };
  } catch (error) {
    if (isWalletError(error)) return fail(exitCode(error.code), error.code, error.message);
    return fail(1, "malformed", error instanceof Error ? error.message : "verification failed");
  }
}

function fail(code: number, errorCode: string, message: string): { code: number; result: Record<string, unknown> } {
  return { code, result: { ok: false, code: errorCode, message } };
}

function exitCode(code: string): number {
  if (code === "status_stale") return 3;
  if (code === "status_revoked") return 4;
  if (code === "cache_miss") return 2;
  return 1;
}

const invokedDirectly = process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  const outcome = await run(process.argv.slice(2));
  process.stdout.write(`${JSON.stringify(outcome.result)}\n`);
  process.exit(outcome.code);
}
