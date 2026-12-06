import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { deflateSync } from "node:zlib";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { base64UrlToBytes, bytesToBase64Url } from "../src/encoding.js";
import { WalletError } from "../src/errors.js";
import { assertStatusFetchURL } from "../src/sdjwt/verify.js";
import { MAX_INFLATED_BYTES, inflateZlib } from "../src/zlib.js";
import { encodeStatusList, packStatusBits, readPackedBit, statusAt } from "../src/status/list.js";

describe("status list", () => {
  it("packs 1-bit statuses from the least significant bit", () => {
    const packed = packStatusBits([0, 1, 0, 0, 0, 0, 0, 0, 1]);
    assert.deepEqual([...packed], [0x02, 0x01]);
    assert.equal(readPackedBit(packed, 1), 1);
    assert.equal(readPackedBit(packed, 0), 0);
    assert.equal(readPackedBit(packed, 8), 1);
  });

  it("round-trips a zlib status list", async () => {
    const lst = await encodeStatusList([0, 0, 1, 0]);
    assert.equal(await statusAt(lst, 2), 1);
    assert.equal(await statusAt(lst, 0), 0);
  });

  it("inflates the draft-ietf-oauth-status-list-21 example byte string", async () => {
    const raw = await inflateZlib(base64UrlToBytes("eNrbuRgAAhcBXQ"));
    assert.deepEqual([...raw], [0xb9, 0xa3]);
  });

  it("inflates the shared TypeScript zlib vector", async () => {
    const file = path.join(repoRoot(), "testdata", "status", "zlib-ts.json");
    const vector = JSON.parse(readFileSync(file, "utf8")) as { plainBase64Url: string; zlibBase64Url: string };
    const inflated = await inflateZlib(base64UrlToBytes(vector.zlibBase64Url));
    assert.equal(bytesToBase64Url(inflated), vector.plainBase64Url);
  });

  it("requires https for a status fetch", () => {
    assert.doesNotThrow(() => assertStatusFetchURL("https://issuer.example.test/status"));
    assert.throws(() => assertStatusFetchURL("http://example.com/status"), (error: unknown) => error instanceof WalletError && error.code === "malformed");
    assert.throws(() => assertStatusFetchURL("http://127.0.0.1/status"), (error: unknown) => error instanceof WalletError && error.code === "malformed");
    assert.throws(() => assertStatusFetchURL("http://localhost:8080/status"), (error: unknown) => error instanceof WalletError && error.code === "malformed");
    assert.throws(() => assertStatusFetchURL("http://localhost.example/status"), (error: unknown) => error instanceof WalletError && error.code === "malformed");
  });

  it("rejects a status list that inflates past the size cap", async () => {
    const bomb = deflateSync(Buffer.alloc(MAX_INFLATED_BYTES + 1));
    const lst = bytesToBase64Url(bomb);
    await assert.rejects(
      () => statusAt(lst, 0),
      (error: unknown) => error instanceof WalletError && error.code === "malformed",
    );
  });
});

function repoRoot(): string {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 8; i += 1) {
    if (existsSync(path.join(dir, "testdata", "status", "zlib-ts.json"))) return dir;
    dir = path.dirname(dir);
  }
  throw new Error("repo root not found");
}
