import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { entropyToMnemonic, mnemonicToSeed } from "../src/backup/bip39.js";

describe("BIP-39", () => {
  it("matches the published 24-word all-zero vector", async () => {
    const mnemonic = await entropyToMnemonic(new Uint8Array(32));
    assert.equal(
      mnemonic,
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    );
    const seed = await mnemonicToSeed(mnemonic);
    assert.equal(
      Buffer.from(seed).toString("hex"),
      "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840",
    );
    const withPassphrase = await mnemonicToSeed(mnemonic, "TREZOR");
    assert.equal(
      Buffer.from(withPassphrase).toString("hex"),
      "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8",
    );
  });

  it("matches the published 12-word all-zero vector", async () => {
    const mnemonic = await entropyToMnemonic(new Uint8Array(16));
    assert.equal(mnemonic, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
    const seed = await mnemonicToSeed(mnemonic);
    assert.equal(Buffer.from(seed).toString("hex"), "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4");
  });
});
