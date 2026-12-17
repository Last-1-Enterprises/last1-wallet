# Last1 Wallet

Two libraries, one TypeScript and one Swift, plus a shared test-vector suite and an iOS app shell. A person's device holds its own ML-DSA-65 key and presents a selectively disclosed SD-JWT VC that a verifier can check with no network calls.

This is the source for the holder and verifier cores. It does not change Last1 production or the published `@last1id/*` packages. The iOS app is a public OAuth client of `https://auth.last1.id`. Verifiers that check Last1 presentations need JOSE ML-DSA-65 (RFC 9964, formerly draft-ietf-cose-dilithium-11). `@last1/wallet-core` is not published to npm. Report vulnerabilities privately through [GitHub security advisories](https://github.com/Last-1-Enterprises/last1-wallet/security/advisories/new) or `security@last1.id`. See [SECURITY.md](SECURITY.md).

## Specifications

The TypeScript core implements these texts:

| Spec | Version used here |
| --- | --- |
| SD-JWT | [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901), November 2025 |
| SD-JWT VC | [draft-ietf-oauth-sd-jwt-vc-26](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/26/), 6 November 2026 |
| Token Status List | [draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/21/), 21 June 2026 (IESG, RFC Editor queue as of 12 November 2026) |
| Holder identifier | `did:jwk` community draft, canonical public JWK member order `kty`, `alg`, `pub` |
| JOSE ML-DSA | [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) (formerly draft-ietf-cose-dilithium-11). Compact JWS `alg` is `ML-DSA-65`. JWK `kty` is `AKP`. |
| Issuer `kid` | JWK thumbprint, [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) |
| Recovery phrase | [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) English wordlist, 24 words |

Profile choices that are not fixed by those documents are listed under "Spec questions" below.

## Layout

```
/vectors                 shared JSON vectors and a JSON Schema
/ts/packages/core        TypeScript holder and verifier (@last1/wallet-core)
/ts/packages/cli         l1w verify <presentation> --offline --cache <dir>
/swift/Last1WalletCore   Swift holder library (iOS 26+, macOS 26+)
/swift/CrossCheck        macOS tool for the cross-language check
/ios/Last1Wallet         SwiftUI wallet shell (iOS 26+). See docs/M2_APP.md
/.github/workflows       Node 22, Playwright, and iOS simulator CI
```

## Algorithms

- Holder and issuer signatures: ML-DSA-65 only (RFC 9964). `alg: none`, RSA, elliptic-curve, and any other alg are rejected. Compact JWS `alg` is `ML-DSA-65`. Public JWKs are `kty: AKP` with a 1952-byte `pub`. Signatures are 3309 bytes. `priv` is the 32-byte seed, not the expanded secret. `ctx` is empty.
- TypeScript holder keys: software ML-DSA-65 via `@noble/post-quantum`. Browsers' WebCrypto has no ML-DSA, so the seed is stored in IndexedDB and cannot be marked non-extractable. Node tests use the same software keys in memory. `extractable` is always `true` and `nonExportable` returns `false`. Swift device keys are Secure Enclave ML-DSA-65 (`SecureEnclave.MLDSA65`), one per credential, with user presence and `.privateKeyUsage`, stored `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. The iOS simulator has no Secure Enclave, so that build uses CryptoKit `MLDSA65` software keys, records the backend as `simulatorSoftwareFallback`, and credentials issued from them must set `holder_binding` to `software`. A device or macOS build does not take that branch.
- Credential: SD-JWT VC. Header `typ` is `dc+sd-jwt` and `alg` is `ML-DSA-65`. `_sd_alg` is `sha-256`. Always-present claims are `vct`, `iss`, `sub`, `iat`, `exp`, `jti`, `cnf.jwk` (AKP), `status.status_list` (`idx`, `uri`), and the Last1 claim `holder_binding` (`hardware` or `software`). Salts are 16 bytes (128 bits).
- Key binding JWT: `typ` `kb+jwt`, claims `iat`, `aud` (a single string), `nonce`, and `sd_hash` over the issuer JWT and the selected disclosures, including the trailing `~` from RFC 9901 section 4.3.1.
- A fresh holder key, in `did:jwk` form, is created for each credential. The holder will not present one credential twice, and it will not reuse a holder key, salt, credential id, or status index.
- Status lists: `typ` `statuslist+jwt`, `bits` 1, DEFLATE in the RFC 1950 ZLIB wrapper (2-byte header, raw DEFLATE, Adler-32). `0` is valid and `1` is revoked. Inflation stops at 1,048,576 bytes. Filling that buffer before the stream ends is an error. The Swift compressor grows its output buffer until the stream ends, and inflation grows until the cap. The cache stores `fetchedAt` and `maxAge`. A signed `ttl` overrides that cache value, matching draft 21 section 8.2. A list older than the winning duration fails as `status_stale` and is not treated as a successful check. With `acceptListUntilExp` (offline only), a list past that duration but before its signed `exp` is still read: a set bit is revoked and a clear bit is `valid_as_of`, reported with the list's age. The iOS verifier mode sets it. Equality with the duration is still fresh. Offline verification does not call the network. An online verifier refetches a stale list once. Online fetches require `https`. The Swift status-list cache directory uses complete-until-first-user-authentication. Zlib and base64url helpers are `@_spi(Testing)`, not the default public surface.
- Verifier: `expectedVct` is required. A different `vct` is `vct_mismatch`. `cnf` must be in the issuer payload. A disclosure named `cnf` is rejected. Last1 issuer JWTs must include `kid`. The `sd-jwt` profile is only for the RFC 9901 Appendix A.3 vector: it skips the Token Status List and `holder_binding` checks, and it accepts a missing `kid` only when that issuer's JWKS has exactly one key. If the credential carries `holder_binding` or `status`, `sd-jwt` fails with `profile_mismatch`. Do not use `sd-jwt` for a Last1 credential. The nonce-replay hook runs only after every other check has passed. Online status fetches require `https`. The Swift test target can set an internal flag for `http://127.0.0.1` and `http://localhost`. That flag is not on the public initializer.
- Local vault: AES-256-GCM, blob version 2. The header (`v`, `kdf`, `salt`, `iterations`) is AES-GCM additional data. The passphrase path is PBKDF2-SHA256 with 600,000 iterations. Swift uses CommonCrypto `CCKeyDerivationPBKDF` for that step. The passkey path is HKDF-SHA256 over the PRF output. `createWithPassphrase` and `createWithPrf` refuse to replace an existing blob (`vault_exists`). `replaceWithPassphrase` and `replaceWithPrf` delete it first. Swift `EncryptedVault` reads and writes that same blob. The Swift credential file uses GRDB and AES-GCM. The record key is a Keychain item named `record-key`, and each record's additional data is its id. The database file uses `NSFileProtectionComplete`.
- Backup bundle: credentials and metadata only, AES-256-GCM. The key is HKDF-SHA256 from a 24-word BIP-39 phrase (the BIP-39 seed is the HKDF input). Holder private keys are not in the bundle. Restore creates new device keys and marks each credential `needs re-issue`. Swift export and restore use the same bundle. The iOS wallet does not open that file with a platform passkey.

The TypeScript API surface is `issue` (test issuer only), `present`, `verify`, status, an IndexedDB keystore, the encrypted vault, and backup export/restore. The test issuer exists so tests and vectors can be produced. It refuses a holder private key.

## Tests

```bash
npm ci
npm test
npx playwright install --with-deps chromium webkit
npm run test:browsers
```

`npm test` builds the packages and runs the Node test runner. That covers acceptance tests 1, 2, 3, 4, 5, 7, and 8 on the TypeScript side, including `l1w verify --offline --vct`. Test 4 blocks `global fetch` and also refreshes a stale list online. Playwright covers the IndexedDB keystore and the IndexedDB vault in Chromium and WebKit.

Swift, from `swift/Last1WalletCore` on a Mac:

```bash
bash swift/ci-ios-test.sh
```

That copies `/vectors` into the test bundle and runs `xcodebuild test` on an available iPhone simulator. The Swift tests cover the shared vectors (Last1 ML-DSA-65 presentations, and RFC 9901 Appendix A.3 as `alg_invalid`), offline verification with a URL protocol that fails every request, an online refresh, negative KB-JWT cases, the decompression cap, a 250000 byte status list, acceptance tests 2, 3, 5, and 7, the shared backup and vault fixtures, and the simulator software-key fallback. The macOS job then runs `node scripts/cross-language.mjs`. That is acceptance test 1 in both directions, plus backup and vault round trips in both directions. The device half of test 6 is `docs/SECURE_ENCLAVE_MANUAL_TEST.md`.

Regenerate the Last1 presentation vectors after a deliberate format change:

```bash
npm run generate-vectors
```

CI does not regenerate them. It verifies the files in `/vectors`.

`kbJwt.test.ts` includes an independent lattice-only port of the Last1 ID presentation check. It is not Last1 ID source.

## Dependencies

Runtime dependencies of `@last1/wallet-core`:

| Package | License | Use |
| --- | --- | --- |
| @noble/post-quantum | MIT | ML-DSA-65 keygen, sign, and verify. Audited lattice implementation. Browser and Node holder keys are software keys because WebCrypto has no ML-DSA. |

`@last1/wallet-cli` has no extra runtime dependencies. Status-list compression uses the platform Compression Streams `deflate` format (ZLIB). AES-GCM for the vault and backup still uses WebCrypto.

Development dependencies:

| Package | License | Use |
| --- | --- | --- |
| typescript | Apache-2.0 | Compile |
| @types/node | MIT | Node types |
| ajv | MIT | Validate `/vectors` against the JSON Schema |
| @playwright/test | Apache-2.0 | Chromium and WebKit keystore tests |

Swift package dependency, pinned in `Package.resolved` to GRDB.swift 7.12.0 (`92a554cd0d5e8d67cb18993c6054e73fe42c066c`):

| Package | License | Use |
| --- | --- | --- |
| GRDB.swift | MIT | SQLite for the encrypted credential store |

The BIP-39 English wordlist is vendored from [bitcoin/bips](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt) (MIT) in `ts/packages/core/src/backup/wordlist.ts`.

## What is implemented

- Repository layout, Apache-2.0 license, this README, and `SECURITY.md`.
- CI for Node 22, Playwright (Chromium and WebKit), the Swift package, and the iOS app. See `.github/workflows/`.
- Shared vectors: RFC 9901 disclosure and reconstruct examples, the Appendix A.3 SD-JWT+KB presentation, and generated SD-JWT VC presentations (valid, revoked, stale, and an unlinkable pair). Compact JWTs are stored as header, payload, and signature segments. The tests join them before verification. The files contain public keys only.
- TypeScript issuer (test only), holder, verifier, status cache, IndexedDB and memory keystores, IndexedDB and memory vaults, and backup/restore. `omitKid` is not on the package export. A test file imports it from the issuer module.
- Swift Secure Enclave key store with a simulator-only software fallback, GRDB plus AES-GCM credential store, SD-JWT verification and presentation, a 1-bit status reader, `EncryptedVault` for the version 2 blob, and backup export/restore.
- CLI: `l1w verify <presentation> --offline --cache <dir>`. `vct` comes from `--vct` or `transaction.json`.

Acceptance tests:

1. TypeScript issues, Swift verifies and presents, TypeScript verifies. Then the reverse. This runs in the macOS CI job via `scripts/cross-language.mjs`. The holder private key stays in a mode `0600` temp file for the process that must sign, and the script deletes it.
2. Selective disclosure of `age_over_18` only. TypeScript and Swift. Swift blocks the network with a URL protocol.
3. Two verifiers, no shared subject, holder key, credential id, salt, or status index. TypeScript and Swift. Swift blocks the network with a URL protocol.
4. Offline verify with the network blocked, revoked index rejected, stale cache reported as `status_stale`, including the CLI. TypeScript replaces `global fetch` with a function that throws, and also tests one online refresh. Swift uses a `URLProtocol` that fails every request, then a protocol that serves one fresh list.
5. A fixture server dump, including the issuer private key and fixture env, cannot produce a KB-JWT that verifies under `cnf.jwk`. TypeScript and Swift. Swift blocks the network with a URL protocol.
6. Simulator: the software ML-DSA-65 fallback signs a 3309-byte signature and its seed is not in the database. Device: the manual procedure in `docs/SECURE_ENCLAVE_MANUAL_TEST.md`. CI does not run the device half.
7. Backup round trip with a 24-word phrase and with a PRF-derived key. TypeScript and Swift. Credentials return, new holder keys are created, and present is refused until re-issue. `vectors/backup/roundtrip.json` is the shared fixture. Its phrase is the BIP-39 test vector (23 times abandon, then art), labeled as public test data. The macOS job also restores a TypeScript bundle in Swift and a Swift bundle in TypeScript. Regenerate that fixture with `node scripts/generate-backup-vector.mjs` after `npm run build -w @last1/wallet-core`. CI does not regenerate it.
8. Every presentation file in `/vectors` validates in TypeScript. Last1 vectors must verify. RFC 9901 Appendix A.3 is a classical-signature example and is kept as a negative vector (`expect`: `alg_invalid`). The same files run in the Swift simulator tests. `vectors/backup/roundtrip.json` is a backup and vault fixture, not a presentation vector, and both languages open it.

Negative KB-JWT cases (wrong `aud`, wrong `nonce`, swapped disclosures so `sd_hash` does not match, expired `iat`, future `iat`) run in both languages.

## What remains

- The device half of test 6. CI cannot create a Secure Enclave key or satisfy user presence.
- JWS JSON Serialization from RFC 9901 section 8 (optional there).
- OpenID4VCI, App Attest, OIDC pairwise, guardian recovery, BLE, mdoc, and Android. Those are outside this milestone. The iOS app shell is `docs/M2_APP.md`. QR present and verify is `docs/M2_2_QR.md`. Passkey recovery, restore, and signing are still open.

## Spec questions

- `holder_binding` is a Last1 profile claim. It is always disclosed and is not registered by SD-JWT VC.
- `sub` is the credential's `did:jwk`. SD-JWT VC does not require `sub` to match `cnf`. This profile sets them as a pair so two verifiers do not see the same subject. The community `did:jwk` draft does not pin JSON member order. This profile uses `kty`, `alg`, `pub` and no whitespace.
- Draft 21's normative cache lifetime is the `ttl` claim, and it takes priority over HTTP `Cache-Control`. This library stores that duration as `maxAge` on the cache entry. When a list is fetched, `maxAge` comes from `ttl` if present, otherwise from HTTP `max-age`. Offline verification reports `status_stale` when `now - fetchedAt > maxAge`. That error code is ours. The draft does not name it.
- KB-JWT `iat` policy, which RFC 9901 leaves to the verifier: 60 seconds of future skew and a 600 second maximum age, both overridable.
- Disclosure JSON for credentials we issue is `JSON.stringify` with no extra whitespace. RFC 9901 allows other encodings. The digest is over the exact disclosure string. RFC example vectors are checked as published, not re-encoded.
- The TypeScript holder always sets `holder_binding` to `software`. It does not accept a hardware key. App Attest is out of scope, so this library does not try to prove a hardware binding.

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Contributing

Last-1-Enterprises/last1-wallet is published from Last1's internal wallet repository by an automated one-way export. Every change reaches it as a sync pull request. Issues and pull requests are welcome there. An accepted pull request is applied upstream and comes back in the next sync. Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).
