# Security

Last1 wallet is a holder library. The device is the only place a holder private key should exist.

## Keys

TypeScript holder keys are software ML-DSA-65 keys from `@noble/post-quantum`. WebCrypto has no ML-DSA, so the 32-byte seed is stored as bytes and cannot be marked non-extractable. The public AKP JWK (`kty`, `alg`, `pub`) is what the issuer puts in `cnf.jwk`. The test issuer rejects any JWK that contains `d` or `priv`.

A holder key is created for one credential and presented to one verifier, once. Backup bundles and fixture server dumps do not contain holder private keys. Restore creates a new device key and marks the credential `needs re-issue`. Until a new credential is issued to that key, `present` fails.

Swift device keys are Secure Enclave ML-DSA-65 (`SecureEnclave.MLDSA65`). The access control is `.privateKeyUsage` and `.userPresence`, with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. The keychain stores the enclave key reference (`dataRepresentation`), not the 32-byte seed. `simulatorFallbackKeyBytes` throws on a device build. The iOS simulator has no Secure Enclave, so that build uses CryptoKit `MLDSA65` and records the backend as `simulatorSoftwareFallback`. Credentials issued from that fallback must set `holder_binding` to `software`. A macOS or device build does not take that branch. The cross-language test uses an explicit software key because a Secure Enclave key cannot be moved into the TypeScript process. See `docs/SECURE_ENCLAVE_MANUAL_TEST.md` for the device check.

## Vault and backup

The local vault is AES-256-GCM, blob version 2. A passphrase uses PBKDF2-SHA256 with 600,000 iterations. Swift derives that key with CommonCrypto `CCKeyDerivationPBKDF`. A passkey uses HKDF-SHA256 over the PRF output (at least 32 bytes). A lower iteration count is rejected so a blob cannot ask the library to weaken the KDF. The version, KDF, salt, and iteration count are AES-GCM additional data. Creating a vault when one already exists throws `vault_exists`. Replacing one is a separate call that deletes the current blob first. Swift `EncryptedVault` uses that blob. The Swift credential store keeps its AES key in the Keychain under the fixed account `record-key`. Each sealed record binds its id as AES-GCM additional data. The database file uses `NSFileProtectionComplete`. The status-list cache directory uses complete-until-first-user-authentication.

The backup key is separate. It is HKDF-SHA256 from a 24-word BIP-39 seed. The phrase is not written into the bundle. Wrong phrases fail AES-GCM authentication. Swift backup export and restore use the same bundle. A restored credential is marked `needs re-issue` and `present` fails until a new credential is issued. The version 2 file the user saves in Files is sealed with the phrase seed under HKDF info `last1-wallet-backup-v2`. Its additional data binds the format version and the wallet id. Restore does not replace a wallet already on the device. The iOS wallet's Face ID unlock wraps the store key with Secure Enclave ML-KEM-768 on this iPhone. It is not a way to open the backup file on a new phone.

## Status lists

Offline verification uses a cache of the issuer JWKS and the status-list JWT. A list older than its stored max-age is `status_stale`. A fresh list with bit `1` is `status_revoked`. Inflation is capped at 1,048,576 bytes and checks the zlib header and Adler-32. The Swift output buffer grows until that cap or until the stream ends. The CLI path `l1w verify --offline` has no HTTP client. An offline library call does not use `fetch` or `URLSession`. An online fetch requires `https`. Swift tests can set an internal flag for `http://127.0.0.1` or `http://localhost`. The TypeScript verifier does not offer that flag. The `sd-jwt` profile rejects a credential that carries `holder_binding` or `status`.

## Test issuer

`TestIssuer` is for tests and vector generation. Its signing key is extractable so a test can dump it and show that the issuer key still cannot sign a valid KB-JWT for the holder's `cnf` key. Do not use it for real people, and do not point it at a production issuer. The Last1 vector file stores those fixture JWTs as separate segments. They are signed for `example.test` and do not grant access to any service.

Fixtures use obvious example names and `example.test` hosts. Do not put real personal data in vectors, logs, or backups.

## Logging

Do not log presentations, disclosures, vault passphrases, recovery phrases, PRF output, or private JWKs. Tests that fail should assert on error codes rather than printing a server dump.

## Reporting a vulnerability

Report privately. Do not open a public GitHub issue for a suspected key-handling, disclosure, or credential bug.

1. [GitHub private vulnerability reporting](https://github.com/Last-1-Enterprises/last1-wallet/security/advisories/new) (Security Advisories). Prefer this so the maintainers can coordinate a fix before anything is public.
2. Email [security@last1.id](mailto:security@last1.id), the same contact as [Last1 ID responsible disclosure](https://last1.id/security/responsible-disclosure). Include a short description, how to reproduce it, and the impact you believe it has. Do not attach exploit code that could harm users.

We acknowledge reports sent in good faith and coordinate disclosure timing before any public write-up.

## Out of scope for this tree

This repository does not verify App Attest and does not hold production holder private keys. The iOS app is a public OAuth client of `https://auth.last1.id` and fetches status lists over HTTPS. Hardware binding is a string the issuer copies into the credential. The TypeScript holder only sets `software`. Verifiers that check Last1 presentations need JOSE ML-DSA-65 (RFC 9964).
