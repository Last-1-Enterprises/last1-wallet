# M2.2 presentation QR

The holder builds an SD-JWT VC presentation and shows it as a QR code. Verifier mode reads that code and checks it with no network call. The SD-JWT itself is unchanged. `scripts/cross-language.mjs` already checks that a Swift presentation verifies in TypeScript and the other way around.

## What is revealed

The disclosure picker starts with every optional claim off. The issuer-signed fields stay in the presentation because the signature covers them: credential type, issuer, subject, confirmation key, status, and holder binding. Optional claims are the SD-JWT disclosures. A claim is included only after the person turns it on.

`cnf`, `sub`, and the status index are the same across verifiers until batch issuance lands. They come from the one issued credential. A fresh presentation means a new nonce and the audience the verifier supplied.

The presentation is not written to the store, the backup, or the log. The verifier request expires after 120 seconds. The holder will not sign an expired request. The verifier uses that same limit for the key-binding `iat`.

The holder key signs the key-binding JWT off the main thread. On a device that signature asks for Secure Enclave user presence. The simulator uses the software fallback.

While the app is not the active scene, the presentation QR, the verifier request, and a verifier result are covered, the same way the recovery phrase is covered.

## Request, then presentation

The verifier creates the challenge. It stores a stable audience for this install in the excluded store directory, and it creates a new 16-byte nonce for each request. The request is one QR frame:

```
L1R1.<base64url JSON>
```

The JSON object has `aud`, `exp`, and `nonce`. The same values are also shown as a shorter typed code, in groups of four, for the case when the camera is unavailable. The holder screen calls `aud` the verifier ID. It is an opaque install identifier, not a name.

An unsigned request QR is not authenticated. The present screen says "claims to be" that id. Someone who relays that code can collect a presentation for that nonce and verifier ID. A signed request sets the presentation audience to the pinned `client_id`. See `docs/M2_4_BACKUP.md`. The holder checks the verifier ID on both screens before signing. The nonce still works only once, and only on the verifier that issued it.

The holder scans that code or types it. The holder shows the verifier ID before signing. Show QR is a separate step. The key-binding JWT uses that nonce and that audience. The holder does not invent the nonce.

The verifier keeps the nonces it issued in memory. It marks a nonce used, on the shared book, before the presentation check starts. A failed check does not make that nonce usable again. The holder scans a new request. A replay, a nonce this verifier did not issue, and an expired request are rejected. The set is not written to disk. Restarting the app drops open requests. New request replaces the code on screen. A used or expired request is replaced on its own.

The presentation QR is separate from the request QR:

```
L1Q1.<index>.<count>.<base64url>
```

`L1Q1` is version 1. `index` is 0-based. `count` is the number of frames, from 1 to 128. The base64url text is one slice of the zlib-compressed UTF-8 presentation. Slices are 180 bytes except the last. An ML-DSA-65 presentation compresses to about 13 KiB, about 74 frames. The zlib data is the same wrapper the status list uses: a 2-byte header, raw DEFLATE, and an Adler-32 trailer.

The holder animates the frames. The verifier accepts them in any order and waits while a frame is missing. A repeated frame with the same bytes is ignored. A frame this codec does not understand is ignored and does not clear frames already collected. A payload that is not zlib is rejected and does not clear frames already collected. A different count, or a different copy of the same index, is a conflict: the scanner clears the frames collected so far and the person starts that scan over. The reassembled text is the SD-JWT presentation.

## Trust

Verification does not trust keys stored on credentials in this wallet. The issuer allow-list is `Trust/issuers.json` in Last1WalletCore. Each real entry is an `iss`, a `kid`, and the pinned ML-DSA-65 AKP `pub`. A row with `placeholder: true` is loaded and then ignored. The bundled file pins production last1.id as `https://auth.last1.id` with the published last1 / cred / mldsa65 / v1 name. The app does not invent a key.

A debug build also trusts one fixed test issuer, `https://example.test`, used only by the simulator test credential. That key is a software ML-DSA-65 key from a fixed 32-byte seed. Release builds do not include it.

The status list is a signed `statuslist+jwt`. Refresh downloads it from the issuer's published status URI, checks the signature against every pinned key for that issuer whose `kid` matches the token, and stores the token with the time it was fetched. That file is in the excluded store directory. It is not part of the backup bundle. Verification never starts that download. Refresh also reads each pinned issuer's status list index (`statusIndex` in `Trust/issuers.json`, `GET /statuslists`) and downloads every list it names, so a phone that holds no credentials of its own can still check any Last1 credential offline. Index entries that are not https on the issuer's origin under `/statuslists/` are dropped, and a failed index fetch is skipped. An offline check uses only the stored list. A missing list is rejected. A list signed by a different key is rejected. Verifier mode reads a list past its `ttl` until the list's signed `exp` (7 days after `ttl` on last1.id): a set bit is revoked, and a clear bit shows `not revoked as of N ago (offline list)`. A list past its `exp` is reported as not checked, with its age, and still shows only the disclosed claims.

The person types the credential type the verifier expects. The app does not copy it from a credential on this device.

The status line is `valid`, `revoked`, `not revoked as of N ago (offline list)`, or `not checked (stale cache, N seconds old)`. A revoked result shows the revoked status and does not show claims. A bad signature, `alg: none`, any algorithm other than ML-DSA-65, a tampered disclosure, a wrong nonce or audience, an unknown nonce, a replayed nonce, or an expired presentation is rejected and the claims are not shown.

The result stays in memory for that screen. It is not stored and not logged.

## Backup temp files

A new backup is written to an empty file in the excluded `store` directory with complete file protection, then the bytes are written, then the file is moved onto `export/backup-bundle.json`. Launch deletes leftover `.backup-bundle.*.json` files. The finished `backup-bundle.json` is not one of those names.
