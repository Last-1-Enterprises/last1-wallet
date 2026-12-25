# Recovery pieces

Goal: a person can open their backup without the 24 words, and no company can open it, Last1 and Apple included.

## The three pieces

Each wallet makes a random 32-byte recovery key. Every version 2 backup file carries the backup seed sealed under that key. The key is split into three pieces and any two rebuild it:

1. **Last1 ID**, saved through `PUT /api/recovery-pieces/:set` and signed by the wallet's linked passkey. The server part is in last1.id, `docs/WALLET_RECOVERY.md`.
2. **A trusted person**, who scans it into their own Last1 Wallet (Me > Recovery > Keep a piece for someone).
3. **A printed card**, or the code copied by hand.

The 24 words open every backup as before. Last1 ID holds a piece but never the file. Apple holds the file but never a piece.

**An old iPhone** can show one code that holds the whole key (Me > Recovery > Move to a new iPhone). It needs Face ID or the passcode, hides when the app leaves the screen and after two minutes, and warns the person not to show it to anyone.

## Restore

Restore a backup > I don't have my words. The person adds two pieces by signing in to Last1 ID, scanning or typing. The sign-in only fetches the piece: it links no passkey, downloads no credential and stores no token. Last1 ID emails the person each time it hands its piece over. A restored wallet keeps the same key, so pieces already given out stay good.

## Replace all pieces

Makes a new key, writes a new backup, then deletes this wallet's older automatic backups once iCloud has uploaded the new one, and the piece at Last1 ID. A slow upload is remembered and finished on a later run. Old pieces still open files saved before that, such as one saved to Files by hand or a copy iCloud keeps under Recently Deleted. The seed stays the same, so someone who already opened an old file with old pieces could open a new file too. Two iPhones with the same wallet share a key only until one of them replaces it.

## Formats

All binary values are base64url unless noted.

- **Split:** Shamir over GF(256) with the AES polynomial, one random coefficient per byte. Piece `x` is `key + slope * x` for x = 1 (Last1 ID), 2 (person), 3 (card). Multiplication uses no tables and no branches on secret bytes. The slope is stored with the key so a piece can be shown again.
- **Codes:** `L1RP1-` (piece) or `L1RM1-` (move), then Crockford base32 in groups of five. A piece is `set(16) | x(1) | share(32) | check(4)`. A move code is `set(16) | key(32) | check(4)`. `check` is the start of SHA-256 over the prefix and body, for typing mistakes.
- **Set:** 16 random bytes that name one key. It is in the backup file, so a piece of another key is refused by name.
- **`recoveryWrap`** in the outer JSON: `{v: 1, set, salt, iv, ciphertext}`. The key is HKDF-SHA256(recovery key, salt, info `last1-wallet-recovery-v1`), AES-256-GCM seals the 64-byte seed, and the additional data is `last1-wallet-recovery-v1|<set>|<wallet id>`.
- **`recovery`** inside the sealed contents: the recovery key, who has pieces, and pieces kept for others. Older apps ignore both fields.

On the iPhone the same state is a record in the encrypted credential store. Never log a code.
