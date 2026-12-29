# Last1 Wallet client registration

The Last1 Wallet iOS app is an ordinary public native client of `https://auth.last1.id`. Register it in the developer console the same way as any third party. This change does not register the client, and it does not change production.

The wallet sends the slug `last1-wallet` as OAuth `client_id`. That value is `WALLET_OAUTH_CLIENT_ID` in `ios/Last1Wallet/Config/Signing.xcconfig`, copied into Info.plist as `Last1OAuthClientID`. If the built value is empty, the app uses `last1-wallet`. The app does not hardcode a row UUID.

Do not give this client a secret. It is a public client and uses PKCE S256.

## What to enter

Sign in and open App clients. Choose Create app client.

| Field | Value |
| --- | --- |
| App ID | `last1-wallet` |
| Display name | `Last1 Wallet` |
| Redirect URIs | `https://wallet.last1.id/oauth/callback` |
| Client kind | Public native |
| Visibility | Private |

The redirect is an https universal link on `wallet.last1.id`, which is a Last1 ID host. The bundle id stays `app.last1.wallet`. The app does not register `app.last1.wallet` as a URL scheme.

The deployment target is iOS 26. Authorization uses `ASWebAuthenticationSession` with `Callback.https(host: "wallet.last1.id", path: "/oauth/callback")`, which requires iOS 17.4. The only URL scheme in `CFBundleURLTypes` is `otpauth`, for two-factor setup links; it is never an OAuth redirect. `id.last1.wallet:/oauth/callback` is reserved for a future private-use fallback and is not registered. Do not use `app.last1.wallet` as a scheme.

The entitlements include `applinks:wallet.last1.id` through `WALLET_PASSKEY_RP_ID`. Associated domains are already enabled for this App ID. Keep the applinks entry. The entitlements also include `webcredentials:wallet.last1.id`: iOS refuses an `ASWebAuthenticationSession` with an https callback unless the app has webcredentials for the callback host, and reports it as `canceledLogin` before any sheet opens (App Review hit this on iOS 27.2.1). The apple-app-site-association file already lists the app under `webcredentials`. The wallet still does not register a platform passkey.

The live `https://wallet.last1.id/.well-known/apple-app-site-association` already lists `A5TF9D2CT7.app.last1.wallet` under applinks with path `/*`. That covers `/oauth/callback`. No change to the file served for `wallet.last1.id` is required.

The create dialog does not send scopes. After the client exists, replace the scope list with only:

- `openid`
- `offline_access`
- `openid4vci:identity`

Do not include `credentials:issue`. `proof_of_age` is a credential claim, not an OAuth scope.

The wallet sends the scopes as `openid offline_access openid4vci:identity`. The token request sends `client_id=last1-wallet` and no client secret. The id_token `aud` is the slug. Last1 ID must treat this client as lattice-capable.

## Operator

Last1 ID production must allow the public client id `last1-wallet`. Registration rejects a UUID-shaped App ID, so a developer cannot register this wallet's row id as their slug. This repository does not change production.

## Issuer keys

Issuer trust lives in `swift/Last1WalletCore/Sources/Last1WalletCore/Trust/issuers.json`. `verifiers.json` is the OpenID4VP verifier list. The issuer signing keys are not verifier keys.

The id_token is checked as ML-DSA-65 (RFC 9964) against a raw public key pinned in `oauth_jwks`. JOSE `alg` must be `ML-DSA-65` or `ML-DSA-87`. JWK `kty` is `AKP` with `pub`. RSA, elliptic-curve, EdDSA, HS*, and `alg=none` are rejected. The token `kid` must be a pinned kid. Verification uses the pinned `pub` bytes with CryptoKit. It does not trust a live JWKS fetch. `iss`, `aud` (the client id), `exp`, `iat`, and `nonce` are checked. A kid that is not pinned fails with `issuer_key_unpinned` and the message "Please update Last1 Wallet".

Production last1.id OAuth is pinned as kid `last1-mldsa65` (`unpublished: false`). The row stores the full 1952-byte `pub` and its RFC 7638 thumbprint. Live JWKS on 2026-12-06 still serves RSA `last1-prod-rs256-v1`. Ship this app, then deploy last1.id so it signs with this public key. Production signs nothing yet. Never print or commit a private seed.

Tests use a separate noble ML-DSA-65 key in `swift/Last1WalletCore/Tests/Last1WalletCoreTests/OAuthVectors/oauth-mldsa65-id-token.json`. That TEST key is not in `issuers.json` and is not trusted in release builds.

Pinned production OAuth key:

| Field | Value |
| --- | --- |
| kid | `last1-mldsa65` |
| alg | `ML-DSA-65` |
| use | `sig` |
| kty | `AKP` |
| pub | 1952-byte ML-DSA-65 public key in `oauth_jwks` |
| thumbprint | `jvtvJTxjUefN5iVa5503I61MxuNAtKy7aU5Ahox7ZgU` |
| unpublished | `false` |

Production last1.id SD-JWT VC is pinned in `issuers.json` (`placeholder: false`). Fetched live on 2026-12-07 from `https://auth.last1.id/.well-known/jwt-vc-issuer`. Issuer `https://auth.last1.id`. The published name is assembled as last1 / cred / mldsa65 / v1. The row stores the 1952-byte ML-DSA-65 `pub` and the RFC 7638 digest of `alg`, `kty`, and `pub`. This wallet does not pin ES256 or P-256 credential keys.

Pinned production credential key:

| Field | Value |
| --- | --- |
| iss | `https://auth.last1.id` |
| kid | last1 / cred / mldsa65 / v1 |
| alg | `ML-DSA-65` |
| kty | `AKP` |
| pub | 1952-byte ML-DSA-65 public key in `issuers` |
| digest | RFC 7638 of `alg`/`kty`/`pub` on that row |
| placeholder | `false` |

## Rotation

Ship the next kid in the app before the server signs with it.

1. Publish the next public key in the JWKS beside the current key. Do not sign with it yet. Keep only public members (`kty`, `alg`, `use`, `kid`, `pub`). Do not print or commit a private key.
2. Ship an app update that pins the new kid and digest and still pins the current kid. Update the `issuers.json` row. The tests recompute the digest from `pub`.
3. After that app is available, switch the server to the new kid.
4. Later, ship an app that drops the old kid, then remove the old key from the JWKS.

A token whose kid is not pinned fails closed until the user updates the app. Do not switch the server to a kid the current app does not pin.

The credential key rotates the same way: publish the next ML-DSA-65 AKP key in `jwt-vc-issuer` beside the current one, ship an app that pins both, then switch signing. Status list URLs are per list. Leave `statusURI` empty.
