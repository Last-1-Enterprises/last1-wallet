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

The deployment target is iOS 18. Authorization uses `ASWebAuthenticationSession` with `Callback.https(host: "wallet.last1.id", path: "/oauth/callback")`, which requires iOS 17.4. The app has no `CFBundleURLTypes`. `id.last1.wallet:/oauth/callback` is reserved for a future private-use fallback and is not registered. Do not use `app.last1.wallet` as a scheme.

The entitlements already include `applinks:wallet.last1.id` and `webcredentials:wallet.last1.id` through `WALLET_PASSKEY_RP_ID`. Associated domains are already enabled for this App ID. Keep both entries.

The live `https://wallet.last1.id/.well-known/apple-app-site-association` already lists `A5TF9D2CT7.app.last1.wallet` under applinks with path `/*`. That covers `/oauth/callback`. No change to the file served for `wallet.last1.id` is required.

The create dialog does not send scopes. After the client exists, replace the scope list with only:

- `openid`
- `offline_access`
- `openid4vci:identity`

Do not include `credentials:issue`. `proof_of_age` is a credential claim, not an OAuth scope.

The wallet sends the scopes as `openid offline_access openid4vci:identity`. The token request sends `client_id=last1-wallet` and no client secret. The id_token `aud` is the slug.

## Operator

Last1 ID production must allow the public client id `last1-wallet`. Registration rejects a UUID-shaped App ID, so a developer cannot register this wallet's row id as their slug. This repository does not change production.

## Issuer keys

Issuer trust lives in `swift/Last1WalletCore/Sources/Last1WalletCore/Trust/issuers.json`. `verifiers.json` is the OpenID4VP verifier list. The issuer signing keys are not verifier keys.

The id_token is checked as RS256 against the live JWKS at `https://auth.last1.id/.well-known/jwks.json`, fetched over TLS. The token `kid` must be one of the pinned kids, and the live key's thumbprint must match the pin for that kid. `iss`, `aud` (the client id), `exp`, `iat`, and `nonce` are checked. A kid that is not pinned, or a pinned kid whose live key does not match the thumbprint, fails with `issuer_key_unpinned` and the message "Please update Last1 Wallet".

Fetched live on 2026-11-18. The JWKS has one public signing key:

| Field | Value |
| --- | --- |
| kid | `last1-prod-rs256-v1` |
| alg | `RS256` |
| use | `sig` |
| kty | `RSA` |
| e | `AQAB` |
| thumbprint | `y-2os_UQyvyQy0mpbl_WCnP-94q73uXniilf7fgczfs` |

The thumbprint is the RFC 7638 SHA-256, base64url, of `{"e":"AQAB","kty":"RSA","n":"<modulus>"}` with no whitespace. `kid` and the thumbprint are different strings. The modulus is the public `n` value in `oauth_jwks`.

`GET https://auth.last1.id/.well-known/jwt-vc-issuer` returned `keys: []` on that date. Fetched live on 2026-12-05, it publishes one ES256 key, pinned in `issuers.json`:

| Field | Value |
| --- | --- |
| kid / thumbprint | `b2t2Qb5krscahEL4deUCVf4TLYy2zLjlDpGGt-Xkcrc` |
| crv | `P-256` |
| x | `UDgR1WrpME4JAwh0yt6QZN62rWFa5NAFXcuLORPFhvA` |
| y | `k_DpnzW15EpNhQX1znNyw_tHf9vCyzEOx7JzXXBQdCo` |

The kid is the RFC 7638 thumbprint of `{"crv","kty","x","y"}`, so the two strings match.

## Rotation

Ship the next kid in the app before the server signs with it.

1. Publish the next public key in the JWKS beside the current key. Do not sign with it yet. Keep only public members (`kty`, `alg`, `use`, `kid`, `n`, `e`). Do not print or commit a private key.
2. Ship an app update that pins the new kid and thumbprint and still pins the current kid. Update the constants in `IssuerTrustTests`.
3. After that app is available, switch the server to the new kid.
4. Later, ship an app that drops the old kid, then remove the old key from the JWKS.

A token whose kid is not pinned fails closed until the user updates the app. Do not switch the server to a kid the current app does not pin.

The credential key rotates the same way: publish the next ES256 key in `jwt-vc-issuer` beside the current one, ship an app that pins both, then switch signing. Status list URLs are per list. Leave `statusURI` empty.
