# Last1 for Chrome

Fills logins saved in Last1 Wallet on the iPhone into Chrome on a computer.
Passwords never leave the phone for storage: each fill is a sealed request
that the phone approves with Face ID. auth.last1.id passes sealed messages
along and can't read them. Protocol: `docs/DESKTOP_APPROVAL.md` in last1.id.

## What it does

- **Pairing.** Toolbar icon > Pair with my iPhone opens a page with a QR code.
  The iPhone Camera opens Last1 Wallet, which checks the code with Last1 and
  asks for Face ID. The code is a hash of the browser's ML-KEM-768 key, so it
  carries nothing secret; the phone refuses a key that doesn't match it.
- **Fill.** On an https login page, the L1 button offers "Ask my iPhone for
  this site's login". The phone shows the site (taken from the tab's address,
  never from the page) and, after Face ID, sends back the saved login for that
  site only.
- **Save.** After signing in with a login the phone doesn't have, Chrome offers
  to save it; the phone asks for Face ID before storing it.
- **Strong passwords** are made in the browser.
- Signup details and relay addresses stay iPhone-only for now.

Content scripts (`formlogic.js`, `content.js`) and icons are shared with the
Safari extension in `ios/Last1Wallet/Last1SafariExtension/Resources`.

## Build and load

```
npm ci
```
```
npm run build:chrome
```

Then open `chrome://extensions`, turn on Developer mode, choose Load unpacked
and pick `browser/chrome/dist`.

## Tests

- `npm run test:chrome`: crypto round trip and fixed vectors
  (`browser/chrome/test/vectors.json`, which the wallet's tests check too).
- `npm run test:browsers` includes `browser/chrome/test/extension.spec.mjs`,
  which loads the built extension in Chromium against a stand-in for
  auth.last1.id and the phone: pairing, an approved fill, a declined fill and a
  save.

## The wallet side

- **Me > Computers** lists paired computers; swipe to unpair (Last1 ID stops
  the computer's token at once).
- The pairing QR is `https://wallet.last1.id/pair?h=…&n=…`. The iPhone Camera
  opens it in the wallet (applinks cover `/*`); the in-app Scan button works too.
  Pairing asks for Face ID and refuses a key that doesn't match the QR's hash.
- **Login requests** open from the notification, or from Computers > Check
  login requests. Listing them needs Face ID (each call to Last1 ID is signed
  with the wallet's ML-DSA-65 passkey). A request that can't be opened with the
  computer's key, or is over two minutes old, is never shown. A fill lists only
  logins saved for that site and needs Face ID again; so does saving.
- Keys for paired computers stay in this iPhone's keychain, not in the 24-word
  backup. Erase this wallet removes them.
- Push: `aps-environment` is in the app's entitlements. Last1 ID sends
  "Login request" with the team APNs key when `APNS_*` is set on the server.

## Limits

- The phone must be online, and a request waits up to 2 minutes for it.
- Without push (server not configured, or notifications off), open Last1
  Wallet > Me > Computers > Check login requests.
- Chrome Web Store listing is not done yet.
