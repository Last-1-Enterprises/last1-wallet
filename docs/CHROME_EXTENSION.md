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
- **Fill.** On an https login page, the Last1 logo in the field offers "Ask my iPhone for
  this site's login". The phone shows the site (taken from the tab's address,
  never from the page) and, after Face ID, sends back the saved login for that
  site only.
- **Save.** After signing in with a login the phone doesn't have, Chrome offers
  to save it; the phone asks for Face ID before storing it. Chrome says it is
  waiting for the iPhone, then that the login is saved, or offers Try again.
- **Strong passwords** are made in the browser.
- **Forms.** On a signup or address form, "Fill my details" asks the phone.
  The person picks an AutoFill profile there, and only that one is sent.
- **Two-factor codes.** In a code box, "Fill my two-factor code" asks the phone
  for the current code. It is its own request, never sent along with a password.
- **Relay addresses.** Email fields on signup pages offer the ones in the list,
  and "Make a new address for this site", which the phone approves.
- **Accounts.** The popup lists sites, usernames and relay addresses once the
  person sends the list from the phone. Passwords and two-factor secrets are
  never in it. It is kept in the extension's own storage, which web pages and
  content scripts can't read, until the person removes it or unpairs. A page
  learns only about logins for its own site.
- **Trusted computer** (1.2.0, off by default). The person turns on "Trust this
  computer" in the wallet, with Face ID. New logins are then saved without
  asking: they wait at Last1 ID, sealed, and the wallet adds them the next time
  it opens (within 30 days). The accounts list also updates by itself. Filling
  still asks, and so does changing a saved password, so nobody at that computer
  can read a password or replace one.
- **Messages on the page** close by themselves after a few seconds and have an
  X. "Save this login?" stays until it is answered, so a new password isn't lost.
- **Waiting.** Once a minute the extension asks Last1 ID what is waiting:
  program milestones and Parley room alerts. The icon shows how many. Chrome
  notifications are off until the person turns them on, and don't name the
  program, because others may see the screen. Some browsers built on Chrome (Dia)
  can't ask from the toolbar popup, so the extension then opens a tab to ask.
- **Shortcut.** Alt+Shift+L opens the popup.

Forms, codes, new relay addresses and the list need a wallet that knows those
requests (the version after 1.3). An older one never shows them, and Chrome then
says to update. Notices need only auth.last1.id.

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
  auth.last1.id and the phone: pairing, an approved fill, a declined fill, a
  save, the accounts list, a form, a two-factor code and the waiting tab.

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
- **Trust this computer** is a switch per computer on the same screen, also offered
  on a save or list request. The wallet catches up with trusted computers when it
  opens, when it closes, and when iOS gives it background time (`DesktopTrust`).
- Keys for paired computers stay in this iPhone's keychain, not in the 24-word
  backup. Erase this wallet removes them. Erasing the wallet or signing out also
  turns trust off at Last1 ID (when it can be reached), so the computer asks again.
- Push: `aps-environment` is in the app's entitlements. Last1 ID sends
  "Login request" with the team APNs key when `APNS_*` is set on the server.
  The wallet sends its push token after pairing, once iOS hands it over, and
  again when another computer is paired (the server keeps it per pairing).

## Limits

- The phone must be online, and a request waits up to 2 minutes for it.
- Without push (server not configured, or notifications off), open Last1
  Wallet > Me > Computers > Check login requests.
- Chrome Web Store: see below. Last1 Wallet 1.1 waits for the listing to be live, so App Review can install it.

## Chrome Web Store

Live listing (public since 2026-12-21, version 1.0.0):
https://chromewebstore.google.com/detail/aecblbpmnjljhoacajkkkofenmkneapc

Ready-made files in project files `wallet/chrome-web-store/`: the upload zip
(built from `main` with `npm run build:chrome`, then zip the contents of
`browser/chrome/dist`), two 1280x800 screenshots and the 440x280 small promo
tile. Rebuild the zip if `browser/` changes and bump `version` in
`static/manifest.json` for each upload.

### Account (once)

Chrome Web Store developer dashboard, signed in with the company Google
account: pay the one-time registration fee, set the publisher name
**Last 1 Enterprises**, verify the contact email, and declare **trader**
status (EU Digital Services Act) with the company's address and phone.

### Store listing

- **Name**: Last1 (from the manifest)
- **Summary** (132 max, from the manifest description): Your Last1 Wallet in your browser: fill logins, codes and forms from your iPhone, see your accounts, and know what is waiting for you.
- **Category**: Productivity > Tools (or Privacy & Security if offered)
- **Language**: English (United States)
- **Description**:

> Last1 brings the logins saved in Last1 Wallet on your iPhone to Chrome on your computer, without storing them on the computer.
>
> HOW IT WORKS
> 1. Install Last1 Wallet on your iPhone from the App Store and save your logins there.
> 2. Click the Last1 icon in Chrome and choose Pair with my iPhone. Scan the code with your iPhone Camera and confirm with Face ID.
> 3. On a login page, click the Last1 logo in the password field. Your iPhone shows the site and asks for Face ID, then the login fills in Chrome.
>
> PASSWORDS STAY ON YOUR PHONE
> Each request and reply is sealed end to end with a post-quantum key (ML-KEM-768) that only your computer and your iPhone hold. Last1 passes the sealed message along and cannot read the site, the username or the password.
>
> SAVE NEW LOGINS
> After you sign in with a login your phone doesn't have yet, Last1 offers to save it on the iPhone, again with Face ID. If you trust the computer, new logins are saved without asking each time.
>
> FILL FORMS AND CODES
> Fill your name, email, phone and address on a signup form, or the two-factor code saved with a login. You approve each one on your iPhone.
>
> SEE YOUR ACCOUNTS
> Send your list of sites, usernames and relay email addresses from your iPhone, then search it in Chrome. Passwords are never in the list. On a computer you trust, the list stays up to date by itself.
>
> NEW ACCOUNTS
> Make a strong password and a relay email address right in the page.
>
> KNOW WHAT IS WAITING
> The Last1 icon shows when a program milestone or a Parley room needs you. Chrome notifications are optional.
>
> PRIVATE BY DESIGN
> No tracking, no ads, no analytics. Unpair any time from the extension or from Last1 Wallet (Me > Computers).
>
> Requires Last1 Wallet for iPhone and a free Last1 ID.

- **Icon**: 128x128 from the zip. **Screenshots**: `screenshot-1-fill-1280x800.png`, `screenshot-2-pair-1280x800.png`. **Small promo tile**: `small-promo-440x280.png`.
- **Official URL / homepage**: `https://last1.id/support`. **Support URL**: `https://last1.id/support`.

### Privacy practices tab

- **Single purpose**: Use the Last1 Wallet iPhone app from Chrome: fill and save what it holds, with requests approved on the phone, and see what is waiting there.
- **storage**: Keeps the pairing key and token for the paired iPhone, the pending pairing offer, and the list of sites, usernames and relay addresses the user chose to send (or keeps up to date on a computer they trust), in the extension's own storage.
- **alarms**: Checks once a minute whether something is waiting for the user.
- **notifications** (optional, asked for when the user turns it on): Tells the user that a program milestone or a Parley room is waiting.
- **Host permission `https://auth.last1.id/*`**: The extension's only server: it sends sealed pairing and login requests through Last1 ID to the user's iPhone and reads the sealed replies.
- **Content scripts on `https://*/*`**: Login forms can be on any https site. The content script finds username and password fields, shows the Last1 logo button, fills the login, code or details the user approved on their phone, and offers to save a new login after sign-in. It reads only form fields and the tab's host name.
- **Remote code**: No. All code ships in the package; the CSP allows scripts only from the extension.
- **Data usage**: check **Authentication information** (logins filled or saved, sealed end to end) and **Personally identifiable information** (the Last1 ID the browser is paired with, and the name, email, phone, address and birthday filled in forms, sealed end to end and not kept). Leave everything else unchecked. Tick all three certifications (no sale, no unrelated use, no creditworthiness).
- **Privacy policy URL**: `https://last1.id/privacy#chrome`

### Distribution

- **Visibility**: Public (Unlisted also works for App Review, but Public is what users will look for).
- **Regions**: All regions.
- Submit for review. A content script on all https sites usually gets an in-depth review; allow several days. When it is live, put the listing URL into the Last1 Wallet 1.1 review notes (`docs/APP_STORE.md`) and on last1.id.
