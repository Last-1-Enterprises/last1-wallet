# Last1 Wallet Safari extension (iPhone)

The wallet app carries a Safari web extension, `Last1SafariExtension` (`app.last1.wallet.safari`). In Safari it puts a small Last1 logo button in login and signup fields:

- **Login forms:** lists the logins saved for this site and fills the one picked, after Face ID.
- **Signup forms:** fills the person's details from their AutoFill profile (after Face ID), offers a relay email address, and suggests a strong password.
- **After a sign-in or signup:** offers to save the login, or to update a changed password (updating asks for Face ID).

## Rules it keeps

- It runs only on https pages, in the top frame.
- The site a request is for comes from the tab's address in `background.js`, never from the page. A page can't ask for another site's login.
- Logins fill only on their own site or its subdomains (`PasswordVault.matches`), the same rule as AutoFill. There is no "fill a login from another site" here.
- A password leaves the vault only after Face ID or the passcode (`SafariBridge`).
- The buttons are in a closed shadow root and count only real taps, so page scripts can't see or press them.
- The scripts and manifest are copied to the root of the extension bundle. A folder named `Resources` at a bundle root makes iOS look for Info.plist inside it, so the build fails.
- A submitted login waits for the save offer in `browser.storage.session` (memory only) for two minutes, for that tab and site.

## Setup for a signed build

1. In the Apple Developer portal, register the App ID `app.last1.wallet.safari` with **App Groups** (`group.app.last1.wallet`) and **Keychain Sharing**, like `app.last1.wallet.passkey`.
2. Build and archive as usual. The extension's build number must match the app's, the same as the AutoFill extension.
3. On the iPhone: Settings > Apps > Safari > Extensions > Last1 Wallet > turn it on and allow it on all websites.

## Tests

- `ios/Last1Wallet/Last1SafariExtension/tests/content.spec.mjs` runs the content scripts in Chromium and WebKit with a stand-in wallet (`npm run test:browsers`).
- `Last1WalletTests/SafariBridgeTests.swift` covers the native side: site matching, Face ID before a password, quiet save of a new login, Face ID before a password is replaced.

## Not yet

- Face ID inside a Safari extension's native handler has been allowed since iOS 16.1, but it hasn't been tried on a device with this build. If the prompt doesn't appear, the error tells the person to open Last1 Wallet.
- Mac Safari and desktop Chrome need the synced vault (phase 5, later).
