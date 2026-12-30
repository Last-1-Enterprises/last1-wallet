import XCTest

@MainActor
final class OnboardingUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    func testOnboardingRequiresARecoveryMethod() {
        let app = launch()
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        XCTAssertTrue(element(app, "welcome.value").waitForExistence(timeout: 5))
        XCTAssertFalse(element(app, "credentials.list").exists)

        app.buttons["setup.faceid"].tap()
        XCTAssertTrue(element(app, "setup.faceid.info").waitForExistence(timeout: 5))
        XCTAssertFalse(element(app, "credentials.list").exists)
        let dismiss = app.buttons["setup.faceid.dismiss"]
        XCTAssertTrue(dismiss.waitForExistence(timeout: 5))
        dismiss.tap()
        // Wait for the Face ID sheet to finish closing; a tap during the
        // dismiss animation is swallowed and the phrase screen never opens.
        XCTAssertTrue(element(app, "setup.faceid.info").waitForNonExistence(timeout: 5))

        let phrase = app.buttons["setup.phrase"]
        XCTAssertTrue(phrase.waitForExistence(timeout: 5) && phrase.isHittable)
        phrase.tap()
        XCTAssertTrue(element(app, "recovery.phrase").waitForExistence(timeout: 5))
        XCTAssertFalse(element(app, "credentials.list").exists)

        app.buttons["recovery.acknowledge"].tap()
        XCTAssertTrue(element(app, "recovery.confirm").waitForExistence(timeout: 5))
        assertConfirmationPositions(app)
        app.buttons["recovery.confirm.submit"].tap()
        let mismatch = app.navigationBars["Mismatch"]
        XCTAssertTrue(mismatch.waitForExistence(timeout: 5) || app.staticTexts["Mismatch"].exists)
        XCTAssertFalse(element(app, "credentials.list").exists)
    }

    func testRecoveryPhraseCanBeCopiedAndLeft() {
        let app = launch()
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(element(app, "recovery.word.1").waitForExistence(timeout: 5))
        let first = recoveryWords(app)

        let copy = app.buttons["recovery.copy"]
        XCTAssertTrue(copy.waitForExistence(timeout: 5))
        reveal(copy, in: app)
        copy.tap()
        XCTAssertTrue(element(app, "recovery.copied").waitForExistence(timeout: 5))

        // Back from the confirm step returns to the same words.
        app.buttons["recovery.acknowledge"].tap()
        XCTAssertTrue(element(app, "recovery.confirm").waitForExistence(timeout: 5))
        app.buttons["setup.back"].tap()
        XCTAssertTrue(element(app, "recovery.word.1").waitForExistence(timeout: 5))
        XCTAssertEqual(recoveryWords(app), first)

        // Back from the words returns to the welcome screen with no wallet.
        app.buttons["setup.back"].tap()
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["backup.restore"].exists)
        XCTAssertFalse(element(app, "credentials.list").exists)

        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(element(app, "recovery.word.1").waitForExistence(timeout: 5))
        XCTAssertNotEqual(recoveryWords(app), first)
    }

    func testRecoveryPhraseCanBeSavedAsAPicture() {
        let app = XCUIApplication()
        app.resetAuthorizationStatus(for: .photos)
        app.launchArguments = ["-reset-wallet"]
        app.launch()
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(element(app, "recovery.word.1").waitForExistence(timeout: 5))
        let words = recoveryWords(app)

        let picture = app.buttons["recovery.screenshot"]
        XCTAssertTrue(picture.waitForExistence(timeout: 5))
        reveal(picture, in: app)
        picture.tap()
        let warning = app.alerts["Save the words to Photos?"]
        XCTAssertTrue(warning.waitForExistence(timeout: 5))
        warning.buttons["Cancel"].tap()
        XCTAssertTrue(warning.waitForNonExistence(timeout: 5))
        XCTAssertFalse(element(app, "recovery.screenshot.result").exists)

        picture.tap()
        XCTAssertTrue(warning.waitForExistence(timeout: 5))
        warning.buttons["Save to Photos"].tap()
        let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Allow"]
        if allow.waitForExistence(timeout: 10) {
            allow.tap()
            // iOS ignores a tap that lands while its question is still appearing.
            if !allow.waitForNonExistence(timeout: 5) {
                allow.tap()
            }
        }
        let result = element(app, "recovery.screenshot.result")
        XCTAssertTrue(result.waitForExistence(timeout: 20))
        XCTAssertTrue(result.label.hasPrefix("The picture is in Photos."), result.label)
        XCTAssertEqual(recoveryWords(app), words)
    }

    func testWrongWordsDoNotFinishSetup() {
        let app = launch()
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(element(app, "recovery.acknowledge").waitForExistence(timeout: 5))
        app.buttons["recovery.acknowledge"].tap()
        XCTAssertTrue(element(app, "recovery.confirm").waitForExistence(timeout: 5))

        for index in 0..<3 {
            let field = app.textFields["recovery.confirm.field.\(index)"]
            XCTAssertTrue(field.waitForExistence(timeout: 5))
            field.tap()
            field.typeText("incorrect")
        }
        app.buttons["recovery.confirm.submit"].tap()
        let mismatch = app.navigationBars["Mismatch"]
        XCTAssertTrue(mismatch.waitForExistence(timeout: 5) || app.staticTexts["Mismatch"].exists)
        XCTAssertFalse(element(app, "credentials.list").exists)
    }

    func testRelaunchMidFlowDoesNotCreateTheWallet() {
        let app = XCUIApplication()
        app.launchArguments = ["-reset-wallet"]
        app.launch()
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(element(app, "recovery.acknowledge").waitForExistence(timeout: 5))
        app.buttons["recovery.acknowledge"].tap()
        XCTAssertTrue(element(app, "recovery.confirm").waitForExistence(timeout: 5))
        app.terminate()

        let again = XCUIApplication()
        again.launch()
        XCTAssertTrue(again.buttons["setup.phrase"].waitForExistence(timeout: 20))
        XCTAssertFalse(element(again, "credentials.list").exists)
        XCTAssertFalse(element(again, "recovery.required").exists)
    }

    func testSettingsHasRequiredLinksAndNoPaidCopy() {
        let app = XCUIApplication()
        app.launchArguments = ["-reset-wallet", "-ui-test-accept-confirmation"]
        app.launch()
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(element(app, "recovery.acknowledge").waitForExistence(timeout: 5))
        app.buttons["recovery.acknowledge"].tap()
        XCTAssertTrue(element(app, "recovery.confirm").waitForExistence(timeout: 5))
        app.buttons["recovery.confirm.submit"].tap()
        XCTAssertTrue(element(app, "credentials.list").waitForExistence(timeout: 30))
        XCTAssertTrue(element(app, "identity.get").waitForExistence(timeout: 5))
        assertNoPaidCopy(app)

        openTab(app, "Me")
        XCTAssertTrue(element(app, "settings.security").waitForExistence(timeout: 5))
        var sawSignIn = false
        var sawDelete = false
        for _ in 0..<12 {
            if element(app, "accounts.signIn").exists { sawSignIn = true }
            if element(app, "account.delete").exists { sawDelete = true }
            // The last of the three links. Rows below the screen aren't built, so
            // stopping at the first one can leave this one missing.
            if element(app, "about.support").exists { break }
            app.swipeUp()
        }
        XCTAssertTrue(sawSignIn)
        XCTAssertTrue(sawDelete)
        XCTAssertTrue(element(app, "about.privacy").waitForExistence(timeout: 5))
        XCTAssertTrue(element(app, "about.terms").exists)
        XCTAssertTrue(element(app, "about.support").exists)
        assertNoPaidCopy(app)
        element(app, "about.privacy").tap()
        XCTAssertTrue(element(app, "about.privacy.page").waitForExistence(timeout: 5))
        assertNoPaidCopy(app)
        app.navigationBars["Privacy Policy"].buttons["Me"].tap()
        XCTAssertTrue(element(app, "about.terms").waitForExistence(timeout: 5))
        element(app, "about.terms").tap()
        XCTAssertTrue(element(app, "about.terms.page").waitForExistence(timeout: 5))
        assertNoPaidCopy(app)
        app.navigationBars["Terms of Service"].buttons["Me"].tap()
        XCTAssertTrue(element(app, "about.support").waitForExistence(timeout: 5))
        element(app, "about.support").tap()
        XCTAssertTrue(element(app, "about.support.page").waitForExistence(timeout: 5))
        assertNoPaidCopy(app)
    }

    func testCredentialListShowsATestCredential() {
        let app = XCUIApplication()
        app.launchArguments = ["-reset-wallet", "-ui-test-accept-confirmation"]
        app.launch()
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(element(app, "recovery.word.1").waitForExistence(timeout: 5))
        app.buttons["recovery.acknowledge"].tap()
        XCTAssertTrue(element(app, "recovery.confirm").waitForExistence(timeout: 5))
        app.buttons["recovery.confirm.submit"].tap()

        XCTAssertTrue(element(app, "credentials.list").waitForExistence(timeout: 30))
        XCTAssertTrue(element(app, "credentials.empty").waitForExistence(timeout: 5))
        let add = app.buttons["credentials.addTest"]
        XCTAssertTrue(add.waitForExistence(timeout: 5))
        add.tap()
        let row = app.buttons["credential.row"]
        XCTAssertTrue(row.waitForExistence(timeout: 15))
        row.tap()
        XCTAssertTrue(element(app, "credential.detail").waitForExistence(timeout: 5))
        XCTAssertEqual(element(app, "credential.holderBinding").label, "software")
        XCTAssertEqual(element(app, "credential.status").label, "valid")
        XCTAssertTrue(element(app, "credential.claim.proof_of_age").label.contains("example"))
    }

    func testDisclosurePickerShowsAQR() {
        let app = XCUIApplication()
        app.launchArguments = ["-reset-wallet", "-ui-test-accept-confirmation"]
        app.launch()
        openCredentialList(app)
        let row = app.buttons["credential.row"]
        XCTAssertTrue(row.waitForExistence(timeout: 15))
        row.tap()
        XCTAssertTrue(element(app, "credential.detail").waitForExistence(timeout: 5))
        let present = element(app, "present.open")
        XCTAssertTrue(present.waitForExistence(timeout: 5))
        present.tap()
        XCTAssertTrue(element(app, "present.picker").waitForExistence(timeout: 5))
        let proof = app.switches["present.claim.proof_of_age"]
        XCTAssertTrue(proof.waitForExistence(timeout: 5))
        let off = String(describing: proof.value ?? "")
        XCTAssertTrue(off == "0" || off == "off" || off == "false")
        proof.tap()
        let request = element(app, "present.request")
        if !request.waitForExistence(timeout: 2) {
            app.swipeUp()
        }
        XCTAssertTrue(request.waitForExistence(timeout: 5))
        let code = verifierRequestCode(aud: "verifier-ui-test", exp: 2_000_000_000, nonce: "nonce-ui-test")
        request.tap()
        request.typeText(code)
        if app.keyboards.buttons["Return"].exists {
            app.keyboards.buttons["Return"].tap()
        }
        let shown = element(app, "present.audience.value")
        let typed = (request.value as? String) ?? ""
        XCTAssertTrue(shown.waitForExistence(timeout: 5), "Verifier ID did not appear. field=\(typed)")
        XCTAssertEqual(shown.label, "claims to be verifier-ui-test")
        let qr = element(app, "present.qr")
        let show = app.buttons["present.show"]
        XCTAssertTrue(show.waitForExistence(timeout: 5))
        show.tap()
        if !qr.waitForExistence(timeout: 15) {
            let detail = element(app, "present.message").exists ? element(app, "present.message").label : "no message"
            let picker = element(app, "present.picker").exists
            let codeScreen = element(app, "present.code").exists
            XCTFail("Presentation QR did not appear. picker=\(picker) code=\(codeScreen) \(detail)")
        }
        XCTAssertFalse(element(app, "present.inactive").exists)
        XCTAssertFalse(app.staticTexts["given_name"].exists)
    }

    func testInjectedScanShowsOnlyTheDisclosedClaim() {
        let app = XCUIApplication()
        app.launchArguments = ["-reset-wallet", "-ui-test-accept-confirmation", "-ui-test-scan"]
        app.launch()
        openCredentialList(app)
        openVerify(app)
        XCTAssertTrue(element(app, "verifier.request").waitForExistence(timeout: 10))
        let advanced = app.buttons["verifier.advanced"]
        // Advanced sits below the request QR, so it is not loaded until the list scrolls.
        for _ in 0..<4 where !advanced.exists {
            app.swipeUp()
        }
        XCTAssertTrue(advanced.waitForExistence(timeout: 5))
        reveal(advanced, in: app)
        advanced.tap()
        let vct = app.textFields["verifier.vct"]
        XCTAssertTrue(vct.waitForExistence(timeout: 5))
        XCTAssertEqual(enteredText(vct), "")
        reveal(vct, in: app)
        vct.tap()
        vct.typeText("https://example.test/vct/last1")
        if app.keyboards.buttons["Return"].exists {
            app.keyboards.buttons["Return"].tap()
        }
        let inject = app.buttons["verifier.inject"]
        XCTAssertTrue(inject.waitForExistence(timeout: 5))
        reveal(inject, in: app)
        inject.tap()
        let status = element(app, "verifier.status")
        XCTAssertTrue(status.waitForExistence(timeout: 15))
        XCTAssertEqual(status.label, "valid")
        XCTAssertTrue(element(app, "verifier.claim.proof_of_age").label.contains("example"))
        XCTAssertFalse(element(app, "verifier.claim.given_name").exists)
    }

    private func openCredentialList(_ app: XCUIApplication) {
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(element(app, "recovery.acknowledge").waitForExistence(timeout: 5))
        app.buttons["recovery.acknowledge"].tap()
        XCTAssertTrue(element(app, "recovery.confirm").waitForExistence(timeout: 5))
        app.buttons["recovery.confirm.submit"].tap()
        XCTAssertTrue(element(app, "credentials.list").waitForExistence(timeout: 30))
        let add = app.buttons["credentials.addTest"]
        XCTAssertTrue(add.waitForExistence(timeout: 5))
        add.tap()
        XCTAssertTrue(app.buttons["credential.row"].waitForExistence(timeout: 15))
    }

    private func launch() -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = ["-reset-wallet"]
        app.launch()
        return app
    }

    private func assertNoPaidCopy(_ app: XCUIApplication) {
        for phrase in ["Pricing", "Subscribe", "Upgrade", "Human verified", "Government ID", "Billing", "Premium", "Pro"] {
            XCTAssertFalse(app.staticTexts[phrase].exists, phrase)
            XCTAssertFalse(app.buttons[phrase].exists, phrase)
        }
    }

    private func recoveryWords(_ app: XCUIApplication) -> [String] {
        (1...24).map { element(app, "recovery.word.\($0)").label }
    }

    private func assertConfirmationPositions(_ app: XCUIApplication) {
        let positions = element(app, "recovery.confirm.positions")
        XCTAssertTrue(positions.waitForExistence(timeout: 5))
        let stored = (positions.value as? String) ?? ""
        let numbers = stored.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        XCTAssertEqual(numbers.count, 3, "positions value was \(stored)")
        XCTAssertTrue(numbers.allSatisfy { Int($0) != nil })
        XCTAssertFalse(positions.label.contains("confirm-positions"))
        let head = numbers.dropLast().joined(separator: ", ")
        XCTAssertEqual(positions.label, "Confirm words \(head) and \(numbers[numbers.count - 1])")
    }

    private func element(_ app: XCUIApplication, _ identifier: String) -> XCUIElement {
        app.descendants(matching: .any)[identifier]
    }

    /// The CI phone is short. A control can report itself as hittable while its
    /// center sits under the home indicator, so a tap never focuses it.
    private func reveal(_ element: XCUIElement, in app: XCUIApplication) {
        let screen = app.frame
        for _ in 0..<6 {
            let frame = element.frame
            if frame.isEmpty || frame.minY > 140 && frame.maxY < screen.height - 180 { return }
            if frame.maxY >= screen.height - 180 {
                app.swipeUp()
            } else {
                app.swipeDown()
            }
        }
    }

    /// iOS reports an empty field's placeholder as its value.
    private func enteredText(_ field: XCUIElement) -> String {
        let value = ((field.value as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let placeholder = (field.placeholderValue ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !placeholder.isEmpty, value == placeholder { return "" }
        return value
    }

    private func verifierRequestCode(aud: String, exp: Int, nonce: String) -> String {
        let payload = #"{"aud":"\#(aud)","exp":\#(exp),"nonce":"\#(nonce)"}"#
        let encoded = Data(payload.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "L1R1." + encoded
    }
}

@MainActor
final class BrandScreenshotUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    func testBrandScreenshots() throws {
        for style in ["light", "dark"] {
            try captureWelcomeAndPhrase(style)
            try captureWalletScreens(style)
        }
        try captureExpiredRequest()
    }

    private func captureWelcomeAndPhrase(_ style: String) throws {
        let app = launch(style, extra: [])
        XCTAssertTrue(element(app, "welcome.value").waitForExistence(timeout: 20))
        settle()
        try saveShot("welcome-\(style)")
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(element(app, "recovery.phrase").waitForExistence(timeout: 5))
        XCTAssertTrue(element(app, "recovery.word.1").waitForExistence(timeout: 5))
        settle()
        try saveShot("recovery-phrase-\(style)")
        app.terminate()
    }

    private func captureWalletScreens(_ style: String) throws {
        let app = launch(style, extra: ["-ui-test-accept-confirmation", "-ui-screenshots"])
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(app.buttons["recovery.acknowledge"].waitForExistence(timeout: 5))
        app.buttons["recovery.acknowledge"].tap()
        XCTAssertTrue(element(app, "recovery.confirm").waitForExistence(timeout: 5))
        app.buttons["recovery.confirm.submit"].tap()
        XCTAssertTrue(element(app, "credentials.list").waitForExistence(timeout: 30))
        XCTAssertTrue(element(app, "credentials.empty").waitForExistence(timeout: 5))
        XCTAssertTrue(element(app, "backup.nudge").waitForExistence(timeout: 5))
        XCTAssertTrue(element(app, "identity.get").waitForExistence(timeout: 5))
        settle()
        if style == "light" {
            try saveShot("backup-banner-light")
        }
        try saveShot("credentials-empty-\(style)")

        openTab(app, "Me")
        XCTAssertTrue(app.navigationBars["Me"].waitForExistence(timeout: 5))
        XCTAssertTrue(element(app, "settings.security").waitForExistence(timeout: 5))
        XCTAssertTrue(element(app, "autofill.open").waitForExistence(timeout: 5))
        XCTAssertTrue(element(app, "backup.auto.open").waitForExistence(timeout: 5))
        XCTAssertTrue(element(app, "recovery.open").waitForExistence(timeout: 5))
        XCTAssertFalse(element(app, "passkey.unlock").exists)
        XCTAssertFalse(element(app, "backup.passkey").exists)
        settle()
        try saveShot("settings-security-\(style)")
        // The list only builds rows near the screen, and these are below it.
        scrollTo("unlock.faceid", in: app)
        scrollTo("settings.appearance", in: app)
        XCTAssertFalse(element(app, "passkey.unlock").exists)
        XCTAssertFalse(element(app, "backup.passkey").exists)
        // Back up, so the tab bar is full size again.
        app.swipeDown()
        app.swipeDown()

        openTab(app, "Logins")
        XCTAssertTrue(element(app, "logins.kind").waitForExistence(timeout: 5))
        app.buttons["Passkeys"].tap()
        XCTAssertTrue(element(app, "passkeys.list").waitForExistence(timeout: 5))
        app.buttons["Passwords"].tap()
        XCTAssertTrue(element(app, "passwords.importCSV").waitForExistence(timeout: 5))
        if style == "light" { try addCodeFromTheAddMenu(app) }

        // Rooms only shows for accounts that may use them.
        XCTAssertFalse(app.tabBars.buttons["Rooms"].exists)
        app.buttons["Emails"].tap()
        XCTAssertTrue(element(app, "relay.signIn").waitForExistence(timeout: 5))

        openTab(app, "ID")
        XCTAssertTrue(element(app, "credentials.list").waitForExistence(timeout: 5))

        openVerify(app)
        XCTAssertTrue(element(app, "verifier.request").waitForExistence(timeout: 10))
        XCTAssertTrue(element(app, "verifier.countdown").waitForExistence(timeout: 5))
        settle()
        try saveShot("verify-\(style)")
        app.terminate()
    }

    /// + > Add two-factor code, with a typed key and a login not saved yet.
    private func addCodeFromTheAddMenu(_ app: XCUIApplication) throws {
        element(app, "passwords.add").tap()
        XCTAssertTrue(app.buttons["Add two-factor code"].waitForExistence(timeout: 5))
        settle()
        try saveShot("logins-add-menu")
        app.buttons["Add two-factor code"].tap()
        let key = app.textFields["passwords.code.key"]
        XCTAssertTrue(key.waitForExistence(timeout: 5))
        key.tap()
        key.typeText("JBSWY3DPEHPK3PXP")
        app.buttons["passwords.code.save"].tap()
        XCTAssertTrue(app.buttons["passwords.code.newLogin"].waitForExistence(timeout: 5))
        settle()
        try saveShot("code-pick-login")
        app.buttons["passwords.code.newLogin"].tap()
        let site = app.textFields["passwords.edit.site"]
        XCTAssertTrue(site.waitForExistence(timeout: 5))
        site.tap()
        site.typeText("codes.example")
        app.buttons["passwords.edit.generate"].tap()
        app.buttons["passwords.edit.save"].tap()
        XCTAssertTrue(app.buttons["passwords.code.done"].waitForExistence(timeout: 10))
        XCTAssertTrue(element(app, "passwords.code.value").exists)
        settle()
        try saveShot("code-added")
        app.buttons["passwords.code.done"].tap()
        XCTAssertTrue(app.buttons["passwords.row"].firstMatch.waitForExistence(timeout: 5))
    }

    private func scrollTo(_ identifier: String, in app: XCUIApplication) {
        let target = element(app, identifier)
        for _ in 0..<4 where !target.waitForExistence(timeout: 1) {
            app.swipeUp()
        }
        XCTAssertTrue(target.waitForExistence(timeout: 2), identifier)
    }

    private func captureExpiredRequest() throws {
        let app = launch("light", extra: ["-ui-test-accept-confirmation", "-ui-screenshots", "-ui-screenshot-expired"])
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(app.buttons["recovery.acknowledge"].waitForExistence(timeout: 5))
        app.buttons["recovery.acknowledge"].tap()
        XCTAssertTrue(element(app, "recovery.confirm").waitForExistence(timeout: 5))
        app.buttons["recovery.confirm.submit"].tap()
        XCTAssertTrue(element(app, "credentials.list").waitForExistence(timeout: 30))
        openVerify(app)
        let countdown = element(app, "verifier.countdown")
        XCTAssertTrue(countdown.waitForExistence(timeout: 10))
        XCTAssertEqual(countdown.label, "This request has expired.")
        XCTAssertFalse(element(app, "verifier.request").exists)
        let renew = app.buttons["verifier.newRequest"]
        XCTAssertTrue(renew.waitForExistence(timeout: 5))
        if renew.frame.maxY > app.frame.height - 80 {
            let start = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.72))
            let end = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.42))
            start.press(forDuration: 0.05, thenDragTo: end)
        }
        settle()
        try saveShot("verify-expired-light")
        app.terminate()
    }

    private func launch(_ style: String, extra: [String]) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = ["-reset-wallet", "-ui-appearance-\(style)"] + extra
        app.launch()
        return app
    }

    private func settle() {
        Thread.sleep(forTimeInterval: 0.5)
    }

    private func saveShot(_ name: String) throws {
        let shot = XCUIScreen.main.screenshot()
        let attachment = XCTAttachment(screenshot: shot)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)

        let directory = FileManager.default
            .urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("screenshots", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let url = directory.appendingPathComponent("\(name).png")
        try shot.pngRepresentation.write(to: url, options: .atomic)
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))
    }

    private func element(_ app: XCUIApplication, _ identifier: String) -> XCUIElement {
        app.descendants(matching: .any)[identifier]
    }
}

/// SwiftUI toolbars expose an identifier on the bar-item wrapper and the inner
/// button. On the CI Mac the wrapper is first, and tapping it does not run the action.
/// Verify now sits behind the one Scan button.
private func openVerify(_ app: XCUIApplication) {
    tapToolbarButton(app, "scan.open")
    let verify = app.buttons["scan.verify"]
    XCTAssertTrue(verify.waitForExistence(timeout: 5))
    verify.tap()
}

/// The tab bar sits at the bottom of the open wallet: ID, Logins, Accounts, Me.
private func openTab(_ app: XCUIApplication, _ title: String) {
    let tab = app.tabBars.buttons[title]
    XCTAssertTrue(tab.waitForExistence(timeout: 5), title)
    tab.tap()
}

private func tapToolbarButton(_ app: XCUIApplication, _ identifier: String) {
    let matches = app.buttons.matching(identifier: identifier)
    XCTAssertTrue(matches.firstMatch.waitForExistence(timeout: 5), identifier)
    matches.element(boundBy: max(matches.count - 1, 0)).tap()
}
