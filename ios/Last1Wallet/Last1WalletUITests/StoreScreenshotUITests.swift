import XCTest

/// App Store screenshots for Wallet 1.1, filled with the made-up demo data
/// from `-ui-demo-data` (debug builds only). Run on an iPhone 17 Pro Max
/// simulator for 1320 x 2868 images. Each image is attached to the test
/// result and written to the app's Documents/screenshots folder.
@MainActor
final class StoreScreenshotUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    func testStoreScreenshots() throws {
        try captureLight()
        try captureDark()
    }

    private func captureLight() throws {
        let app = openDemoWallet("light")

        XCTAssertTrue(element(app, "identity.row").waitForExistence(timeout: 20))
        settle()
        try saveShot("01-id")

        openVerify(app)
        XCTAssertTrue(element(app, "verifier.request").waitForExistence(timeout: 10))
        XCTAssertTrue(element(app, "verifier.countdown").waitForExistence(timeout: 5))
        settle()
        try saveShot("09-verify")
        goBack(app)
        goBack(app)

        try captureShareQR(app)

        openTab(app, "Logins")
        app.buttons["Passwords"].tap()
        XCTAssertTrue(app.buttons["passwords.row"].firstMatch.waitForExistence(timeout: 5))
        settle()
        try saveShot("03-logins")

        app.buttons["Emails"].tap()
        XCTAssertTrue(element(app, "relay.row").firstMatch.waitForExistence(timeout: 10))
        settle()
        try saveShot("05-relay")

        openTab(app, "Accounts")
        let site = app.buttons.matching(identifier: "accounts.row")
            .matching(NSPredicate(format: "label CONTAINS 'shop.example'")).firstMatch
        XCTAssertTrue(site.waitForExistence(timeout: 5))
        settle()
        try saveShot("06-accounts")
        site.tap()
        XCTAssertTrue(element(app, "accounts.deletePage").waitForExistence(timeout: 10))
        settle()
        try saveShot("07-close-account")
        goBack(app)

        openTab(app, "Me")
        let autofill = element(app, "autofill.open")
        XCTAssertTrue(autofill.waitForExistence(timeout: 5))
        autofill.tap()
        let profile = app.buttons["autofill.profile"].firstMatch
        XCTAssertTrue(profile.waitForExistence(timeout: 5))
        profile.tap()
        XCTAssertTrue(element(app, "autofill.field.fullName").waitForExistence(timeout: 5))
        settle()
        try saveShot("04-autofill-profile")
        goBack(app)
        goBack(app)

        let computers = app.buttons["me.computers"]
        for _ in 0..<6 where !(computers.exists && computers.isHittable) {
            app.swipeUp()
        }
        XCTAssertTrue(computers.waitForExistence(timeout: 5))
        computers.tap()
        XCTAssertTrue(element(app, "desktop.computer").waitForExistence(timeout: 5))
        settle()
        try saveShot("08-computers")
        app.terminate()
    }

    private func captureDark() throws {
        let app = openDemoWallet("dark")
        XCTAssertTrue(element(app, "identity.row").waitForExistence(timeout: 20))
        settle()
        try saveShot("01-id-dark")

        openTab(app, "Logins")
        app.buttons["Passwords"].tap()
        XCTAssertTrue(app.buttons["passwords.row"].firstMatch.waitForExistence(timeout: 5))
        settle()
        try saveShot("03-logins-dark")

        app.buttons["Emails"].tap()
        XCTAssertTrue(element(app, "relay.row").firstMatch.waitForExistence(timeout: 10))
        settle()
        try saveShot("05-relay-dark")
        app.terminate()
    }

    /// The demo Last1 ID, then its presentation QR for a made-up verifier.
    private func captureShareQR(_ app: XCUIApplication) throws {
        element(app, "identity.row").tap()
        XCTAssertTrue(element(app, "identity.detail").waitForExistence(timeout: 5))
        settle()
        try saveShot("01b-id-detail")
        let present = element(app, "identity.present")
        for _ in 0..<4 where !(present.exists && present.isHittable) {
            app.swipeUp()
        }
        XCTAssertTrue(present.waitForExistence(timeout: 5))
        present.tap()
        let proof = app.switches["present.claim.email_verified"]
        XCTAssertTrue(proof.waitForExistence(timeout: 5))
        proof.tap()
        let request = element(app, "present.request")
        if !request.waitForExistence(timeout: 2) {
            app.swipeUp()
        }
        XCTAssertTrue(request.waitForExistence(timeout: 5))
        request.tap()
        request.typeText(verifierRequestCode(aud: "venue.example", exp: 2_000_000_000, nonce: "store-screenshot"))
        if app.keyboards.buttons["Return"].exists {
            app.keyboards.buttons["Return"].tap()
        }
        XCTAssertTrue(element(app, "present.audience.value").waitForExistence(timeout: 5))
        app.buttons["present.show"].tap()
        XCTAssertTrue(element(app, "present.qr").waitForExistence(timeout: 15))
        settle()
        try saveShot("02-share-qr")
        goBack(app)
        goBack(app)
    }

    private func openDemoWallet(_ style: String) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = [
            "-reset-wallet", "-ui-appearance-\(style)", "-ui-test-accept-confirmation",
            "-ui-screenshots", "-ui-demo-data",
        ]
        app.launch()
        XCTAssertTrue(app.buttons["setup.phrase"].waitForExistence(timeout: 20))
        app.buttons["setup.phrase"].tap()
        XCTAssertTrue(app.buttons["recovery.acknowledge"].waitForExistence(timeout: 5))
        app.buttons["recovery.acknowledge"].tap()
        XCTAssertTrue(element(app, "recovery.confirm").waitForExistence(timeout: 5))
        app.buttons["recovery.confirm.submit"].tap()
        XCTAssertTrue(element(app, "credentials.list").waitForExistence(timeout: 30))
        return app
    }

    private func goBack(_ app: XCUIApplication) {
        let back = app.navigationBars.buttons.element(boundBy: 0)
        XCTAssertTrue(back.waitForExistence(timeout: 5))
        back.tap()
        Thread.sleep(forTimeInterval: 0.6)
    }

    private func openTab(_ app: XCUIApplication, _ title: String) {
        let tab = app.tabBars.buttons[title]
        XCTAssertTrue(tab.waitForExistence(timeout: 5), title)
        tab.tap()
    }

    /// Verify sits behind the Scan button in the ID tab's toolbar.
    private func openVerify(_ app: XCUIApplication) {
        let matches = app.buttons.matching(identifier: "scan.open")
        XCTAssertTrue(matches.firstMatch.waitForExistence(timeout: 5))
        matches.element(boundBy: max(matches.count - 1, 0)).tap()
        let verify = app.buttons["scan.verify"]
        XCTAssertTrue(verify.waitForExistence(timeout: 5))
        verify.tap()
    }

    private func settle() {
        Thread.sleep(forTimeInterval: 1.0)
    }

    private func saveShot(_ name: String) throws {
        let shot = XCUIScreen.main.screenshot()
        let attachment = XCTAttachment(screenshot: shot)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)

        let directory = FileManager.default
            .urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("store-screenshots", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try shot.pngRepresentation.write(to: directory.appendingPathComponent("\(name).png"), options: .atomic)
    }

    private func element(_ app: XCUIApplication, _ identifier: String) -> XCUIElement {
        app.descendants(matching: .any)[identifier]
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
