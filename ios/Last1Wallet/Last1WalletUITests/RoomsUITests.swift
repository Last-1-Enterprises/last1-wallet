import XCTest

/// Walks one room with the in-memory stand-in service (`-ui-demo-data`, debug
/// builds only): open, finish the checks, approve a message, pass one on.
@MainActor
final class RoomsUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    func testOpenARoomAndApproveAMessage() throws {
        let app = XCUIApplication()
        app.launchArguments = ["-reset-wallet", "-ui-appearance-light", "-ui-test-accept-confirmation", "-ui-screenshots", "-ui-demo-data"]
        app.launch()
        tap(app.buttons["setup.phrase"], in: app, timeout: 20)
        tap(app.buttons["recovery.acknowledge"], in: app)
        tap(app.buttons["recovery.confirm.submit"], in: app)
        XCTAssertTrue(element(app, "credentials.list").waitForExistence(timeout: 30))

        tap(app.tabBars.buttons["Rooms"], in: app, timeout: 10)
        try shot("rooms-tab")
        tap(app.buttons["rooms.practice"], in: app)
        tap(app.buttons["rooms.practice.start"], in: app)
        XCTAssertTrue(element(app, "rooms.practice.notice").waitForExistence(timeout: 10))
        try shot("rooms-practice")
        back(app)
        tap(app.buttons["rooms.keys"], in: app)
        XCTAssertTrue(element(app, "rooms.keys.approval").waitForExistence(timeout: 5))
        try shot("rooms-keys")
        back(app)

        tap(app.buttons["rooms.new"], in: app)
        type("Sam Lee", into: app.textFields["rooms.new.name"])
        type("sam@example.com", into: app.textFields["rooms.new.email"])
        type("Agree on a date for the January call\n", into: app.textFields["rooms.new.purpose"])
        // Picking from the list replaces what was typed.
        tap(app.buttons["rooms.new.purposes"], in: app)
        XCTAssertTrue(app.buttons["rooms.purposes.row"].firstMatch.waitForExistence(timeout: 5))
        try shot("rooms-purposes")
        app.buttons["rooms.purposes.row"].firstMatch.tap()
        let picked = app.textFields.matching(NSPredicate(format: "identifier == 'rooms.new.purpose' AND value == 'Find a time to meet'")).firstMatch
        XCTAssertTrue(picked.waitForExistence(timeout: 5))
        try shot("rooms-new")
        tap(app.buttons["rooms.new.open"], in: app)
        XCTAssertTrue(app.buttons["rooms.invite"].waitForExistence(timeout: 10))
        try shot("rooms-invite")
        tap(app.navigationBars.buttons["Done"], in: app)

        tap(app.buttons["rooms.row"].firstMatch, in: app)
        XCTAssertTrue(element(app, "rooms.assistantWords").waitForExistence(timeout: 5))
        try shot("rooms-checks")
        tap(app.buttons["rooms.wordsMatch"], in: app)
        tap(app.buttons["rooms.checks.finish"], in: app)
        XCTAssertTrue(element(app, "rooms.checks.complete").waitForExistence(timeout: 5))
        try shot("rooms-connected")

        tap(app.buttons["rooms.draft"].firstMatch, in: app)
        XCTAssertTrue(element(app, "rooms.approval.length").waitForExistence(timeout: 5))
        try shot("rooms-approve")
        let approve = app.buttons["rooms.approve"]
        XCTAssertTrue(approve.wait(for: \.isEnabled, toEqual: true, timeout: 5))
        approve.tap()

        // One tap must not pass a message on.
        tap(app.buttons["rooms.pass"], in: app)
        // iOS lists an alert button twice, one inside the other.
        let confirm = app.alerts.buttons["Pass it on"].firstMatch
        XCTAssertTrue(confirm.waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts["Your assistant can read this."].exists)
        try shot("rooms-pass-confirm")
        confirm.tap()
        XCTAssertTrue(app.staticTexts["Your assistant can read this."].firstMatch.waitForExistence(timeout: 5))
        try shot("rooms-conversation")
    }

    /// Scrolls until the element can be tapped, then taps it.
    private func tap(_ target: XCUIElement, in app: XCUIApplication, timeout: TimeInterval = 5) {
        for _ in 0..<8 where !(target.waitForExistence(timeout: timeout / 5) && target.isHittable) {
            app.swipeUp(velocity: .slow)
        }
        XCTAssertTrue(target.waitForExistence(timeout: timeout), "\(target)")
        target.tap()
    }

    private func type(_ text: String, into field: XCUIElement) {
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.tap()
        field.typeText(text)
    }

    private func back(_ app: XCUIApplication) {
        app.navigationBars.buttons.element(boundBy: 0).tap()
    }

    private func element(_ app: XCUIApplication, _ identifier: String) -> XCUIElement {
        app.descendants(matching: .any)[identifier]
    }

    private func shot(_ name: String) throws {
        Thread.sleep(forTimeInterval: 0.8)
        let image = XCUIScreen.main.screenshot()
        let attachment = XCTAttachment(screenshot: image)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
        let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("screenshots", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try image.pngRepresentation.write(to: directory.appendingPathComponent("\(name).png"), options: .atomic)
    }
}
