#if DEBUG
import CryptoKit
import Foundation
@_spi(Testing) import Last1WalletCore

/// Fake, believable content for App Store screenshots. Debug builds only,
/// and only with the `-ui-demo-data` launch argument. Every name, address,
/// site and number here is made up; nothing is sent to Last1 ID.
@MainActor
enum DebugDemoData {
    static var isOn: Bool {
        ProcessInfo.processInfo.arguments.contains("-ui-demo-data")
    }

    static let email = "alex.rivera@example.com"
    static let identityId = "5f0c2a9e-7d41-4b8a-9c3e-a1e7d2b40c11"
    private static var seeded = false

    /// Fills the wallet once, right after it opens for the first time.
    static func seedIfNeeded(_ model: WalletModel) {
        guard isOn, !seeded else { return }
        seeded = true
        let environment = model.passkeyStore.environment
        // Start clean: these live outside the wallet folder `-reset-wallet` clears.
        model.passkeyStore.reset()
        DesktopPairingStore.live.removeAll()

        seedAccount(model)
        seedPasswords(PasswordVault(environment: environment))
        seedAutofill(AutofillProfileStore(directory: environment.directory))
        RelayAliasCache(directory: environment.directory).save(relayAliases, account: identityId, label: email)
        seedComputer()
        seedDeletionDirectory()
        model.reloadLast1Accounts()
        model.reloadSavedPasskeys()
        try? model.saveReceivedEvents(receivedEvents, account: identityId)
        RoomsModel.shared.startDemo(account: identityId)
        // The demo wallet counts as backed up, so the backup banner stays away.
        model.notePortableBackupSaved()
        Task { await seedIdentity(model) }
    }

    /// A Last1 ID credential batch from a local stand-in issuer (the fixed
    /// debug test key), so the ID tab shows a Last1 ID card offline.
    private static func seedIdentity(_ model: WalletModel) async {
        guard let jwk = try? DebugTestIssuer.jwk() else { return }
        _ = try? await model.issueIdentityBatch(
            origin: DebugTestIssuer.iss,
            bearer: "demo",
            owner: IdentityBatchOwner(identityId: identityId, label: email),
            count: 5,
            advertisedBatchSize: 5,
            trust: TrustStore(keysByIssuer: [DebugTestIssuer.iss: [jwk]]),
            transport: DemoIssuer()
        )
        model.notePortableBackupSaved()
    }

    /// Lets the demo Last1 ID be presented: adds the debug issuer key to the
    /// pinned keys, under the demo flag only.
    static func trust(_ trust: TrustStore) -> TrustStore {
        guard isOn, let jwk = try? DebugTestIssuer.jwk() else { return trust }
        var widened = trust
        widened.keysByIssuer[DebugTestIssuer.iss] = [jwk]
        return widened
    }

    private static func daysAgo(_ days: Double) -> Date {
        Date().addingTimeInterval(-days * 86_400)
    }

    private static func seedAccount(_ model: WalletModel) {
        guard let generated = try? PasskeyKeyStore.generate(authenticationContext: nil) else { return }
        let record = PasskeyRecord(
            credentialID: PasskeyProviderCeremony.randomCredentialID(),
            relyingPartyID: "auth.last1.id",
            userName: email,
            userHandle: Data(identityId.utf8),
            displayName: WalletModel.last1PasskeyName,
            coseAlgorithm: PasskeyAlgorithm.mlDSA65,
            signCount: 0,
            createdAt: daysAgo(40),
            backend: generated.backend,
            publicKey: generated.publicKey
        )
        try? model.passkeyStore.insert(record, keyBlob: generated.blob)
        let account = Last1Account(
            identityId: identityId,
            email: email,
            name: "Alex Rivera",
            rpID: "auth.last1.id",
            credentialID: record.credentialID,
            linkedAt: daysAgo(40)
        )
        let directory = model.passkeyStore.environment.directory
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode([account]) {
            try? data.write(to: directory.appendingPathComponent("last1-accounts.json"), options: .atomic)
        }
    }

    private static func seedPasswords(_ vault: PasswordVault) {
        let logins: [(String, String, Double)] = [
            ("shop.example", email, 38),
            ("mail.example", "alex.rivera", 35),
            ("bank.example", "arivera", 30),
            ("news.example", email, 21),
            ("travel.example", email, 14),
            ("photos.example", "alexr", 9),
            ("fitness.example", email, 4),
        ]
        for (site, username, age) in logins {
            let code = site == "mail.example" ? try? OneTimeCode(key: Data(PasswordGenerator.make().utf8)) : nil
            _ = try? vault.save(site: site, username: username, password: PasswordGenerator.make(), code: code, createdAt: daysAgo(age))
        }
    }

    private static func seedAutofill(_ store: AutofillProfileStore) {
        var profile = AutofillProfile()
        let values: [AutofillField: String] = [
            .fullName: "Alex Rivera",
            .givenName: "Alex",
            .familyName: "Rivera",
            .username: "alexr",
            .email: email,
            .phone: "(555) 555-0100",
            .streetAddress: "123 Example Street",
            .addressLine2: "Apt 4B",
            .city: "Springfield",
            .region: "CA",
            .postalCode: "90000",
            .country: "United States",
        ]
        for field in AutofillField.allCases {
            if let value = values[field] { profile.set(field, value) }
        }
        var book = AutofillProfileBook.starter
        book.profiles[0].profile = profile
        try? store.saveBook(book)
    }

    private static var receivedEvents: SavedReceivedEvents {
        func event(_ app: String, _ label: String, _ kind: String, _ age: Double) -> ReceivedEvent {
            ReceivedEvent(id: UUID().uuidString, appId: app, appName: app, label: label, kind: kind, occurredAt: daysAgo(age))
        }
        return SavedReceivedEvents(events: [
            event("Circles Example", "Positive peer feedback", "peer", 2),
            event("Circles Example", "Completed conversation", "activity", 2),
            event("Volunteer Example", "Community contribution", "activity", 11),
        ], truncated: false, fetchedAt: daysAgo(0.05))
    }

    static var relayAliases: [RelayAlias] {
        [
            alias("shop.example", "k7f2q9x3bc", forwarded: 42, created: 38),
            alias("news.example", "p4m8w2r6tz", forwarded: 117, created: 21),
            alias("travel.example", "d9x3n5v7qa", forwarded: 12, created: 14),
            alias("fitness.example", "h2c6j8y4ue", forwarded: 5, created: 4),
            alias("deals.example", "s3b7k1f9wm", forwarded: 0, created: 60, enabled: false),
        ]
    }

    private static func alias(_ site: String, _ local: String, forwarded: Int, created: Double, enabled: Bool = true) -> RelayAlias {
        RelayAlias(
            id: UUID().uuidString.lowercased(),
            address: "\(local)@last1mail.com",
            site: site,
            label: nil,
            enabled: enabled,
            createdAt: daysAgo(created),
            lastForwardedAt: forwarded > 0 ? daysAgo(1) : nil,
            forwardedCount: forwarded
        )
    }

    private static func seedComputer() {
        let key = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try? DesktopPairingStore.live.save(DesktopPairing(
            id: UUID().uuidString.lowercased(),
            identityId: identityId,
            label: "Chrome on MacBook",
            key: key.base64URL,
            pairedAt: daysAgo(6)
        ))
    }

    /// A local copy of the delete-instructions list for the demo sites, so the
    /// Accounts screens never ask auth.last1.id for it.
    private static func seedDeletionDirectory() {
        let directory = DeletionDirectory(
            source: "demo",
            updated: "2026-12-01",
            sites: [
                DeletionSite(name: "Shop Example", domains: ["shop.example"], difficulty: .easy, url: URL(string: "https://shop.example/account/delete"), notes: "Open Account, then Privacy, then Delete account.", email: "privacy@shop.example"),
                DeletionSite(name: "News Example", domains: ["news.example"], difficulty: .medium, url: URL(string: "https://news.example/settings"), notes: nil, email: "privacy@news.example"),
                DeletionSite(name: "Travel Example", domains: ["travel.example"], difficulty: .hard, url: nil, notes: "Email their privacy team to close the account.", email: "privacy@travel.example"),
            ]
        )
        let store = DeletionDirectoryStore.live
        if let data = try? JSONEncoder().encode(directory) {
            try? data.write(to: store.fileURL, options: .atomic)
        }
    }
}

/// Answers the wallet's OpenID4VCI calls in process with made-up claims.
private struct DemoIssuer: OpenID4VCITransport {
    func post(path: String, body: Data?, bearer: String) async throws -> OpenID4VCIResponse {
        if path == "/openid4vci/nonce" {
            return OpenID4VCIResponse(status: 200, body: Data(#"{"c_nonce":"demoNonceValue1234","nonce":"demoNonceValue1234"}"#.utf8))
        }
        let object = try JSONSerialization.jsonObject(with: body ?? Data()) as? [String: Any]
        let proofs = (object?["proofs"] as? [String: Any])?["jwt"] as? [String] ?? []
        let now = Int(Date().timeIntervalSince1970)
        let origin = DebugTestIssuer.iss
        var credentials: [[String: String]] = []
        for (index, jwt) in proofs.enumerated() {
            let jwk = try validateHolderProof(jwt, audience: origin, nonce: "demoNonceValue1234", now: now)
            let issued = try issueSoftwareCredential(
                issuer: try DebugTestIssuer.key(),
                holder: SoftwareMLDSA65Key(),
                iss: origin,
                vct: origin + "/vct/identity",
                statusURI: origin + "/statuslists/list-1",
                claims: [
                    ("email_verified", .bool(true)),
                    ("phone_verified", .bool(true)),
                    ("profile_completed", .bool(true)),
                    ("self_reported_name", .string("Alex Rivera")),
                ],
                now: now,
                lifetimeSeconds: 86_400 * 30,
                statusIndex: index,
                holderPublicJWK: jwk
            )
            credentials.append(["credential": ([issued.sdJwt] + issued.disclosures.map(\.disclosure)).joined(separator: "~") + "~"])
        }
        return OpenID4VCIResponse(status: 200, body: try JSONSerialization.data(withJSONObject: [
            "batch_id": UUID().uuidString.lowercased(),
            "credentials": credentials,
        ]))
    }
}
#endif
