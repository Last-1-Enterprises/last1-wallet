import CryptoKit
import Foundation
import LocalAuthentication
import Security
import XCTest
@_spi(Testing) @testable import Last1WalletCore

final class HolderTests: XCTestCase {
    func testPresentationContextDoesNotReuseAuthentication() {
        let presentation = SecureEnclaveKeyStore.presentationAuthenticationContext()
        XCTAssertEqual(presentation.touchIDAuthenticationAllowableReuseDuration, 0)
        let batch = SecureEnclaveKeyStore.batchAuthenticationContext()
        XCTAssertEqual(batch.touchIDAuthenticationAllowableReuseDuration, 60)
    }

    func testSimulatorFallbackSignsRawRSAndStaysOutOfTheDatabase() throws {
        #if targetEnvironment(simulator)
        XCTAssertEqual(SecureEnclaveKeyStore.backend, .simulatorSoftwareFallback)
        let access = try SecureEnclaveKeyStore.holderAccessControl()
        XCTAssertNotNil(access)
        let keys = SecureEnclaveKeyStore(service: "last1.wallet.test.\(UUID().uuidString)")
        let created = try keys.generateSigningKey(requireUserPresence: true)
        XCTAssertEqual(created.backend, .simulatorSoftwareFallback)
        let message = Data("last1-wallet".utf8)
        let signature = try keys.sign(keyId: created.id, data: message)
        XCTAssertEqual(signature.count, Last1OAuthJOSE.mlDSA65SignatureByteCount)
        let publicKey = try MLDSA65.PublicKey(rawRepresentation: created.jwk.cryptoKey())
        XCTAssertTrue(publicKey.isValidSignature(signature, for: message))
        let raw = try keys.simulatorFallbackKeyBytes(keyId: created.id)
        let directory = try scratchDirectory()
        let store = try EncryptedCredentialStore(directory: directory)
        try store.put(id: "credential", plaintext: Data("sealed record".utf8))
        let opened = try store.get(id: "credential")
        XCTAssertEqual(opened, Data("sealed record".utf8))
        let database = try Data(contentsOf: store.databaseURL)
        XCTAssertFalse(contains(database, raw))
        XCTAssertFalse(contains(database, store.recordKeyForTesting()))
        let values = try store.databaseURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(values.isExcludedFromBackup, true)
        try assertReportedFileProtection(store.databaseURL.path, equals: .complete)
        try keys.delete(keyId: created.id)
        XCTAssertThrowsError(try keys.sign(keyId: created.id, data: message))
        try assertExistingDatabaseDoesNotReceiveANewRecordKey()
        #else
        XCTAssertEqual(SecureEnclaveKeyStore.backend, .secureEnclave)
        XCTAssertThrowsError(try SecureEnclaveKeyStore().simulatorFallbackKeyBytes(keyId: "device")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "export_forbidden")
        }
        #endif
    }

    func testOfflineVerifierDoesNotTouchTheNetworkAndOnlineRefreshDoes() async throws {
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        let iss = "https://issuer.example.test"
        let uri = "https://issuer.example.test/statuslists/1"
        let vct = "https://credentials.example.test/proof-of-age"
        let now = 1_700_000_000
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: iss,
            vct: vct,
            statusURI: uri,
            claims: [("age_over_18", .bool(true)), ("name", .string("Casey Example"))],
            now: now,
            lifetimeSeconds: 86_400
        )
        let presentation = try presentCredential(
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures,
            disclose: ["age_over_18"],
            holder: signer(holder),
            aud: "https://verifier-a.example.test",
            nonce: "nonce-status",
            iat: now
        )
        XCTAssertFalse(presentation.contains("Casey Example"))
        BlockingProtocol.reset(body: nil, status: 500)
        let blocked = try session()
        let fresh = try await verifyPresentation(
            presentation,
            options: options(issued: issued, iss: iss, now: now, vct: vct, fetchedAt: now, maxAge: 3600, session: blocked)
        )
        XCTAssertEqual(fresh.status, "valid")
        XCTAssertEqual(BlockingProtocol.hits, 0)

        BlockingProtocol.reset(body: nil, status: 500)
        do {
            _ = try await verifyPresentation(
                presentation,
                options: options(issued: issued, iss: iss, now: now, vct: vct, fetchedAt: now - 10_000, maxAge: 60, session: try session())
            )
            XCTFail("stale cache should fail offline")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "status_stale")
        }
        XCTAssertEqual(BlockingProtocol.hits, 0)

        BlockingProtocol.reset(body: Data(issued.statusToken.utf8), status: 200)
        let refreshed = try await verifyPresentation(
            presentation,
            options: VerifyOptions(
                expectedAud: "https://verifier-a.example.test",
                expectedNonce: "nonce-status",
                expectedVct: vct,
                now: now,
                jwksByIssuer: [iss: [issued.issuerJWK]],
                statusLists: [uri: StatusCacheEntry(token: issued.statusToken, fetchedAt: now - 10_000, maxAge: 60)],
                offline: false,
                session: try session()
            )
        )
        XCTAssertEqual(refreshed.status, "valid")
        XCTAssertEqual(BlockingProtocol.hits, 1)
    }

    func testNegativeKeyBindingCases() async throws {
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        let iss = "https://issuer.example.test"
        let now = 1_700_000_000
        let vct = "https://credentials.example.test/proof-of-age"
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: iss,
            vct: vct,
            statusURI: "https://issuer.example.test/statuslists/1",
            claims: [("age_over_18", .bool(true)), ("locality", .string("Example City"))],
            now: now,
            lifetimeSeconds: 86_400
        )
        let presentation = try presentCredential(sdJwt: issued.sdJwt, disclosures: issued.disclosures, disclose: ["age_over_18"], holder: signer(holder), aud: "https://verifier-a.example.test", nonce: "nonce-negative", iat: now)
        await assertCode("aud_mismatch") {
            try await verifyPresentation(presentation, options: self.base(issued, iss: iss, vct: vct, now: now, aud: "https://other.example.test", nonce: "nonce-negative"))
        }
        await assertCode("nonce_mismatch") {
            try await verifyPresentation(presentation, options: self.base(issued, iss: iss, vct: vct, now: now, aud: "https://verifier-a.example.test", nonce: "other-nonce"))
        }
        let two = try presentCredential(sdJwt: issued.sdJwt, disclosures: issued.disclosures, disclose: ["age_over_18", "locality"], holder: signer(holder), aud: "https://verifier-a.example.test", nonce: "nonce-swap", iat: now)
        var parts = two.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
        let kb = parts.removeLast()
        let issuerJwt = parts.removeFirst()
        let swapped = ([issuerJwt, parts[1], parts[0], kb]).joined(separator: "~")
        await assertCode("sd_hash_mismatch") {
            try await verifyPresentation(swapped, options: self.base(issued, iss: iss, vct: vct, now: now, aud: "https://verifier-a.example.test", nonce: "nonce-swap"))
        }
        let expired = try presentCredential(sdJwt: issued.sdJwt, disclosures: issued.disclosures, disclose: ["age_over_18"], holder: signer(holder), aud: "https://verifier-a.example.test", nonce: "nonce-old", iat: now - 1_000)
        await assertCode("key_binding_invalid") {
            try await verifyPresentation(expired, options: self.base(issued, iss: iss, vct: vct, now: now, aud: "https://verifier-a.example.test", nonce: "nonce-old"))
        }
        let future = try presentCredential(sdJwt: issued.sdJwt, disclosures: issued.disclosures, disclose: ["age_over_18"], holder: signer(holder), aud: "https://verifier-a.example.test", nonce: "nonce-future", iat: now + 120)
        await assertCode("iat_in_future") {
            try await verifyPresentation(future, options: self.base(issued, iss: iss, vct: vct, now: now, aud: "https://verifier-a.example.test", nonce: "nonce-future"))
        }
    }

    func testLargeStatusListGrowsTheOutputBuffer() throws {
        var block = Data(repeating: 0, count: 32)
        var bytes = Data()
        for _ in 0..<2048 {
            block = sha256(block)
            bytes.append(block)
        }
        let compressed = try deflateZlib(bytes)
        XCTAssertGreaterThan(compressed.count, 3 * 8 * 1024)
        XCTAssertEqual(try inflateZlib(compressed, maxBytes: maxInflatedStatusBytes), bytes)
    }

    func testStatusInflationIsCapped() throws {
        let raw = try inflateZlib(Data(base64URLEncoded: "eNrbuRgAAhcBXQ")!, maxBytes: 32)
        XCTAssertEqual([UInt8](raw), [0xB9, 0xA3])
        let bomb = try deflateZlib(Data(repeating: 0, count: maxInflatedStatusBytes + 1))
        XCTAssertThrowsError(try inflateZlib(bomb, maxBytes: maxInflatedStatusBytes)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
    }

    func testClaimedAcceptanceTests() {
        XCTAssertEqual(Milestone.claimedAcceptanceTests, [1, 2, 3, 4, 5, 6, 7, 8])
    }

    func testRecordKeyAccountIsFixedAndAADBindsTheId() throws {
        let directory = try scratchDirectory()
        let store = try EncryptedCredentialStore(directory: directory)
        try store.put(id: "credential", plaintext: Data("sealed record".utf8))
        XCTAssertEqual(try store.get(id: "credential"), Data("sealed record".utf8))
        try store.rewriteRecordIDForTesting(from: "credential", to: "other")
        XCTAssertThrowsError(try store.get(id: "other")) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
        var pathQuery = keychainQuery(account: directory.path)
        var pathItem: CFTypeRef?
        XCTAssertNotEqual(SecItemCopyMatching(pathQuery as CFDictionary, &pathItem), errSecSuccess)
        var fixedQuery = keychainQuery(account: EncryptedCredentialStore.recordKeyAccount)
        var fixedItem: CFTypeRef?
        XCTAssertEqual(SecItemCopyMatching(fixedQuery as CFDictionary, &fixedItem), errSecSuccess)
    }

    func testJSONEqualityIgnoresObjectKeyOrder() throws {
        let left = try parseJSON(#"{"b":1,"a":{"y":2,"x":3}}"#)
        let right = try parseJSON(#"{"a":{"x":3,"y":2},"b":1}"#)
        XCTAssertEqual(left, right)
        XCTAssertNotEqual(left, try parseJSON(#"{"a":1,"b":2}"#))
    }

    func testInflatesTheTypeScriptZlibVectorAndRejectsAShortCap() throws {
        let root = try vectorsRoot()
        let file = root.appendingPathComponent("status/zlib-ts.json")
        let parsed = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: String])
        let compressed = try XCTUnwrap(Data(base64URLEncoded: XCTUnwrap(parsed["zlibBase64Url"])))
        let plain = try XCTUnwrap(Data(base64URLEncoded: XCTUnwrap(parsed["plainBase64Url"])))
        XCTAssertEqual(try inflateZlib(compressed, maxBytes: maxInflatedStatusBytes), plain)
        let example = try XCTUnwrap(Data(base64URLEncoded: "eNrbuRgAAhcBXQ"))
        XCTAssertEqual([UInt8](try inflateZlib(example, maxBytes: 2)), [0xB9, 0xA3])
        XCTAssertThrowsError(try inflateZlib(example, maxBytes: 1)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "malformed")
        }
        var broken = [UInt8](example)
        broken[broken.count - 1] ^= 0xFF
        XCTAssertThrowsError(try inflateZlib(Data(broken), maxBytes: 32))
    }

    func testNbfMatchesTheTypeScriptCheck() async throws {
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        let now = 1_700_000_000
        let iss = "https://issuer.example.test"
        let vct = "https://credentials.example.test/proof-of-age"
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: iss,
            vct: vct,
            statusURI: "https://issuer.example.test/statuslists/1",
            claims: [("age_over_18", .bool(true))],
            now: now,
            lifetimeSeconds: 86_400,
            nbf: now + 30
        )
        let presentation = try presentCredential(
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures,
            disclose: ["age_over_18"],
            holder: signer(holder),
            aud: "https://verifier-a.example.test",
            nonce: "nonce-nbf",
            iat: now
        )
        await assertCode("not_yet_valid") {
            try await verifyPresentation(presentation, options: self.base(issued, iss: iss, vct: vct, now: now, aud: "https://verifier-a.example.test", nonce: "nonce-nbf"))
        }
        let ready = try await verifyPresentation(presentation, options: self.base(issued, iss: iss, vct: vct, now: now + 30, aud: "https://verifier-a.example.test", nonce: "nonce-nbf"))
        XCTAssertEqual(ready.status, "valid")
    }

    func testNonceReplayRunsAfterTheOtherChecks() async throws {
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        let now = 1_700_000_000
        let iss = "https://issuer.example.test"
        let vct = "https://credentials.example.test/proof-of-age"
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: iss,
            vct: vct,
            statusURI: "https://issuer.example.test/statuslists/1",
            claims: [("age_over_18", .bool(true))],
            now: now,
            lifetimeSeconds: 86_400
        )
        let presentation = try presentCredential(
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures,
            disclose: ["age_over_18"],
            holder: signer(holder),
            aud: "https://verifier-a.example.test",
            nonce: "nonce-replay",
            iat: now
        )
        let counter = ReplayCounter()
        let hook: @Sendable (String) -> Bool = { nonce in
            counter.nonce = nonce
            counter.value += 1
            return counter.value == 1
        }
        var rejected = self.base(issued, iss: iss, vct: vct, now: now, aud: "https://other.example.test", nonce: "nonce-replay")
        rejected.nonceReplay = hook
        await assertCode("aud_mismatch") {
            try await verifyPresentation(presentation, options: rejected)
        }
        XCTAssertEqual(counter.value, 0)
        XCTAssertNil(counter.nonce)
        var accepted = self.base(issued, iss: iss, vct: vct, now: now, aud: "https://verifier-a.example.test", nonce: "nonce-replay")
        accepted.nonceReplay = hook
        let acceptedResult = try await verifyPresentation(presentation, options: accepted)
        XCTAssertEqual(acceptedResult.status, "valid")
        await assertCode("nonce_replay") {
            try await verifyPresentation(presentation, options: accepted)
        }
        XCTAssertEqual(counter.value, 2)
        XCTAssertEqual(counter.nonce, "nonce-replay")
    }

    func testOnlineStatusFetchesRequireHttps() async throws {
        let issuer = SoftwareMLDSA65Key()
        let holder = SoftwareMLDSA65Key()
        let now = 1_700_000_000
        let iss = "https://issuer.example.test"
        let vct = "https://credentials.example.test/proof-of-age"
        let remote = try issued(issuer: issuer, holder: holder, iss: iss, vct: vct, now: now, statusURI: "http://example.com/status")
        BlockingProtocol.reset(body: nil, status: 500)
        await assertCode("malformed") {
            try await verifyPresentation(remote.presentation, options: self.online(remote.issued, iss: iss, vct: vct, now: now, session: try self.session()))
        }
        XCTAssertEqual(BlockingProtocol.hits, 0)

        let local = try issued(issuer: issuer, holder: holder, iss: iss, vct: vct, now: now, statusURI: "http://127.0.0.1/status")
        BlockingProtocol.reset(body: nil, status: 500)
        await assertCode("malformed") {
            try await verifyPresentation(local.presentation, options: self.online(local.issued, iss: iss, vct: vct, now: now, session: try self.session()))
        }
        XCTAssertEqual(BlockingProtocol.hits, 0)

        BlockingProtocol.reset(body: nil, status: 500)
        var allowed = online(local.issued, iss: iss, vct: vct, now: now, session: try session())
        allowed.allowInsecureLocalhost = true
        await assertCode("status_invalid") {
            try await verifyPresentation(local.presentation, options: allowed)
        }
        XCTAssertEqual(BlockingProtocol.hits, 1)
    }

    func testStatusListCacheUsesCompleteUntilFirstUserAuthentication() throws {
        let directory = try scratchDirectory()
        let store = try StatusListCacheStore(directory: directory)
        try store.write(uri: "https://issuer.example.test/statuslists/1", token: "status-token")
        try assertReportedFileProtection(directory.path, equals: .completeUntilFirstUserAuthentication)
        XCTAssertEqual(StatusListCacheStore.fileProtection, .completeUntilFirstUserAuthentication)
    }

    private func issued(issuer: SoftwareMLDSA65Key, holder: SoftwareMLDSA65Key, iss: String, vct: String, now: Int, statusURI: String) throws -> (issued: IssuedCredential, presentation: String) {
        let issued = try issueSoftwareCredential(
            issuer: issuer,
            holder: holder,
            iss: iss,
            vct: vct,
            statusURI: statusURI,
            claims: [("age_over_18", .bool(true))],
            now: now,
            lifetimeSeconds: 86_400
        )
        let presentation = try presentCredential(
            sdJwt: issued.sdJwt,
            disclosures: issued.disclosures,
            disclose: ["age_over_18"],
            holder: signer(holder),
            aud: "https://verifier-a.example.test",
            nonce: "nonce-https",
            iat: now
        )
        return (issued, presentation)
    }

    private func online(_ issued: IssuedCredential, iss: String, vct: String, now: Int, session: URLSession) -> VerifyOptions {
        VerifyOptions(
            expectedAud: "https://verifier-a.example.test",
            expectedNonce: "nonce-https",
            expectedVct: vct,
            now: now,
            jwksByIssuer: [iss: [issued.issuerJWK]],
            statusLists: [:],
            offline: false,
            session: session
        )
    }

    private func session() throws -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [BlockingProtocol.self]
        return URLSession(configuration: configuration)
    }

    private func options(issued: IssuedCredential, iss: String, now: Int, vct: String, fetchedAt: Int, maxAge: Int, session: URLSession) -> VerifyOptions {
        VerifyOptions(
            expectedAud: "https://verifier-a.example.test",
            expectedNonce: "nonce-status",
            expectedVct: vct,
            now: now,
            jwksByIssuer: [iss: [issued.issuerJWK]],
            statusLists: [issued.statusURI: StatusCacheEntry(token: issued.statusToken, fetchedAt: fetchedAt, maxAge: maxAge)],
            offline: true,
            session: session
        )
    }

    private func base(_ issued: IssuedCredential, iss: String, vct: String, now: Int, aud: String, nonce: String) -> VerifyOptions {
        VerifyOptions(
            expectedAud: aud,
            expectedNonce: nonce,
            expectedVct: vct,
            now: now,
            jwksByIssuer: [iss: [issued.issuerJWK]],
            statusLists: [issued.statusURI: StatusCacheEntry(token: issued.statusToken, fetchedAt: now, maxAge: 3600)],
            offline: true
        )
    }

    private func assertExistingDatabaseDoesNotReceiveANewRecordKey() throws {
        let directory = try scratchDirectory()
        let service = "last1.wallet.test.\(UUID().uuidString)"
        let store = try EncryptedCredentialStore(directory: directory, service: service)
        let plaintext = Data("existing credential".utf8)
        try store.put(id: "credentials", plaintext: plaintext)
        let before = try Data(contentsOf: store.databaseURL)
        let delete: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: EncryptedCredentialStore.recordKeyAccount,
            kSecUseDataProtectionKeychain as String: true,
        ]
        XCTAssertEqual(SecItemDelete(delete as CFDictionary), errSecSuccess)
        XCTAssertThrowsError(try EncryptedCredentialStore(directory: directory, service: service)) { error in
            XCTAssertEqual((error as? WalletError)?.code, "decrypt_failed")
        }
        XCTAssertEqual(try Data(contentsOf: store.databaseURL), before)
        XCTAssertEqual(SecItemCopyMatching(delete as CFDictionary, nil), errSecItemNotFound)
    }

    private func assertCode(_ code: String, _ body: () async throws -> Void) async {
        do {
            try await body()
            XCTFail("expected \(code)")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, code)
        } catch {
            XCTFail("expected \(code), got \(error)")
        }
    }
}

private func signer(_ key: SoftwareMLDSA65Key) -> HolderSigner {
    HolderSigner { try key.sign($0) }
}

private func scratchDirectory() throws -> URL {
    let base = try XCTUnwrap(FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first)
    return base.appendingPathComponent("last1-wallet-tests/\(UUID().uuidString)", isDirectory: true)
}

private func keychainQuery(account: String) -> [String: Any] {
    keychainQuery(service: "last1.wallet.store", account: account)
}

private func keychainQuery(service: String, account: String) -> [String: Any] {
    [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecUseDataProtectionKeychain as String: true,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
    ]
}

func assertReportedFileProtection(_ path: String, equals expected: FileProtectionType, file: StaticString = #filePath, line: UInt = #line) throws {
    let attributes = try FileManager.default.attributesOfItem(atPath: path)
    let protection = attributes[.protectionKey]
    let reported = (protection as? FileProtectionType)?.rawValue ?? (protection as? String)
    if reported == nil {
        // The iOS Simulator accepts the protection class but does not report it back.
        return
    }
    XCTAssertEqual(reported, expected.rawValue, file: file, line: line)
}

private final class ReplayCounter: @unchecked Sendable {
    var value = 0
    var nonce: String?
}

private func contains(_ haystack: Data, _ needle: Data) -> Bool {
    guard !needle.isEmpty, haystack.count >= needle.count else { return false }
    let limit = haystack.count - needle.count
    for index in 0...limit {
        if haystack[index..<(index + needle.count)] == needle { return true }
    }
    return false
}

final class BlockingProtocol: URLProtocol, @unchecked Sendable {
    static let lock = NSLock()
    nonisolated(unsafe) static var hits = 0
    nonisolated(unsafe) static var body: Data?
    nonisolated(unsafe) static var status = 500

    static func reset(body: Data?, status: Int) {
        lock.lock()
        hits = 0
        self.body = body
        self.status = status
        lock.unlock()
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.lock.lock()
        Self.hits += 1
        let body = Self.body
        let status = Self.status
        Self.lock.unlock()
        guard let url = request.url, let body, status < 400 else {
            client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
            return
        }
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Cache-Control": "max-age=30"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
