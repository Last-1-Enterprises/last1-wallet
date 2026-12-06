import Foundation
import XCTest
@testable import Last1WalletCore

final class VectorTests: XCTestCase {
    func testSharedVectorsIncludingTheRFC9901KeyBindingExample() async throws {
        let root = try vectorsRoot()
        let files = try jsonFiles(root).filter { !$0.path.contains("/schema/") && !$0.path.contains("/status/") && !$0.path.contains("/backup/") }
        XCTAssertGreaterThanOrEqual(files.count, 2)
        var digests = 0
        var presentations = 0
        for file in files {
            let data = try Data(contentsOf: file)
            let raw = try XCTUnwrap(String(data: data, encoding: .utf8))
            XCTAssertNil(raw.range(of: #"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"#, options: .regularExpression))
            let parsed = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
            let vectors = try XCTUnwrap(parsed["vectors"] as? [[String: Any]])
            for vector in vectors {
                let kind = try XCTUnwrap(vector["kind"] as? String)
                switch kind {
                case "disclosure-digest":
                    let disclosure = try XCTUnwrap(vector["disclosure"] as? String)
                    XCTAssertEqual(digestDisclosure(disclosure), vector["digest"] as? String)
                    _ = try decodeDisclosure(disclosure)
                    digests += 1
                case "reconstruct":
                    let payload = try json(vector["payload"] as Any)
                    let disclosures = try XCTUnwrap(vector["disclosures"] as? [String])
                    let claims = try reconstructClaims(payload: payload, disclosures: disclosures)
                    XCTAssertTrue(sameJSON(claims, try json(vector["expected"] as Any)))
                case "presentation":
                    try await checkPresentation(vector)
                    presentations += 1
                case "unlinkable-pair":
                    try await checkPair(vector)
                    presentations += 1
                default:
                    XCTFail("unknown vector kind \(kind)")
                }
            }
        }
        XCTAssertGreaterThanOrEqual(digests, 12)
        XCTAssertGreaterThanOrEqual(presentations, 2)
    }

    func testSdJwtProfileIsRejectedForLast1RulesOnTheRfcVector() async throws {
        let file = try vectorsRoot().appendingPathComponent("rfc9901/appendix-a3.json")
        let parsed = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        let vectors = try XCTUnwrap(parsed["vectors"] as? [[String: Any]])
        let vector = try XCTUnwrap(vectors.first)
        let presentation = try joinSDJWT(vector["presentation"] as Any)
        var last1 = try options(vector)
        last1.profile = .last1
        do {
            _ = try await verifyPresentation(presentation, options: last1)
            XCTFail("last1 profile should reject the appendix vector")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "malformed")
        }
        var extra = try options(vector)
        var keys = try XCTUnwrap(extra.jwksByIssuer["https://pid-issuer.bund.de.example"])
        keys.append(PublicJWK(x: keys[0].x, y: keys[0].y, kid: "other-key"))
        extra.jwksByIssuer["https://pid-issuer.bund.de.example"] = keys
        do {
            _ = try await verifyPresentation(presentation, options: extra)
            XCTFail("two keys require kid")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, "malformed")
        }
    }

    private func checkPresentation(_ vector: [String: Any]) async throws {
        let presentation = try joinSDJWT(vector["presentation"] as Any)
        let options = try self.options(vector)
        if vector["expect"] as? String == "valid" {
            let verified = try await verifyPresentation(presentation, options: options)
            if vector["disclosureCount"] != nil {
                XCTAssertEqual(verified.disclosureCount, intValue(vector["disclosureCount"]))
            }
            if let present = vector["presentClaims"] as? [String: Any] {
                for (key, value) in present {
                    XCTAssertTrue(sameJSON(verified.claims[key] ?? .null, try json(value)), key)
                }
            }
            for name in (vector["absentClaims"] as? [String]) ?? [] {
                XCTAssertNil(verified.claims[name])
            }
        } else {
            do {
                _ = try await verifyPresentation(presentation, options: options)
                XCTFail("expected \(vector["expect"] ?? "")")
            } catch let error as WalletError {
                XCTAssertEqual(error.code, vector["expect"] as? String)
            }
        }
        for hidden in (vector["absentPlaintext"] as? [String]) ?? [] {
            XCTAssertFalse(presentation.contains(hidden))
        }
    }

    private func checkPair(_ vector: [String: Any]) async throws {
        let left = try XCTUnwrap(vector["left"] as? [String: Any])
        let right = try XCTUnwrap(vector["right"] as? [String: Any])
        let leftResult = try await verifyPresentation(joinSDJWT(left["presentation"] as Any), options: try options(vector, aud: left["aud"] as? String, nonce: left["nonce"] as? String))
        let rightResult = try await verifyPresentation(joinSDJWT(right["presentation"] as Any), options: try options(vector, aud: right["aud"] as? String, nonce: right["nonce"] as? String))
        XCTAssertNotEqual(leftResult.claims["sub"]?.string, rightResult.claims["sub"]?.string)
        XCTAssertNotEqual(leftResult.claims["jti"]?.string, rightResult.claims["jti"]?.string)
        XCTAssertNotEqual(leftResult.claims["cnf"]?["jwk"]?["x"]?.string, rightResult.claims["cnf"]?["jwk"]?["x"]?.string)
    }

    private func options(_ vector: [String: Any], aud: String? = nil, nonce: String? = nil) throws -> VerifyOptions {
        let profile: PresentationProfile = (vector["profile"] as? String) == "sd-jwt" ? .sdJwt : .last1
        let jwks = try jwks(vector["jwksByIssuer"] as Any)
        var lists: [String: StatusCacheEntry] = [:]
        if let status = vector["status"] as? [String: Any], let uri = status["uri"] as? String {
            lists[uri] = StatusCacheEntry(
                token: try joinJWT(status["token"] as Any),
                fetchedAt: intValue(status["fetchedAt"]),
                maxAge: intValue(status["maxAge"])
            )
        }
        return VerifyOptions(
            expectedAud: aud ?? (vector["aud"] as? String ?? ""),
            expectedNonce: nonce ?? (vector["nonce"] as? String ?? ""),
            expectedVct: vector["expectedVct"] as? String ?? "https://credentials.example.test/proof-of-age",
            now: intValue(vector["now"]),
            jwksByIssuer: jwks,
            statusLists: lists,
            offline: true,
            profile: profile
        )
    }

    private func jwks(_ value: Any) throws -> [String: [PublicJWK]] {
        let object = try XCTUnwrap(value as? [String: Any])
        var out: [String: [PublicJWK]] = [:]
        for (issuer, body) in object {
            let record = try XCTUnwrap(body as? [String: Any])
            let keys = try XCTUnwrap(record["keys"] as? [[String: Any]])
            out[issuer] = try keys.map { key in
                PublicJWK(x: try XCTUnwrap(key["x"] as? String), y: try XCTUnwrap(key["y"] as? String), kid: key["kid"] as? String)
            }
        }
        return out
    }

    private func jsonFiles(_ root: URL) throws -> [URL] {
        guard let enumerator = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) else { return [] }
        return enumerator.compactMap { $0 as? URL }.filter { $0.pathExtension == "json" }.sorted { $0.path < $1.path }
    }

    private func json(_ value: Any) throws -> JSON {
        if value is NSNull { return .null }
        if let number = value as? NSNumber {
            if CFGetTypeID(number) == CFBooleanGetTypeID() { return .bool(number.boolValue) }
            return .number(number.doubleValue)
        }
        if let string = value as? String { return .string(string) }
        let data = try JSONSerialization.data(withJSONObject: value)
        return try parseJSON(data)
    }
}

func vectorsRoot() throws -> URL {
    #if SWIFT_PACKAGE
    if let url = Bundle.module.url(forResource: "Vectors", withExtension: nil) {
        return url
    }
    #endif
    let bundle = Bundle(for: VectorTests.self)
    if let url = bundle.url(forResource: "Vectors", withExtension: nil) {
        return url
    }
    throw WalletError(code: "malformed", message: "shared vectors are not in the test bundle")
}

private func joinSDJWT(_ value: Any) throws -> String {
    if let string = value as? String { return string }
    let parts = try XCTUnwrap(value as? [Any])
    return try parts.map { part in
        if let string = part as? String { return string }
        return try joinJWT(part)
    }.joined(separator: "~")
}

private func joinJWT(_ value: Any) throws -> String {
    if let string = value as? String { return string }
    let parts = try XCTUnwrap(value as? [String])
    return parts.joined(separator: ".")
}

private func intValue(_ value: Any?) -> Int {
    if let value = value as? Int { return value }
    if let value = value as? NSNumber { return value.intValue }
    return 0
}

private func sameJSON(_ left: JSON, _ right: JSON) -> Bool {
    switch (left, right) {
    case (.null, .null):
        return true
    case (.bool(let lhs), .bool(let rhs)):
        return lhs == rhs
    case (.number(let lhs), .number(let rhs)):
        return lhs == rhs
    case (.string(let lhs), .string(let rhs)):
        return lhs == rhs
    case (.array(let lhs), .array(let rhs)):
        return lhs.count == rhs.count && zip(lhs, rhs).allSatisfy(sameJSON)
    case (.object(let lhs), .object(let rhs)):
        guard lhs.count == rhs.count else { return false }
        let dict = Dictionary(rhs, uniquingKeysWith: { _, last in last })
        return lhs.allSatisfy { key, value in
            guard let other = dict[key] else { return false }
            return sameJSON(value, other)
        }
    default:
        return false
    }
}
