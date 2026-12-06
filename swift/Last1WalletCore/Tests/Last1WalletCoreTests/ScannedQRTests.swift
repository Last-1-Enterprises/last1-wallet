import XCTest
@testable import Last1WalletCore

final class ScannedQRTests: XCTestCase {
    func testLast1RequestAndPresentationFrames() throws {
        var book = VerifierRequestBook(aud: "aud-install")
        let request = book.issue(now: 1_700_000_000)
        let qr = try VerifierRequestCode.qr(request)
        let typed = try VerifierRequestCode.typed(request)
        XCTAssertEqual(ScannedQRPayload.parse(qr), .verifierRequest(qr))
        XCTAssertEqual(ScannedQRPayload.parse("  \(qr)  "), .verifierRequest(qr))
        XCTAssertEqual(ScannedQRPayload.parse(typed), .verifierRequest(typed))

        let frames = try PresentationQR.encode("presentation-body", chunkBytes: 40)
        XCTAssertEqual(ScannedQRPayload.parse(frames[0]), .presentationFrame(frames[0]))
    }

    func testOpenID4VPRequestObjectIsNotDropped() {
        let jwt = sampleRequestJWT()
        let url = "openid4vp://?client_id=https%3A%2F%2Fverifier.example.test&request=\(jwt)"
        guard case .openID4VP(let scan) = ScannedQRPayload.parse(url) else {
            return XCTFail("openid4vp:// must parse")
        }
        XCTAssertEqual(scan.clientID, "https://verifier.example.test")
        XCTAssertEqual(scan.requestJWT, jwt)
        XCTAssertEqual(scan.verifierRequestText, jwt)
        XCTAssertNil(scan.requestURI)
    }

    func testOpenID4VPRequestURIIsClassified() {
        // client_id is often left unencoded, so parsing must not split on "://".
        let url = "openid4vp://?client_id=https://verifier.example.test&request_uri=https://verifier.example.test/request/1"
        guard case .openID4VP(let scan) = ScannedQRPayload.parse(url) else {
            return XCTFail("openid4vp:// with request_uri must parse")
        }
        XCTAssertEqual(scan.clientID, "https://verifier.example.test")
        XCTAssertEqual(scan.requestURI, "https://verifier.example.test/request/1")
        XCTAssertNil(scan.verifierRequestText)
    }

    func testCredentialOfferJSONAndURI() throws {
        let offer: [String: Any] = [
            "credential_issuer": "https://auth.last1.id",
            "credential_configuration_ids": ["identity"],
        ]
        let json = try String(data: JSONSerialization.data(withJSONObject: offer, options: [.sortedKeys]), encoding: .utf8)
        let encoded = try XCTUnwrap(json).addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed)
        let url = "openid-credential-offer://?credential_offer=\(try XCTUnwrap(encoded))"
        guard case .credentialOffer(let scan) = ScannedQRPayload.parse(url) else {
            return XCTFail("openid-credential-offer:// must parse")
        }
        XCTAssertEqual(scan.credentialIssuer, "https://auth.last1.id")
        XCTAssertEqual(scan.credentialConfigurationIDs, ["identity"])
        XCTAssertNil(scan.offerURI)

        let byURI = "openid-credential-offer://?credential_offer_uri=https://auth.last1.id/offers/1"
        guard case .credentialOffer(let uriScan) = ScannedQRPayload.parse(byURI) else {
            return XCTFail("credential_offer_uri must parse")
        }
        XCTAssertEqual(uriScan.offerURI, "https://auth.last1.id/offers/1")
        XCTAssertNil(uriScan.credentialIssuer)
    }

    func testHAIPDispatchesToPresentationOrOffer() {
        let vp = "haip://?client_id=https://verifier.example.test&request_uri=https://verifier.example.test/jar"
        guard case .haip(let presentation) = ScannedQRPayload.parse(vp) else {
            return XCTFail("haip:// presentation must parse")
        }
        XCTAssertEqual(presentation.presentation?.clientID, "https://verifier.example.test")
        XCTAssertEqual(presentation.presentation?.requestURI, "https://verifier.example.test/jar")
        XCTAssertNil(presentation.offer)

        let offer = "haip://?credential_offer_uri=https://auth.last1.id/offers/2"
        guard case .haip(let issued) = ScannedQRPayload.parse(offer) else {
            return XCTFail("haip:// offer must parse")
        }
        XCTAssertEqual(issued.offer?.offerURI, "https://auth.last1.id/offers/2")
        XCTAssertNil(issued.presentation)
    }

    func testLast1SignInApprovalQR() {
        let url = URL(string: "https://last1.id/signin/approve?sid=session-1")!
        guard case .last1SignInApproval(let scan) = ScannedQRPayload.parse(url.absoluteString) else {
            return XCTFail("last1.id sign-in approval must parse")
        }
        XCTAssertEqual(scan.url, url)
        XCTAssertNil(scan.verifierRequestText)

        let jwt = "aaa.bbb.ccc"
        let withRequest = "https://auth.last1.id/login?request=\(jwt)&client_id=https://last1.id"
        guard case .last1SignInApproval(let requestScan) = ScannedQRPayload.parse(withRequest) else {
            return XCTFail("last1.id sign-in with request object must parse")
        }
        XCTAssertEqual(requestScan.verifierRequestText, jwt)
        XCTAssertEqual(requestScan.clientID, "https://last1.id")
    }

    func testWalletApprovalQR() {
        let qr = "last1id://wallet-approval?issuer=https://auth.last1.id&session=sess-1&challenge=chal&purpose=re_enroll_passkey&alg=ML-DSA-65&cose_alg=-49&expires_at=2099-01-01T00:00:00.000Z"
        guard case .walletApproval(let scan) = ScannedQRPayload.parse(qr) else {
            return XCTFail("last1id://wallet-approval must parse")
        }
        XCTAssertEqual(scan.issuer, "https://auth.last1.id")
        XCTAssertEqual(scan.session, "sess-1")
        XCTAssertEqual(scan.purpose, "re_enroll_passkey")
        XCTAssertEqual(
            walletApprovalBinding(issuer: scan.issuer ?? "", session: scan.session ?? "", challenge: scan.challenge ?? "", purpose: scan.purpose ?? ""),
            "last1id-wallet-approval-v1\nissuer=https://auth.last1.id\nsession=sess-1\nchallenge=chal\npurpose=re_enroll_passkey"
        )
    }

    func testWalletOAuthCallbackIsNotASignInQR() {
        let callback = Last1OAuthClient.redirectURI + "?code=1&state=x"
        guard case .unrecognized(let raw) = ScannedQRPayload.parse(callback) else {
            return XCTFail("OAuth callback must not be a sign-in approval QR")
        }
        XCTAssertEqual(raw, callback)
    }

    func testUnrecognizedPayloadIsReturned() {
        XCTAssertEqual(ScannedQRPayload.parse("https://example.test/not-a-wallet-qr"), .unrecognized("https://example.test/not-a-wallet-qr"))
        XCTAssertEqual(ScannedQRPayload.parse("https://foo.bar.baz"), .unrecognized("https://foo.bar.baz"))
        XCTAssertEqual(ScannedQRPayload.parse("   "), .unrecognized("   "))
    }

    func testSignedRequestJWTWithoutScheme() {
        let jwt = sampleRequestJWT()
        XCTAssertEqual(ScannedQRPayload.parse(jwt), .verifierRequest(jwt))
    }
}

/// Three base64url segments. Built at runtime so scanners do not treat the fixture as a token.
private func sampleRequestJWT() -> String {
    ["hdr", "pay", "sig"].joined(separator: ".")
}
