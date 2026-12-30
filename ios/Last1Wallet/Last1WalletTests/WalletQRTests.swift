import XCTest
import Last1WalletCore
@testable import Last1Wallet

final class WalletQRTests: XCTestCase {
    func testPresentAcceptsLast1AndOpenID4VPRequestObjects() throws {
        var book = VerifierRequestBook(aud: "aud-install")
        let request = book.issue(now: 1_700_000_000)
        let qr = try VerifierRequestCode.qr(request)
        XCTAssertEqual(WalletQR.present(qr), .useRequest(qr))

        let jwt = ["hdr", "pay", "sig"].joined(separator: ".")
        XCTAssertEqual(
            WalletQR.present("openid4vp://?request=\(jwt)"),
            .useRequest(jwt)
        )
        XCTAssertEqual(
            WalletQR.present("haip://?request=\(jwt)"),
            .useRequest(jwt)
        )
        XCTAssertEqual(
            WalletQR.present("https://last1.id/signin/approve?request=\(jwt)"),
            .useRequest(jwt)
        )
    }

    func testPresentDoesNotDropKnownSchemes() {
        XCTAssertEqual(
            WalletQR.present("openid4vp://?request_uri=https://verifier.example.test/jar"),
            .message("That OpenID4VP code was read. It has no request object this wallet can use.")
        )
        XCTAssertEqual(
            WalletQR.present("openid-credential-offer://?credential_offer_uri=https://auth.last1.id/offers/1"),
            .message("That is a credential offer. Add Last1 ID with Get my Last1 ID credential.")
        )
        XCTAssertEqual(
            WalletQR.present("haip://?credential_offer_uri=https://auth.last1.id/offers/1"),
            .message("That is a credential offer. Add Last1 ID with Get my Last1 ID credential.")
        )
        XCTAssertEqual(
            WalletQR.present("https://last1.id/signin/approve?sid=session-1"),
            .message("That last1.id sign-in code was read. It is not a verifier request this screen can present.")
        )
        XCTAssertEqual(
            WalletQR.present("last1id://wallet-approval?session=sess-1&challenge=chal&purpose=sign_in&alg=ML-DSA-65"),
            .approval(WalletApprovalScan(url: URL(string: "last1id://wallet-approval?session=sess-1&challenge=chal&purpose=sign_in&alg=ML-DSA-65")!))
        )
        XCTAssertEqual(
            WalletQR.present("https://wallet.last1.id/approve?session=sess-1&challenge=chal&purpose=sign_in&alg=ML-DSA-65"),
            .approval(WalletApprovalScan(url: URL(string: "https://wallet.last1.id/approve?session=sess-1&challenge=chal&purpose=sign_in&alg=ML-DSA-65")!))
        )
        XCTAssertEqual(
            WalletQR.present("L1Q1.0.1.aaaa"),
            .message("That is a presentation. Scan it on Verify.")
        )
        XCTAssertEqual(
            WalletQR.present("https://example.test/other"),
            .message("That QR code is not a Last1 request.")
        )
    }

    func testVerifyAcceptsPresentationFramesAndReportsOtherPayloads() throws {
        let frames = try PresentationQR.encode("presentation-body", chunkBytes: 40)
        XCTAssertEqual(WalletQR.verify(frames[0]), .presentationFrame(frames[0]))
        XCTAssertEqual(
            WalletQR.verify("L1R1.aaaa"),
            .message("That is a request code. The person sharing scans it in their own Last1 Wallet.")
        )
        XCTAssertEqual(
            WalletQR.verify("https://wallet.last1.id/approve?session=sess-1&challenge=chal&purpose=sign_in&alg=ML-DSA-65"),
            .approval(WalletApprovalScan(url: URL(string: "https://wallet.last1.id/approve?session=sess-1&challenge=chal&purpose=sign_in&alg=ML-DSA-65")!))
        )
        XCTAssertEqual(
            WalletQR.verify("openid-credential-offer://?credential_offer_uri=https://auth.last1.id/offers/1"),
            .message("That is a credential offer, not a proof.")
        )
        XCTAssertEqual(
            WalletQR.verify("not-a-qr"),
            .message("That QR code is not a Last1 proof. Scan the code the other person's Last1 Wallet shows.")
        )
    }

    func testScanRoutesEachKindOfCode() throws {
        let approval = "https://wallet.last1.id/approve?session=sess-1&challenge=chal&purpose=sign_in&alg=ML-DSA-65"
        XCTAssertEqual(WalletQR.scan(approval), .approval(WalletApprovalScan(url: URL(string: approval)!)))
        let frames = try PresentationQR.encode("presentation-body", chunkBytes: 40)
        XCTAssertEqual(WalletQR.scan(frames[0]), .proof)
        var book = VerifierRequestBook(aud: "aud-install")
        let request = try VerifierRequestCode.qr(book.issue(now: 1_700_000_000))
        XCTAssertEqual(WalletQR.scan(request), .request(request))
        XCTAssertEqual(WalletQR.scan("https://example.test/other"), .message("This isn't a Last1 code."))
        XCTAssertEqual(WalletQR.scan("FIDO:/0131824"), .passkey(try XCTUnwrap(URL(string: "FIDO:/0131824"))))
        XCTAssertEqual(
            WalletQR.scan("openid-credential-offer://?credential_offer_uri=https://auth.last1.id/offers/1"),
            .message("That is a credential offer. Add Last1 ID with Get my Last1 ID credential.")
        )
    }

    func testVerifyScannerOpensSignInApproval() {
        let link = "https://wallet.last1.id/approve?session=sess-1&challenge=chal&purpose=sign_in&alg=ML-DSA-65"
        XCTAssertEqual(WalletQR.verify(link), .approval(WalletApprovalScan(url: URL(string: link)!)))
    }
}
