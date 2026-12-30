import Foundation
import Last1WalletCore

/// Routes a scanned or pasted QR string onto Present or Verify.
enum WalletQR {
    enum PresentResult: Equatable {
        case useRequest(String)
        case approval(WalletApprovalScan)
        case message(String)
    }

    enum VerifyResult: Equatable {
        case presentationFrame(String)
        /// A last1.id "Sign in with Last1 Wallet" code: the scan button is
        /// where people look, so it opens the same approval sheet as Present.
        case approval(WalletApprovalScan)
        case message(String)
    }

    /// The one Scan button: what a scanned code should open.
    enum ScanResult: Equatable {
        /// last1.id "Sign in with Last1 Wallet": the approval sheet.
        case approval(WalletApprovalScan)
        /// A verifier asking for proof: Choose claims with this request.
        case request(String)
        /// Someone else's presentation. Checking it needs Verify's own request first.
        case proof
        /// A computer's pairing code from the Last1 extension for Chrome.
        case pairComputer(DesktopPairLink)
        /// A site's passkey code, shown by a browser on another device. iOS
        /// handles it, and offers this wallet's AutoFill extension.
        case passkey(URL)
        /// A recovery piece someone asks this person to keep.
        case recoveryPiece(String)
        case message(String)
    }

    static func scan(_ text: String) -> ScanResult {
        if let link = DesktopPairLink(text: text) {
            return .pairComputer(link)
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("fido:/"), let url = URL(string: trimmed) {
            return .passkey(url)
        }
        if RecoveryCode.looksLike(text) {
            return .recoveryPiece(text)
        }
        switch ScannedQRPayload.parse(text) {
        case .presentationFrame:
            return .proof
        case .unrecognized:
            return .message("This isn't a Last1 code.")
        default:
            break
        }
        switch present(text) {
        case .useRequest(let raw):
            return .request(raw)
        case .approval(let scan):
            return .approval(scan)
        case .message(let text):
            return .message(text)
        }
    }

    static func present(_ text: String) -> PresentResult {
        switch ScannedQRPayload.parse(text) {
        case .verifierRequest(let raw):
            return .useRequest(raw)
        case .openID4VP(let scan):
            if let raw = scan.verifierRequestText {
                return .useRequest(raw)
            }
            return .message("That OpenID4VP code was read. It has no request object this wallet can use.")
        case .haip(let scan):
            if let raw = scan.presentation?.verifierRequestText {
                return .useRequest(raw)
            }
            if scan.offer != nil {
                return .message("That is a credential offer. Add Last1 ID with Get my Last1 ID credential.")
            }
            return .message("That HAIP code was read. It has no request object this wallet can use.")
        case .last1SignInApproval(let scan):
            if let raw = scan.verifierRequestText {
                return .useRequest(raw)
            }
            return .message("That last1.id sign-in code was read. It is not a verifier request this screen can present.")
        case .walletApproval(let scan):
            return .approval(scan)
        case .presentationFrame:
            return .message("That is a presentation. Scan it on Verify.")
        case .credentialOffer:
            return .message("That is a credential offer. Add Last1 ID with Get my Last1 ID credential.")
        case .unrecognized:
            return .message("That QR code is not a Last1 request.")
        }
    }

    static func verify(_ text: String) -> VerifyResult {
        switch ScannedQRPayload.parse(text) {
        case .presentationFrame(let frame):
            return .presentationFrame(frame)
        case .walletApproval(let scan):
            return .approval(scan)
        case .verifierRequest, .openID4VP, .last1SignInApproval:
            return .message("That is a request code. The person sharing scans it in their own Last1 Wallet.")
        case .credentialOffer:
            return .message("That is a credential offer, not a proof.")
        case .haip(let scan):
            if scan.offer != nil {
                return .message("That is a credential offer, not a proof.")
            }
            return .message("That is a request code. The person sharing scans it in their own Last1 Wallet.")
        case .unrecognized:
            return .message("That QR code is not a Last1 proof. Scan the code the other person's Last1 Wallet shows.")
        }
    }
}
