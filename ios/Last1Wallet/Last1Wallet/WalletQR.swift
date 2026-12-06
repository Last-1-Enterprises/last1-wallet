import Foundation
import Last1WalletCore

/// Routes a scanned or pasted QR string onto Present or Verify.
enum WalletQR {
    enum PresentResult: Equatable {
        case useRequest(String)
        case message(String)
    }

    enum VerifyResult: Equatable {
        case presentationFrame(String)
        case message(String)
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
        case .walletApproval:
            return .message("That Last1 wallet-approval code was read. This version cannot complete it yet.")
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
        case .verifierRequest, .openID4VP, .last1SignInApproval, .walletApproval:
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
