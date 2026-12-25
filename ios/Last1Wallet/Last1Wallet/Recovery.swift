import Foundation
import Last1WalletCore
import LocalAuthentication
import UIKit

/// Recovery pieces: opening a backup without the 24 words. Any two of three
/// pieces do it (Last1 ID, a trusted person, a printed card).
/// See docs/RECOVERY_PIECES.md.
enum RecoveryClient {
    static let path = "/api/recovery-pieces"
    static let allowedPath = "^/api/recovery-pieces/[A-Za-z0-9_-]{22}$"

    @MainActor
    static func save(code: String, setName: String, with signed: WalletSignedRequest) async throws {
        let (data, status) = try await signed.send("PUT", "\(path)/\(setName)", json: ["piece": code], allowedPath: allowedPath)
        guard (200..<300).contains(status) else { throw WalletSignedRequest.failure(data, status: status) }
    }

    /// A piece that is already gone counts as removed.
    @MainActor
    static func remove(setName: String, with signed: WalletSignedRequest) async throws {
        let (data, status) = try await signed.send("DELETE", "\(path)/\(setName)", json: nil, allowedPath: allowedPath)
        guard (200..<300).contains(status) || status == 404 else { throw WalletSignedRequest.failure(data, status: status) }
    }

    /// On a new iPhone. The bearer comes from the sign-in that just finished
    /// and is not stored. Last1 ID emails the person each time.
    static func releaseRequest(setName: String, bearer: String) throws -> URLRequest {
        guard let url = URL(string: Last1OAuthClient.issuer + path + "/release") else {
            throw WalletError(code: "malformed", message: "Last1 ID could not be reached.")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        request.httpBody = try JSONSerialization.data(withJSONObject: ["set_id": setName])
        return request
    }

    static func release(setName: String, bearer: String, session: URLSession = .shared) async throws -> String {
        let (data, response) = try await session.data(for: try releaseRequest(setName: setName, bearer: bearer))
        let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode), let piece = object?["piece"] as? String else {
            throw WalletError(code: "http", message: object?["error"] as? String ?? "Last1 ID could not be reached.")
        }
        return piece
    }
}

/// Face ID or the passcode, before a piece or a move code is shown.
enum RecoveryUserCheck {
    static func evaluate(reason: String) async throws {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            throw WalletError(code: "biometry", message: "Turn on a passcode in iPhone Settings, then try again.")
        }
        do {
            guard try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) else {
                throw WalletError(code: "canceled", message: "Face ID was canceled.")
            }
        } catch {
            throw WalletError(code: "canceled", message: "Face ID or the passcode did not confirm it's you.")
        }
    }
}

extension WalletModel {
    /// Makes this wallet's recovery key the first time it is needed.
    @discardableResult
    func ownRecovery() throws -> OwnRecovery {
        if let own = recovery.own { return own }
        let own = OwnRecovery()
        try saveRecovery(RecoveryState(own: own, kept: recovery.kept))
        return own
    }

    private func changeOwnRecovery(_ change: (inout OwnRecovery) -> Void) throws {
        var own = try ownRecovery()
        change(&own)
        try saveRecovery(RecoveryState(own: own, kept: recovery.kept))
    }

    private func signedRequest(_ account: Last1Account) async throws -> WalletSignedRequest {
        let context = try await PasskeyUserVerification.evaluate(rpID: account.rpID)
        return WalletSignedRequest(account: account, store: passkeyStore, context: context)
    }

    func giveLast1IDPiece(_ account: Last1Account) async throws {
        let own = try ownRecovery()
        try await RecoveryClient.save(code: own.code(for: .last1ID), setName: own.setName, with: signedRequest(account))
        // The pieces could have been replaced while the request was out.
        guard recovery.own?.setName == own.setName else {
            throw WalletError(code: "recovery_set", message: "Your pieces changed. Try again.")
        }
        try changeOwnRecovery {
            $0.last1Identity = account.identityId
            $0.last1Label = account.label
        }
        await backUpAutomatically()
    }

    func removeLast1IDPiece() async throws {
        guard let own = recovery.own, let identity = own.last1Identity else { return }
        guard let account = last1Accounts.first(where: { $0.identityId == identity }) else {
            throw WalletError(code: "not_linked", message: "Sign in to \(own.last1Label ?? "that Last1 ID") on the Me tab first.")
        }
        try await RecoveryClient.remove(setName: own.setName, with: signedRequest(account))
        try changeOwnRecovery {
            $0.last1Identity = nil
            $0.last1Label = nil
        }
        await backUpAutomatically()
    }

    /// Nil when the person takes it back as "not given yet".
    func setTrustedPerson(_ name: String?) throws {
        let clean = name?.trimmingCharacters(in: .whitespacesAndNewlines)
        try changeOwnRecovery { $0.personName = (clean?.isEmpty ?? true) ? nil : clean }
    }

    func setHasRecoveryCard(_ has: Bool) throws {
        try changeOwnRecovery { $0.hasCard = has }
    }

    func keepPiece(_ text: String, owner: String) throws {
        let clean = owner.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else {
            throw WalletError(code: "malformed", message: "Enter whose piece this is, so you can find it later.")
        }
        let piece = try KeptRecoveryPiece(owner: clean, scanned: text)
        if let own = recovery.own, try own.code(for: .person) == piece.code {
            throw WalletError(code: "malformed", message: "This is your own piece. Someone you trust should scan it with their iPhone.")
        }
        var state = recovery
        state.kept.removeAll { $0.code == piece.code }
        state.kept.append(piece)
        try saveRecovery(state)
    }

    func deleteKeptPiece(_ piece: KeptRecoveryPiece) throws {
        var state = recovery
        state.kept.removeAll { $0.code == piece.code }
        try saveRecovery(state)
    }

    /// Makes a new recovery key, so every piece handed out so far stops
    /// working. Returns what the person should know when part of it failed.
    func replaceRecoveryPieces() async throws -> String? {
        let old = recovery.own
        var signed: WalletSignedRequest?
        if let identity = old?.last1Identity, let account = last1Accounts.first(where: { $0.identityId == identity }) {
            signed = try await signedRequest(account)
        } else {
            try await RecoveryUserCheck.evaluate(reason: "Replace your recovery pieces")
        }
        try saveRecovery(RecoveryState(own: OwnRecovery(), kept: recovery.kept))
        var problems: [String] = []
        // Older files still open with the old pieces, so they go once a new
        // one is in iCloud. That can finish later, on its own.
        askToRemoveOlderBackups()
        await backUpAutomatically(force: true)
        if !automaticBackupEnabled {
            problems.append("Automatic backup is off, so older backups in iCloud stay as they are. The old pieces still open those.")
        } else {
            switch await deleteBackupsBeforeNewest() {
            case .done:
                break
            case .waiting:
                problems.append("Older backups in iCloud are deleted after the new one has uploaded. Until then the old pieces still open them.")
            case .failed:
                problems.append("Older backups in iCloud could not be deleted yet, and the old pieces still open them. Last1 Wallet will try again.")
            }
        }
        if let old, old.last1Identity != nil {
            do {
                guard let signed else { throw WalletError(code: "not_linked", message: "") }
                try await RecoveryClient.remove(setName: old.setName, with: signed)
            } catch {
                problems.append("Last1 ID still has the old piece. It can't open your new backups.")
            }
        }
        return problems.isEmpty ? nil : problems.joined(separator: " ")
    }
}

/// The printed piece, on one page.
@MainActor
enum RecoveryCard {
    static func pdf(code: String, made: Date = Date()) -> Data {
        let page = CGRect(x: 0, y: 0, width: 612, height: 792)
        return UIGraphicsPDFRenderer(bounds: page).pdfData { context in
            context.beginPage()
            let left: CGFloat = 72
            let width = page.width - left * 2
            var top: CGFloat = 72
            func draw(_ text: String, font: UIFont, gap: CGFloat) {
                let style: [NSAttributedString.Key: Any] = [.font: font, .foregroundColor: UIColor.black]
                let string = NSAttributedString(string: text, attributes: style)
                let size = string.boundingRect(with: CGSize(width: width, height: .greatestFiniteMagnitude), options: [.usesLineFragmentOrigin], context: nil)
                string.draw(with: CGRect(x: left, y: top, width: width, height: ceil(size.height)), options: [.usesLineFragmentOrigin], context: nil)
                top += ceil(size.height) + gap
            }
            draw("Last1 Wallet recovery card", font: .boldSystemFont(ofSize: 24), gap: 12)
            draw("This card is one of three pieces. It opens nothing by itself. Together with your Last1 ID or your trusted person's piece, it opens your wallet backup without the 24 words.", font: .systemFont(ofSize: 13), gap: 24)
            if let image = qrImage(code) {
                context.cgContext.interpolationQuality = .none
                image.draw(in: CGRect(x: left, y: top, width: 220, height: 220))
                top += 244
            }
            draw(code, font: .monospacedSystemFont(ofSize: 14, weight: .regular), gap: 24)
            draw("To use it: install Last1 Wallet on your new iPhone, choose your iCloud backup, tap \"I don't have my words\", and scan this card.", font: .systemFont(ofSize: 13), gap: 12)
            draw("Keep it somewhere safe, away from your iPhone. Don't photograph it.", font: .systemFont(ofSize: 13), gap: 12)
            draw("Made \(made.formatted(date: .long, time: .omitted))", font: .systemFont(ofSize: 11), gap: 0)
        }
    }

    static func print(code: String) {
        let controller = UIPrintInteractionController.shared
        let info = UIPrintInfo.printInfo()
        info.jobName = "Recovery card"
        info.outputType = .general
        controller.printInfo = info
        controller.printingItem = pdf(code: code)
        controller.present(animated: true)
    }
}
