import Foundation
import LocalAuthentication
import Last1WalletCore
import SwiftUI

/// Last1 Wallet as the person's post-quantum passkey for last1.id.
///
/// One ML-DSA-65 key (a normal Last1 passkey record for last1.id's rp id)
/// serves both ways of signing in:
/// - WebAuthn through the wallet's AutoFill passkey provider, where iOS
///   passes ML-DSA through, and
/// - a QR or link approval on the website, which works whatever iOS allows.
///
/// The key is linked once, right after the wallet signs in to Last1 ID,
/// while its access token is fresh. Approvals after that need no token:
/// last1.id finds the account from the linked key.
/// Which Last1 ID a scanned approval should sign in as.
enum ApprovalAccountResolution: Equatable {
    case account(String)   // identityId to sign in as
    case wrongAccount      // the page pinned an account this wallet does not hold
    case chooseAccount     // more than one account and no pin: the person must choose
    case notLinked         // no Last1 ID on this wallet
}

extension WalletModel {
    static let last1PasskeyName = "Last1 ID"

    /// Decide the account for an approval without ever defaulting silently to
    /// one of several. A page the person is already signed in to pins the
    /// account (`pinned`); otherwise the person's explicit `chosen` is used,
    /// a single account is unambiguous, and more than one with no choice is
    /// refused so a relayed or phished sign-in code cannot be approved for an
    /// account the person did not pick (pen test, 2026-12-11).
    nonisolated static func resolveApprovalAccount(
        accountIDs: [String],
        pinned: String?,
        chosen: String?
    ) -> ApprovalAccountResolution {
        if accountIDs.isEmpty { return .notLinked }
        if let pinned {
            return accountIDs.contains(pinned) ? .account(pinned) : .wrongAccount
        }
        if let chosen, accountIDs.contains(chosen) { return .account(chosen) }
        if accountIDs.count == 1 { return .account(accountIDs[0]) }
        return .chooseAccount
    }

    /// Removes the account and its passkey from this iPhone. last1.id keeps the
    /// passkey row until it is removed in Account security there.
    func signOutOfLast1ID(_ account: Last1Account) {
        if let record = try? passkeyStore.record(credentialID: account.credentialID) {
            PasskeyIdentitySync.remove(record)
        }
        try? passkeyStore.delete(credentialID: account.credentialID)
        var accounts = last1Accounts.filter { $0.identityId != account.identityId }
        accounts.sort { $0.linkedAt < $1.linkedAt }
        saveLast1Accounts(accounts)
        // The relay list on this iPhone belongs to the signed-in accounts.
        let relayCache = RelayAliasCache(directory: passkeyStore.environment.directory)
        if accounts.isEmpty {
            relayCache.delete()
        } else {
            relayCache.remove(account: account.identityId)
        }
        removeReceivedEvents(account: account.identityId)
        Task { await DesktopTrust().signOut(identityID: account.identityId) }
        if approvalAccountID == account.identityId { approvalAccountID = nil }
        reloadSavedPasskeys()
        last1PasskeyMessage = "Signed out of \(account.label) on this iPhone. To stop this passkey on last1.id too, remove Last1 Wallet in Account security there."
    }

    /// Called after a verified sign-in. Never throws into the sign-in flow.
    func linkLast1Passkey(bearer: String, email: String? = nil, name: String? = nil) async {
        do {
            let config = try await Self.fetchPasskeyConfig(bearer: bearer)
            guard let identityId = config.identityId,
                  let userHandle = Self.userHandle(identityId: identityId) else {
                last1PasskeyMessage = "Last1 ID did not say which account to link."
                return
            }
            let label = email ?? name ?? Self.last1PasskeyName
            let context = try await PasskeyUserVerification.evaluate(rpID: config.rpID)
            let existing = try passkeyStore.list().first(where: {
                $0.relyingPartyID == config.rpID && $0.userHandle == userHandle
            })
            let record: PasskeyRecord
            let blob: Data
            var created = false
            if let existing {
                record = existing
                blob = try passkeyStore.keyBlob(credentialID: existing.credentialID)
            } else {
                let generated = try PasskeyKeyStore.generate(authenticationContext: context)
                record = PasskeyRecord(
                    credentialID: PasskeyProviderCeremony.randomCredentialID(),
                    relyingPartyID: config.rpID,
                    userName: label,
                    userHandle: userHandle,
                    displayName: Self.last1PasskeyName,
                    coseAlgorithm: PasskeyAlgorithm.mlDSA65,
                    signCount: 0,
                    createdAt: Date(),
                    backend: generated.backend,
                    publicKey: generated.publicKey
                )
                blob = generated.blob
                try passkeyStore.insert(record, keyBlob: blob)
                created = true
            }
            do {
                // Linking is idempotent on last1.id, so an existing key is sent
                // again: that repairs a link the server lost.
                let binding = walletPasskeyLinkBinding(
                    issuer: Last1OAuthClient.issuer,
                    identityId: identityId,
                    credentialId: record.credentialID.base64URL
                )
                let signature = try PasskeyKeyStore.sign(
                    blob: blob,
                    backend: record.backend,
                    message: Data(binding.utf8),
                    authenticationContext: context
                )
                try await Self.postPasskeyLink(
                    bearer: bearer,
                    credentialID: record.credentialID.base64URL,
                    publicKey: record.publicKey.base64URL,
                    signature: signature.base64URL
                )
            } catch {
                if created { try? passkeyStore.delete(credentialID: record.credentialID) }
                throw error
            }
            PasskeyIdentitySync.save(record)
            var accounts = last1Accounts.filter { $0.identityId != identityId }
            accounts.append(Last1Account(
                identityId: identityId,
                email: email,
                name: name,
                rpID: config.rpID,
                credentialID: record.credentialID,
                linkedAt: Date()
            ))
            saveLast1Accounts(accounts)
            reloadSavedPasskeys()
            last1PasskeyMessage = "Signed in as \(label). Last1 Wallet is your post-quantum passkey for this Last1 ID."
        } catch {
            last1PasskeyMessage = passkeyFlowMessage(
                error,
                fallback: "Last1 Wallet could not be linked as your Last1 ID passkey. Sign in again to retry."
            )
        }
    }

    // MARK: - Accounts on this iPhone

    private var last1AccountsURL: URL {
        passkeyStore.environment.directory.appendingPathComponent("last1-accounts.json")
    }

    func reloadLast1Accounts() {
        defer { reloadAccountsToRestore() }
        guard let data = try? Data(contentsOf: last1AccountsURL),
              let decoded = try? JSONDecoder().decode([Last1Account].self, from: data) else {
            last1Accounts = []
            return
        }
        // An account whose passkey is gone (deleted in Passkeys) is signed out.
        let records = Set(((try? passkeyStore.list()) ?? []).map(\.credentialID))
        last1Accounts = decoded.filter { records.contains($0.credentialID) }
    }

    private var accountsToRestoreURL: URL {
        passkeyStore.environment.directory.appendingPathComponent("accounts-to-restore.json")
    }

    /// Keeps the accounts a restored backup listed until each is signed in again.
    func rememberAccountsToRestore(_ accounts: [RestoredAccount]) {
        var seen = Set<String>()
        let wanted = accounts.filter { seen.insert($0.identityId).inserted }
        do {
            try FileManager.default.createDirectory(at: passkeyStore.environment.directory, withIntermediateDirectories: true)
            if wanted.isEmpty {
                try? FileManager.default.removeItem(at: accountsToRestoreURL)
            } else {
                try JSONEncoder().encode(wanted).write(to: accountsToRestoreURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            }
        } catch {
            // Only a reminder; the backup itself is restored.
        }
        reloadAccountsToRestore()
    }

    /// Drops one from the reminder list, for example one the person will not use again.
    func forgetAccountToRestore(_ account: RestoredAccount) {
        rememberAccountsToRestore(accountsToRestore.filter { $0.identityId != account.identityId })
    }

    private func reloadAccountsToRestore() {
        guard let data = try? Data(contentsOf: accountsToRestoreURL),
              let decoded = try? JSONDecoder().decode([RestoredAccount].self, from: data) else {
            accountsToRestore = []
            return
        }
        let signedIn = Set(last1Accounts.map(\.identityId))
        accountsToRestore = decoded.filter { !signedIn.contains($0.identityId) }
    }

    private func saveLast1Accounts(_ accounts: [Last1Account]) {
        last1Accounts = accounts
        defer { reloadAccountsToRestore() }
        do {
            try FileManager.default.createDirectory(
                at: passkeyStore.environment.directory,
                withIntermediateDirectories: true
            )
            let data = try JSONEncoder().encode(accounts)
            try data.write(to: last1AccountsURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch {
            last1PasskeyMessage = "The account list could not be saved on this iPhone."
        }
    }

    /// A scanned QR or opened link. Checked before anything is shown.
    func openApproval(_ scan: WalletApprovalScan) {
        reloadLast1Accounts()
        approvalDone = false
        approvalMessage = nil
        // Never carry a prior approval's account choice into a new one: with
        // more than one account the person chooses fresh each time.
        approvalAccountID = nil
        do {
            pendingApproval = try scan.request()
        } catch {
            pendingApproval = nil
            approvalMessage = passkeyFlowMessage(error, fallback: "That Last1 ID code could not be used.")
        }
    }

    /// Face ID, then sign the approval binding with the linked passkey.
    func approvePending() async {
        guard let request = pendingApproval, !approvalInFlight else { return }
        approvalInFlight = true
        approvalMessage = nil
        defer { approvalInFlight = false }
        do {
            if let expires = request.expiresAt, expires <= Date() {
                throw WalletError(code: "expired", message: "This code expired. Start again on the website.")
            }
            reloadLast1Accounts()
            guard !last1Accounts.isEmpty else {
                throw WalletError(
                    code: "not_linked",
                    message: "This wallet is not signed in to Last1 ID yet. Open the Me tab, tap Sign in to Last1 ID, then scan again."
                )
            }
            // An approval started by a signed-in page names its account; use it.
            let pinned = try? await Self.fetchApprovalIdentity(session: request.session)
            let account: Last1Account
            switch Self.resolveApprovalAccount(
                accountIDs: last1Accounts.map(\.identityId),
                pinned: pinned,
                chosen: approvalAccountID
            ) {
            case .account(let id):
                guard let match = last1Accounts.first(where: { $0.identityId == id }) else {
                    throw WalletError(code: "choose_account", message: "Choose which Last1 ID to sign in as, then approve.")
                }
                account = match
            case .wrongAccount:
                throw WalletError(
                    code: "wrong_account",
                    message: "This approval is for a Last1 ID that is not signed in on this wallet. Sign in to that account on the Me tab, then scan again."
                )
            case .chooseAccount:
                // With more than one account and no pin, never pick silently:
                // the person must choose who they are signing in as, so a
                // relayed/phished code cannot approve for an unintended account.
                throw WalletError(code: "choose_account", message: "Choose which Last1 ID to sign in as, then approve.")
            case .notLinked:
                throw WalletError(
                    code: "not_linked",
                    message: "This wallet is not signed in to Last1 ID yet. Open the Me tab, tap Sign in to Last1 ID, then scan again."
                )
            }
            guard let record = try passkeyStore.record(credentialID: account.credentialID) else {
                throw WalletError(
                    code: "not_linked",
                    message: "The passkey for \(account.label) is not on this iPhone. Sign in to that account again on the Me tab."
                )
            }
            let context = try await PasskeyUserVerification.evaluate(rpID: record.relyingPartyID)
            let blob = try passkeyStore.keyBlob(credentialID: record.credentialID)
            let signature = try PasskeyKeyStore.sign(
                blob: blob,
                backend: record.backend,
                message: Data(request.binding.utf8),
                authenticationContext: context
            )
            try await Self.postApproval(
                session: request.session,
                body: WalletApprovalCompleteBody(
                    publicKey: record.publicKey.base64URL,
                    signature: signature.base64URL,
                    deviceName: "Last1 Wallet"
                )
            )
            approvalDone = true
            approvalMessage = "Approved. Go back to the website; it signs you in on its own."
        } catch {
            approvalMessage = passkeyFlowMessage(error, fallback: "The approval could not be sent. Try again.")
        }
    }

    func dismissApproval() {
        pendingApproval = nil
        approvalDone = false
        approvalMessage = nil
    }

    // MARK: - Network

    /// last1.id's WebAuthn user id is the identity UUID's 16 bytes.
    static func userHandle(identityId: String) -> Data? {
        let hex = identityId.replacingOccurrences(of: "-", with: "")
        guard hex.count == 32 else { return nil }
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        return Data(bytes)
    }

    static func fetchPasskeyConfig(bearer: String?) async throws -> WalletPasskeyConfig {
        var request = URLRequest(url: try walletPasskeyConfigURL())
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let bearer {
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        }
        let (data, response) = try await URLSession.shared.data(for: request)
        try requireOK(response, data: data, fallback: "Last1 ID could not be reached.")
        return try WalletPasskeyConfig(json: data)
    }

    /// The identity an approval is pinned to, if any (public on last1.id).
    static func fetchApprovalIdentity(session: String) async throws -> String? {
        guard session.allSatisfy({ $0.isHexDigit || $0 == "-" }),
              let url = URL(string: Last1OAuthClient.issuer + "/api/wallet-approval/sessions/\(session)/challenge") else {
            return nil
        }
        let (data, response) = try await URLSession.shared.data(from: url)
        try requireOK(response, data: data, fallback: "Last1 ID could not be reached.")
        let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let identity = object?["identity_id"] as? String
        return (identity?.isEmpty ?? true) ? nil : identity
    }

    static func postPasskeyLink(bearer: String, credentialID: String, publicKey: String, signature: String) async throws {
        var request = URLRequest(url: try walletPasskeyLinkURL())
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        request.httpBody = try walletPasskeyLinkJSON(
            credentialId: credentialID,
            publicKey: publicKey,
            signature: signature,
            deviceName: "Last1 Wallet"
        )
        let (data, response) = try await URLSession.shared.data(for: request)
        try requireOK(response, data: data, fallback: "Last1 ID did not accept the passkey.")
    }

    static func postApproval(session: String, body: WalletApprovalCompleteBody) async throws {
        var request = URLRequest(url: try walletApprovalCompleteURL(session: session))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try walletApprovalCompleteJSON(body)
        let (data, response) = try await URLSession.shared.data(for: request)
        try requireOK(response, data: data, fallback: "Last1 ID did not accept the approval.")
    }

    private static func requireOK(_ response: URLResponse, data: Data, fallback: String) throws {
        guard let http = response as? HTTPURLResponse else {
            throw WalletError(code: "network", message: fallback)
        }
        guard (200..<300).contains(http.statusCode) else {
            let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            let message = (object?["error"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? fallback
            throw WalletError(code: "http_\(http.statusCode)", message: message)
        }
    }
}

/// A Last1 ID account this wallet is signed in to. No tokens are kept:
/// the linked passkey is what proves the account later.
/// A Last1 ID a restored backup was signed in to. Passkeys stay on the old
/// iPhone, so the person signs in to it again here.
struct RestoredAccount: Codable, Equatable, Identifiable, Sendable {
    var identityId: String
    var email: String?
    var name: String?

    var id: String { identityId }

    var label: String {
        if let email, !email.isEmpty { return email }
        if let name, !name.isEmpty { return name }
        return "Last1 ID " + String(identityId.prefix(8))
    }
}

struct Last1Account: Codable, Equatable, Identifiable, Sendable {
    var identityId: String
    var email: String?
    var name: String?
    var rpID: String
    var credentialID: Data
    var linkedAt: Date

    var id: String { identityId }

    var label: String {
        if let email, !email.isEmpty { return email }
        if let name, !name.isEmpty { return name }
        return "Last1 ID " + String(identityId.prefix(8))
    }
}

/// Passkey and Face ID errors carry their own plain message.
func passkeyFlowMessage(_ error: Error, fallback: String) -> String {
    if let passkey = error as? PasskeyError { return passkey.message }
    return walletScreenMessage(error, fallback: fallback)
}

/// The sheet shown for a scanned or opened Last1 ID approval.
struct Last1ApprovalSheet: View {
    @ObservedObject var model: WalletModel

    private var approvalAccount: Binding<String?> {
        Binding(
            // No silent default: the person must pick when they hold more than
            // one account, so a relayed code can't be approved for the wrong one.
            get: { model.approvalAccountID },
            set: { model.approvalAccountID = $0 }
        )
    }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: BrandSpace.md) {
                if let request = model.pendingApproval {
                    Text(request.title)
                        .font(BrandFont.title)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityAddTraits(.isHeader)
                    Text("This signs you in to Last1 ID (auth.last1.id). Approve only if you are signing in right now, on a device in front of you. If someone sent you this code or asked you to scan it, do not approve. It would sign them in as you. Last1 Wallet signs with your post-quantum passkey (ML-DSA-65) after Face ID.")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .fixedSize(horizontal: false, vertical: true)
                    if let expires = request.expiresAt {
                        Text("This code expires \(expires.formatted(date: .omitted, time: .shortened)).")
                            .font(BrandFont.caption)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .accessibilityIdentifier("approval.expires")
                    }
                    if model.last1Accounts.count > 1 && !model.approvalDone {
                        Picker("Sign in as", selection: approvalAccount) {
                            Text("Choose an account").tag(Optional<String>.none)
                            ForEach(model.last1Accounts) { account in
                                Text(account.label).tag(Optional(account.identityId))
                            }
                        }
                        .pickerStyle(.menu)
                        .accessibilityIdentifier("approval.account")
                    } else if model.last1Accounts.count == 1, let only = model.last1Accounts.first {
                        Text("Signing in as \(only.label)")
                            .font(BrandFont.subheadline)
                            .foregroundStyle(BrandColor.foreground)
                    }
                }
                if let message = model.approvalMessage {
                    Text(message)
                        .font(BrandFont.subheadline)
                        .foregroundStyle(model.approvalDone ? BrandColor.success : BrandColor.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("approval.message")
                }
                Spacer()
                if model.approvalDone {
                    Button("Done") { model.dismissApproval() }
                        .buttonStyle(.borderedProminent)
                        .frame(maxWidth: .infinity)
                } else {
                    Button {
                        Task { await model.approvePending() }
                    } label: {
                        if model.approvalInFlight {
                            ProgressView()
                        } else {
                            Text("Approve with Face ID")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .frame(maxWidth: .infinity)
                    .disabled(
                        model.approvalInFlight
                        || model.pendingApproval == nil
                        || (model.last1Accounts.count > 1 && model.approvalAccountID == nil)
                    )
                    .accessibilityIdentifier("approval.approve")
                    Button("Cancel", role: .cancel) { model.dismissApproval() }
                        .frame(maxWidth: .infinity)
                }
            }
            .padding(BrandSpace.lg)
            .background(BrandColor.background)
        }
    }
}

/// Settings: which Last1 ID accounts this wallet is signed in to.
struct Last1AccountsSection: View {
    @ObservedObject var model: WalletModel
    @State private var signingOut: Last1Account?

    var body: some View {
        Section {
            if model.last1Accounts.isEmpty && model.accountsToRestore.isEmpty {
                Text("Not signed in")
                    .font(BrandFont.body)
                    .foregroundStyle(BrandColor.mutedForeground)
                    .accessibilityIdentifier("accounts.none")
            }
            ForEach(model.accountsToRestore) { account in
                HStack {
                    VStack(alignment: .leading, spacing: BrandSpace.xs) {
                        Text(account.label)
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.foreground)
                        Text("From your backup. Sign in again to use it here.")
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.mutedForeground)
                    }
                    Spacer()
                    Button("Sign in") { model.signInToLast1ID() }
                        .buttonStyle(.borderless)
                        .disabled(model.accountSignInInFlight)
                        .accessibilityIdentifier("accounts.restoreSignIn")
                }
                .frame(minHeight: BrandSpace.tap)
                .swipeActions(edge: .trailing) {
                    Button("Forget", role: .destructive) { model.forgetAccountToRestore(account) }
                }
                .accessibilityIdentifier("accounts.toRestore")
            }
            ForEach(model.last1Accounts) { account in
                HStack {
                    VStack(alignment: .leading, spacing: BrandSpace.xs) {
                        Text(account.label)
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.foreground)
                        if let name = account.name, account.email != nil, !name.isEmpty {
                            Text(name)
                                .font(BrandFont.footnote)
                                .foregroundStyle(BrandColor.mutedForeground)
                        }
                        Text("Post-quantum passkey on this iPhone")
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.mutedForeground)
                    }
                    Spacer()
                    Button("Sign out") { signingOut = account }
                        .buttonStyle(.borderless)
                        .accessibilityIdentifier("accounts.signOut")
                }
                .frame(minHeight: BrandSpace.tap)
                .accessibilityIdentifier("accounts.row")
            }
            Button {
                model.signInToLast1ID()
            } label: {
                if model.accountSignInInFlight {
                    ProgressView()
                } else {
                    Label(
                        model.last1Accounts.isEmpty ? "Sign in to Last1 ID" : "Add another account",
                        systemImage: model.last1Accounts.isEmpty ? "person.crop.circle" : "person.crop.circle.badge.plus"
                    )
                }
            }
            .disabled(model.accountSignInInFlight)
            .frame(minHeight: BrandSpace.tap)
            .accessibilityIdentifier("accounts.signIn")
            if let message = model.last1PasskeyMessage ?? model.authorizationMessage {
                Text(message)
                    .font(BrandFont.footnote)
                    .foregroundStyle(BrandColor.foreground)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("accounts.message")
            }
        } header: {
            Text("Last1 ID accounts")
        } footer: {
            Text("Signing in makes this wallet your post-quantum passkey for that account, so you can sign in to last1.id by scanning a code. It also gets that account's ID credential if this iPhone has none. Add another account to use more than one. To sign in on a computer, choose Sign in with Last1 Wallet there and scan the code.")
                .font(BrandFont.footnote)
        }
        .confirmationDialog(
            "Sign out of \(signingOut?.label ?? "this account")?",
            isPresented: Binding(get: { signingOut != nil }, set: { if !$0 { signingOut = nil } }),
            titleVisibility: .visible
        ) {
            Button("Sign out", role: .destructive) {
                if let account = signingOut { model.signOutOfLast1ID(account) }
                signingOut = nil
            }
            Button("Cancel", role: .cancel) { signingOut = nil }
        } message: {
            Text("This removes the account and its passkey from this iPhone. Credentials already in the wallet stay.")
        }
    }
}
