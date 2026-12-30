@preconcurrency import AuthenticationServices
import Foundation
import LocalAuthentication
import Last1WalletCore
import UIKit

@MainActor
final class WalletModel: ObservableObject {
    enum Stage: Equatable {
        case onboarding
        case ready
        case needsRecovery
    }

    @Published private(set) var stage: Stage = .onboarding
    @Published private(set) var credentials: [StoredCredential] = []
    @Published private(set) var identityBatches: [CredentialBatch] = []
    /// Which Last1 ID account each identity batch belongs to, by batch id.
    @Published private(set) var batchOwners: [String: IdentityBatchOwner] = [:]
    /// Received trust events as last fetched, by Last1 ID identity id.
    @Published private(set) var receivedEvents: [String: SavedReceivedEvents] = [:]
    /// The account whose Last1 ID credential is shown and presented. Nil
    /// means any account, which is what a wallet with one account gets.
    @Published var selectedIdentityAccount: String?
    @Published private(set) var notice: String?
    @Published private(set) var keyBackend: KeyBackend = SecureEnclaveKeyStore.backend
    @Published private(set) var verifierID = ""
    @Published private(set) var verifierRequestQR = ""
    @Published private(set) var verifierRequestCode = ""
    @Published private(set) var verifierRequestExpiresAt: Date?
    @Published private(set) var faceIDUnlockEnabled = false
    @Published private(set) var unlockMessage: String?
    @Published private(set) var unlockInFlight = false
    @Published private(set) var backupNudge: String?
    @Published private(set) var statusMessage: String?
    @Published private(set) var savedPasskeys: [PasskeyRecord] = []
    @Published private(set) var passkeyListMessage: String?
    /// A Last1 ID sign-in or action waiting for the person to approve with Face ID.
    @Published var pendingApproval: WalletApprovalRequest?
    @Published var approvalMessage: String?
    @Published var approvalInFlight = false
    @Published var approvalDone = false
    /// Outcome of linking this wallet's passkey to the person's Last1 ID.
    @Published var last1PasskeyMessage: String?
    /// Last1 ID accounts this wallet is signed in to, each with its own passkey.
    @Published var last1Accounts: [Last1Account] = []
    /// The account chosen in the approval sheet when more than one is signed in.
    @Published var approvalAccountID: String?
    /// True while a sign-in started from Me or Relay is open.
    @Published var accountSignInInFlight = false
    /// Accounts a restored backup was signed in to that are not signed in here yet.
    @Published var accountsToRestore: [RestoredAccount] = []

    /// Daily encrypted backup to the person's own iCloud. See AutomaticBackup.swift.
    @Published var automaticBackup: AutomaticBackupRecord?
    @Published var automaticBackupProblem: AutomaticBackupProblem?
    @Published var automaticBackupInFlight = false
    /// Recovery pieces: this wallet's own key, and pieces kept for others. See Recovery.swift.
    @Published private(set) var recovery = RecoveryState()
    var backupFolder: any BackupFolder = ICloudBackupFolder()
    var backupDefaults: UserDefaults = .standard

    let environment: WalletEnvironment
    let passkeyStore: PasskeyStore
    var deletionRequests: DeletionRequestLog
    /// Slug sent as OAuth `client_id`. From Info.plist `Last1OAuthClientID`, or `last1-wallet` when that value is empty.
    let oauthClientID: String
    /// True only after the id_token verifies. A callback alone does not set this.
    @Published private(set) var authorizationReturned = false
    /// Counts authorization codes accepted for the single-use pending record.
    @Published private(set) var callbackAcceptCount = 0
    @Published private(set) var authorizationMessage: String?
    /// True from "Get my Last1 ID credential" until the batch is stored or the attempt fails.
    @Published private(set) var issuanceInFlight = false
    @Published private(set) var issuanceMessage: String?
    /// Shown under "Get a fresh credential" after a batch is saved.
    @Published private(set) var issuanceSuccessMessage: String?
    private var authorization = OAuthAuthorization()
    private var webAuth: IssuerWebAuth?
    /// Set by "Get my Last1 ID credential". It outlives the sign-in sheet, so a
    /// sign-in finished from the emailed link (which returns through the
    /// universal link, not the sheet) still downloads the credential.
    private var issuanceRequested = false
    /// Set while a restore signs in only to fetch Last1 ID's recovery piece.
    /// That sign-in links nothing and downloads no credential.
    private var recoverySignIn: (@MainActor (Result<String, Error>) async -> Void)?
    /// Tests replace the token exchange. The default verifies the id_token against the pinned ML-DSA key.
    var redeemAuthorization: (@MainActor (String, OAuthPending) async -> Void)?
    private var records: CredentialRecordStore?
    private var requests: VerifierRequestBook?
    private var openRequest: VerifierRequest?
    private var statusCache: [String: StatusCacheEntry] = [:]
    private var statusCheckedAt: [String: Int] = [:]
    private var revokingBatches: Set<String> = []
    #if DEBUG
    var setupFailureAfterHolderKey: WalletError?
    /// Runs after the nonce is burned and before the presentation check. Tests use it to overlap two verifies.
    var verificationPause: (@MainActor () async throws -> Void)?
    #endif

    init(environment: WalletEnvironment = .live) {
        self.environment = environment
        if environment == .live {
            self.passkeyStore = PasskeyStore(environment: .live)
            self.deletionRequests = .live
        } else {
            self.deletionRequests = DeletionRequestLog(url: environment.root.appendingPathComponent("deletion-requests.json"))
            self.passkeyStore = PasskeyStore(environment: PasskeyEnvironment(
                directory: environment.root.appendingPathComponent("passkeys", isDirectory: true),
                secItemService: "last1.wallet.test.passkeys.\(environment.root.lastPathComponent)",
                keychainAccessGroup: nil
            ))
        }
        let configured = Bundle.main.object(forInfoDictionaryKey: "Last1OAuthClientID") as? String
        self.oauthClientID = Last1OAuthClient.clientID(configured: configured)
        #if DEBUG
        if environment == .live, ProcessInfo.processInfo.arguments.contains("-reset-wallet") {
            WalletFiles.reset(environment)
        }
        #endif
    }

    var backupFileURL: URL? {
        let url = environment.backupURL
        return FileManager.default.fileExists(atPath: url.path) ? url : nil
    }

    var keyBackendLabel: String {
        switch keyBackend {
        case .secureEnclave:
            return "Secure Enclave"
        case .simulatorSoftwareFallback:
            return "Simulator software key"
        }
    }

    /// Signs in to Last1 ID, then downloads the identity credential batch with the access token.
    func getLast1IDCredential() {
        guard !issuanceInFlight else { return }
        guard stage == .ready else {
            issuanceMessage = "Open your wallet, then try again."
            return
        }
        issuanceMessage = nil
        issuanceSuccessMessage = nil
        authorizationMessage = nil
        issuanceInFlight = true
        issuanceRequested = true
        recoverySignIn = nil
        startIssuerAuthorization(privateWindow: usesPrivateSignInWindow(addingAccount: false))
    }

    /// Signs in to Last1 ID from Me or Relay. The credential is downloaded too
    /// when this iPhone has none for that account.
    func signInToLast1ID() {
        guard !accountSignInInFlight, !issuanceInFlight else { return }
        guard stage == .ready else {
            last1PasskeyMessage = "Open your wallet, then try again."
            return
        }
        last1PasskeyMessage = nil
        authorizationMessage = nil
        issuanceRequested = false
        recoverySignIn = nil
        accountSignInInFlight = true
        startIssuerAuthorization(privateWindow: usesPrivateSignInWindow(addingAccount: true))
    }

    /// Signs in during a restore, before there is a wallet, and hands back
    /// Last1 ID's piece for this backup. The bearer is used once, not stored.
    func signInForRecoveryPiece(setName: String, done: @escaping @MainActor (Result<String, Error>) -> Void) {
        authorizationMessage = nil
        issuanceRequested = false
        recoverySignIn = { result in
            do {
                done(.success(try await RecoveryClient.release(setName: setName, bearer: try result.get())))
            } catch {
                done(.failure(error))
            }
        }
        startIssuerAuthorization(privateWindow: false)
    }

    /// Leaving the restore screen drops the sign-in, so an emailed link opened
    /// later can't finish it as a normal sign-in and link a passkey.
    func cancelRecoverySignIn() {
        guard recoverySignIn != nil else { return }
        recoverySignIn = nil
        authorization.clear()
        closeIssuerSheet()
    }

    /// Sign-in shares Safari's cookies, so someone already signed in to Google
    /// there does not have to sign in to it again. That session can only be one
    /// account, so adding a second account, or getting a credential when there
    /// are several, opens a private window where the person picks the account.
    func usesPrivateSignInWindow(addingAccount: Bool) -> Bool {
        addingAccount ? !last1Accounts.isEmpty : last1Accounts.count > 1
    }

    /// Whether a finished sign-in should download the credential: always when
    /// the person asked for it, otherwise when this iPhone has none for the
    /// account. A batch with no known owner belongs to the first account signed
    /// in to (see `identityOwnerID`), so it counts for that account here too.
    func shouldDownloadCredential(requested: Bool, identityId: String?) -> Bool {
        if requested { return true }
        guard let identityId else { return false }
        return !identityBatches.contains { batch in
            guard !batch.revoked else { return false }
            guard let owner = identityOwnerID(batch) else { return true }
            return owner == identityId
        }
    }

    /// Starts the Last1 ID authorization in `ASWebAuthenticationSession` with the https callback.
    /// A private window does not reuse Safari cookies.
    func startIssuerAuthorization(privateWindow: Bool) {
        let pending = authorization.begin(clientID: oauthClientID)
        let box = IssuerAuthBox()
        box.model = self
        let webAuth = IssuerWebAuth { url, error in
            Task { @MainActor in
                box.model?.completeIssuerSession(callbackURL: url, error: error)
            }
        }
        self.webAuth = webAuth
        guard webAuth.start(pending.authorizeURL, privateWindow: privateWindow) else {
            authorization.clear()
            authorizationReturned = false
            authorizationMessage = "Sign-in could not be completed."
            issuanceInFlight = false
            issuanceRequested = false
            accountSignInInFlight = false
            return
        }
    }

    /// Records a pending authorization without opening a browser. Tests use the returned state.
    func prepareIssuerAuthorization() -> OAuthPending {
        authorization.begin(clientID: oauthClientID)
    }

    func receiveAuthorizationCallback(_ url: URL) {
        // https://wallet.last1.id/approve?... opens a Last1 ID approval, not OAuth.
        if isWalletApprovalAppLink(url) {
            openApproval(WalletApprovalScan(url: url))
            return
        }
        let result = authorization.consume(url)
        switch result {
        case .code, .providerError:
            // The callback can arrive through the universal link while the
            // sign-in sheet is still open, for example after the emailed link
            // was opened in another browser. Close the sheet; its cancel is
            // ignored because nothing is pending any more.
            closeIssuerSheet()
        case .ignored, .rejected:
            // A stale link from an earlier attempt must not close a sheet
            // that is still in use.
            break
        }
        switch result {
        case .ignored:
            return
        case .providerError(let code):
            accountSignInInFlight = false
            authorizationReturned = false
            authorizationMessage = code == "access_denied" ? "Sign-in was cancelled." : "Sign-in could not be completed."
            issuanceInFlight = false
            issuanceRequested = false
        case .rejected(let message):
            authorizationReturned = false
            authorizationMessage = message
            if webAuth == nil {
                issuanceInFlight = false
                issuanceRequested = false
            }
        case .code(let code, let pending):
            callbackAcceptCount += 1
            authorizationMessage = nil
            if issuanceRequested {
                issuanceInFlight = true
            }
            let hook = redeemAuthorization
            let forRecovery = recoverySignIn != nil
            Task { @MainActor in
                if let hook {
                    await hook(code, pending)
                } else {
                    await self.redeemLive(code: code, pending: pending, forRecovery: forRecovery)
                }
            }
        }
    }

    func completeIssuerSession(callbackURL: URL?, error: Error?) {
        webAuth = nil
        if let callbackURL {
            receiveAuthorizationCallback(callbackURL)
            return
        }
        // Nothing pending means the callback already came in another way.
        guard authorization.pending != nil else { return }
        let cancelled = Self.isUserCancel(error)
        authorizationReturned = false
        issuanceInFlight = false
        accountSignInInFlight = false
        if cancelled {
            // Keep the pending sign-in. If they finish from the emailed link on
            // this phone, the universal link completes it.
            authorizationMessage = Self.sheetClosedMessage
        } else {
            authorization.clear()
            issuanceRequested = false
            authorizationMessage = "Sign-in could not be completed."
        }
    }

    /// True only when the person closed the sign-in sheet. iOS also reports
    /// `canceledLogin` when it refuses to open the sheet at all, for example
    /// "Using HTTPS callbacks requires Associated Domains using the
    /// webcredentials service type". That refusal carries a failure reason and
    /// is a failure, not a cancel, so it must not show the "window closed" note.
    static func isUserCancel(_ error: Error?) -> Bool {
        guard let error = error as NSError?,
              error.domain == ASWebAuthenticationSessionError.errorDomain,
              error.code == ASWebAuthenticationSessionError.canceledLogin.rawValue
        else { return false }
        return error.localizedFailureReason == nil
    }

    nonisolated static func issuanceSuccessText(copies: Int) -> String {
        "Fresh credential saved: \(copies) new \(copies == 1 ? "copy" : "copies") on this device."
    }

    static let sheetClosedMessage = "Sign-in window closed. If you signed in from the email link, it finishes here on its own. Otherwise tap the button to try again."

    private func closeIssuerSheet() {
        let open = webAuth
        webAuth = nil
        open?.cancel()
    }

    private func redeemLive(code: String, pending: OAuthPending, forRecovery: Bool) async {
        do {
            let pins = try TrustStore.bundled().oauthKeys
            let tokens = try await fetchOAuthTokens(
                tokenEndpoint: URL(string: Last1OAuthClient.issuer + "/oauth/token")!,
                clientID: pending.clientID,
                code: code,
                redirectURI: pending.redirectURI,
                verifier: pending.verifier
            )
            let verified = try verifyIDToken(
                tokens.idToken,
                pins: pins,
                issuer: Last1OAuthClient.issuer,
                audience: pending.clientID,
                nonce: pending.nonce,
                now: Int(Date().timeIntervalSince1970)
            )
            authorizationMessage = nil
            if forRecovery {
                // Nil when the person left the restore screen meanwhile.
                let handler = recoverySignIn
                recoverySignIn = nil
                await handler?(.success(tokens.accessToken))
                return
            }
            authorizationReturned = true
            let requested = issuanceRequested
            issuanceRequested = false
            // Ask Last1 ID which account signed in, so the credential is kept
            // under that account. Without an answer, one the person asked for
            // is still saved.
            let identityId = try? await Self.fetchPasskeyConfig(bearer: tokens.accessToken).identityId
            if shouldDownloadCredential(requested: requested, identityId: identityId) {
                issuanceInFlight = true
                let owner = identityId.map {
                    IdentityBatchOwner(identityId: $0, label: verified.email ?? verified.name ?? "Last1 ID")
                }
                await downloadIdentityCredential(bearer: tokens.accessToken, owner: owner)
            }
            // While the bearer is fresh, link this wallet as the person's
            // post-quantum passkey for last1.id. The bearer is not stored.
            await linkLast1Passkey(bearer: tokens.accessToken, email: verified.email, name: verified.name)
            accountSignInInFlight = false
        } catch let error as WalletError {
            accountSignInInFlight = false
            authorizationReturned = false
            authorizationMessage = error.message
            issuanceInFlight = false
            issuanceRequested = false
        } catch {
            accountSignInInFlight = false
            authorizationReturned = false
            authorizationMessage = "Sign-in could not be completed."
            issuanceInFlight = false
            issuanceRequested = false
        }
    }

    /// Runs after a verified sign-in. The bearer is used for this download only and is not stored.
    func downloadIdentityCredential(bearer: String, owner: IdentityBatchOwner? = nil, trust: TrustStore? = nil, transport: (any OpenID4VCITransport)? = nil) async {
        defer { issuanceInFlight = false }
        guard stage == .ready else {
            issuanceMessage = "Open your wallet, then try again."
            return
        }
        do {
            let batch = try await issueIdentityBatch(origin: Last1OAuthClient.issuer, bearer: bearer, owner: owner, trust: trust, transport: transport)
            if let owner { selectedIdentityAccount = owner.identityId }
            issuanceMessage = nil
            authorizationMessage = nil
            issuanceSuccessMessage = Self.issuanceSuccessText(copies: batch.copies.count)
        } catch {
            issuanceMessage = identityIssuanceMessage(error)
        }
    }

    /// The newest identity batch that is not revoked, for the selected account.
    var activeIdentityBatch: CredentialBatch? {
        identityBatches.last { !$0.revoked && belongsToSelectedAccount($0) }
    }

    /// Claims the identity credential can disclose, read from one stored copy.
    /// Only the free Last1 ID claims are shown, so every account looks the same.
    var identityClaims: [StoredClaim] {
        identityClaims(in: activeIdentityBatch)
    }

    func identityClaims(in batch: CredentialBatch?) -> [StoredClaim] {
        guard let copy = batch?.copies.first else { return [] }
        return walletIdentityClaims(decodeDisclosureClaims(copy.disclosures))
    }

    /// Copies that have not been given to any verifier yet.
    var identityCopiesUnused: Int {
        identityCopiesUnused(in: activeIdentityBatch)
    }

    func identityCopiesUnused(in batch: CredentialBatch?) -> Int {
        guard let batch else { return 0 }
        let now = Int(Date().timeIntervalSince1970)
        return batch.copies.filter { !$0.revoked && now < $0.exp && !batch.assignedJtis.contains($0.jti) }.count
    }

    /// The account a batch was issued to. A batch saved before accounts were
    /// tracked belongs to the first account this wallet signed in to, which is
    /// the account a one-account wallet downloaded it with.
    func identityOwnerID(_ batch: CredentialBatch) -> String? {
        if let owner = batchOwners[batch.batchId] { return owner.identityId }
        return last1Accounts.min { $0.linkedAt < $1.linkedAt }?.identityId
    }

    private func belongsToSelectedAccount(_ batch: CredentialBatch) -> Bool {
        guard let selectedIdentityAccount else { return true }
        return identityOwnerID(batch) == selectedIdentityAccount
    }

    /// One card per Last1 ID on the ID tab: every signed-in account, with its
    /// credential if this iPhone has one, then any credential whose account
    /// was signed out.
    var identityCards: [IdentityCard] {
        let active = identityBatches.filter { !$0.revoked }
        func newest(for id: String?) -> CredentialBatch? {
            active.last { identityOwnerID($0) == id }
        }
        var cards: [IdentityCard] = []
        var shown = Set<String>()
        for account in last1Accounts.sorted(by: { $0.linkedAt < $1.linkedAt }) {
            shown.insert(account.identityId)
            cards.append(IdentityCard(id: account.identityId, label: account.label, batch: newest(for: account.identityId), signedIn: true))
        }
        for batch in active.reversed() {
            guard let id = identityOwnerID(batch), !shown.contains(id) else { continue }
            shown.insert(id)
            cards.append(IdentityCard(id: id, label: batchOwners[batch.batchId]?.label ?? "Last1 ID", batch: batch, signedIn: false))
        }
        if let unowned = newest(for: nil) {
            cards.append(IdentityCard(id: "", label: "Last1 ID", batch: unowned, signedIn: false))
        }
        return cards
    }

    /// Shows and presents this card's credential from now on.
    func selectIdentity(_ card: IdentityCard) {
        selectedIdentityAccount = card.id.isEmpty ? nil : card.id
    }

    /// Presents the Last1 ID credential as QR frames. Each verifier gets its own copy.
    func presentIdentity(disclose: [String], request: VerifierRequest, trust: TrustStore? = nil) async throws -> HeldPresentation {
        let result = try await presentFromBatch(request: request, disclose: disclose, trust: trust)
        let frames = try PresentationQR.encode(result.presentation)
        return HeldPresentation(
            frames: frames,
            audience: request.aud,
            nonce: request.nonce,
            expiresAt: Date(timeIntervalSince1970: TimeInterval(request.expiresAt))
        )
    }

    func bootstrap() {
        if stage == .ready { return }
        WalletFiles.removeStaleBackupTemps(environment)
        WalletFiles.discardLegacyPasskeyState(environment)
        let storedStatus = WalletFiles.loadStatusCache(environment)
        statusCache = storedStatus.entries
        statusCheckedAt = storedStatus.checkedAt
        refreshBackupNudge()
        switch WalletFiles.readSetup(environment) {
        case .unreadable:
            enterRecovery(recoveryNotice)
            return
        case .missing:
            // A database or backup bundle is an existing wallet. Keychain items with
            // none of those files, and no setup file, protect nothing and are removed.
            if WalletFiles.databaseExists(environment) || WalletFiles.backupExists(environment) {
                enterRecovery(recoveryNotice)
                return
            }
            let holderKeys = holderKeyCount(service: environment.holderService)
            if holderKeys < 0 {
                enterRecovery(recoveryNotice)
                return
            }
            if WalletFiles.recordKeyExists(environment)
                || WalletFiles.passkeyWrapExists(environment)
                || WalletFiles.deviceUnlockWrapExists(environment)
                || BackupKeyStore.exists(service: environment.backupService)
                || holderKeys > 0 {
                do {
                    try WalletFiles.clearOrphanKeychainItems(environment)
                } catch {
                    enterRecovery(recoveryNotice)
                    return
                }
            }
            stage = .onboarding
            notice = nil
            return
        case .ready(let record):
            if WalletFiles.databaseExists(environment), !WalletFiles.recordKeyExists(environment) {
                enterRecovery(WalletFiles.deviceUnlockWrapExists(environment) ? quickUnlockNotice : recoveryNotice)
                return
            }
            do {
                try openReadyWallet(record)
            } catch {
                records = nil
                credentials = []
                identityBatches = []
                enterRecovery(recoveryNotice)
            }
        }
    }

    func completeRecovery(phrase: String) throws {
        var phrase = phrase
        defer { phrase.removeAll() }
        try refuseExistingWallet()
        let seed = try bip39BackupSeed(phrase: phrase)
        phrase.removeAll()
        let now = Int(Date().timeIntervalSince1970)
        let bundle = try exportBackup(credentials: [], exportedAt: now, key: .bip39Seed(seed))
        let opened = try decryptBackup(bundle: bundle, key: .bip39Seed(seed))
        guard opened.credentials.isEmpty else {
            throw WalletError(code: "malformed", message: "The new backup was not empty.")
        }

        var createdKeyID: String?
        var createdBackupKey = false
        var createdBackup = false
        var createdStore = false
        do {
            WalletFiles.discardLegacyPasskeyState(environment)
            WalletFiles.deleteDeviceUnlock(environment)
            try BackupKeyStore.save(seed: seed, service: environment.backupService)
            createdBackupKey = true
            try WalletFiles.writeBackup(bundle, environment: environment, mode: .createNew)
            createdBackup = true
            let created = try SecureEnclaveKeyStore(service: environment.holderService)
                .generateSigningKey(requireUserPresence: true)
            createdKeyID = created.id
            #if DEBUG
            if let failure = setupFailureAfterHolderKey {
                setupFailureAfterHolderKey = nil
                throw failure
            }
            #endif
            try WalletFiles.writeSetup(
                SetupRecord(id: UUID().uuidString, recovery: "bip39", deviceKeyId: created.id, keyBackend: created.backend.rawValue),
                environment: environment
            )
            createdStore = true
            let store = try CredentialRecordStore(environment: environment)
            try store.save([])
            records = store
            credentials = []
            keyBackend = created.backend
            notice = nil
            markReady()
        } catch {
            if let createdKeyID {
                try? SecureEnclaveKeyStore(service: environment.holderService).delete(keyId: createdKeyID)
            }
            if createdBackupKey {
                BackupKeyStore.delete(service: environment.backupService)
            }
            if createdStore {
                WalletFiles.deleteRecordKey(environment)
                WalletFiles.discardLegacyPasskeyState(environment)
                WalletFiles.deleteDeviceUnlock(environment)
                WalletFiles.removeCreatedStore(environment)
            }
            if createdBackup {
                WalletFiles.removeCreatedBackup(environment)
            }
            throw error
        }
    }

    func saveCredentials(_ next: [StoredCredential]) throws {
        guard let records else {
            throw WalletError(code: "not_found", message: "The wallet is not open.")
        }
        let bundle = try sealedBackup(credentials: next)
        let previous = try records.load()
        try records.save(next)
        do {
            try WalletFiles.writeBackup(bundle, environment: environment, mode: .replaceOwned)
        } catch {
            do {
                try records.save(previous)
            } catch {
                throw WalletError(
                    code: "malformed",
                    message: "The backup could not be written, and the previous credentials could not be restored."
                )
            }
            throw error
        }
        credentials = next
        notice = nil
        refreshBackupNudge()
    }

    #if DEBUG
    func addTestCredential() {
        guard records != nil else { return }
        do {
            let created = try DebugTestCredential.issue(holderService: environment.holderService)
            var all = credentials
            all.append(created)
            try saveCredentials(all)
            if let token = created.statusToken, let fetchedAt = created.statusFetchedAt, let maxAge = created.statusMaxAge {
                statusCache[visibleStatusURI(created)] = StatusCacheEntry(token: token, fetchedAt: fetchedAt, maxAge: maxAge)
                try WalletFiles.saveStatusCache(statusCache, environment: environment)
            }
        } catch {
            notice = walletScreenMessage(error, fallback: "Could not add a test credential.")
        }
    }
    #endif

    func issueRequest() throws -> (request: VerifierRequest, qr: String, typed: String) {
        let now = Int(Date().timeIntervalSince1970)
        var request: VerifierRequest?
        try updateBook { book in
            request = book.issue(now: now)
        }
        guard let request else {
            throw WalletError(code: "malformed", message: "The request could not be created.")
        }
        let qr = try VerifierRequestCode.qr(request)
        let typed = try VerifierRequestCode.typed(request)
        openRequest = request
        verifierID = request.aud
        verifierRequestQR = qr
        verifierRequestCode = typed
        verifierRequestExpiresAt = Date(timeIntervalSince1970: TimeInterval(request.expiresAt))
        return (request, qr, typed)
    }

    /// Issues a request when the screen has none, or when the one on screen has expired.
    func renewRequestIfNeeded() throws {
        let now = Int(Date().timeIntervalSince1970)
        if verifierRequestQR.isEmpty || openRequest == nil || now >= (openRequest?.expiresAt ?? 0) {
            _ = try issueRequest()
        }
    }

    /// Downloads signed status lists for pinned issuers, stored copies, and held credentials.
    /// The request is the status-list URL only. Credential contents are not sent.
    /// A failed fetch keeps the cached list. Verification does not call this.
    func refreshStatusLists() async -> String? {
        await refreshHeldStatus(trust: nil, refreshing: URLSessionStatusRefresh(), now: Int(Date().timeIntervalSince1970))
    }

    func refreshHeldStatus(trust: TrustStore?, refreshing: any StatusListRefreshing, now: Int) async -> String? {
        mergeStatusCacheFromDisk()
        let storeIsOpen = openStoreForStatusRefresh()
        do {
            let pinned = try trust ?? TrustStore.bundled()
            let credentialURIs = credentials.map { (uri: visibleStatusURI($0), issuer: $0.iss) }
            // Every list each pinned issuer has published, so verifier mode can
            // check any credential from that issuer offline later. A failed
            // index fetch is skipped; the lists this wallet already knows still refresh.
            var indexedURIs: [(uri: String, issuer: String)] = []
            for (issuer, indexURI) in pinned.statusIndexURIByIssuer.sorted(by: { $0.key < $1.key }) {
                if let uris = try? await refreshing.index(uri: indexURI, issuer: issuer) {
                    indexedURIs += uris.map { (uri: $0, issuer: issuer) }
                }
            }
            let lists = statusListsForBatches(identityBatches, trust: pinned, credentialURIs: credentialURIs, indexedURIs: indexedURIs)
            if lists.isEmpty {
                statusMessage = nil
                return "No issuer status list is configured."
            }
            var firstOffline: String?
            for list in lists {
                let keys = pinned.keysByIssuer[list.issuer] ?? []
                do {
                    let entry = try await refreshing.refresh(uri: list.uri, keys: keys, now: now)
                    statusCache[list.uri] = entry
                    statusCheckedAt[list.uri] = now
                } catch {
                    statusCheckedAt[list.uri] = now
                    if firstOffline == nil {
                        firstOffline = offlineStatusMessage(fetchedAt: statusCache[list.uri]?.fetchedAt, now: now)
                    }
                }
            }
            var deletionFailure: WalletError?
            if storeIsOpen {
                var batches = identityBatches
                let holderKeys = SecureEnclaveKeyStore(service: environment.holderService)
                for index in batches.indices {
                    let keys = pinned.keysByIssuer[batches[index].issuer] ?? []
                    do {
                        try applyCachedStatus(&batches[index], cache: statusCache, keys: keys, now: now, deleteKeys: holderKeys)
                    } catch let error as WalletError {
                        deletionFailure = deletionFailure ?? error
                    }
                    if let error = sweepUnusableCopies(&batches[index], now: now, deleteKeys: holderKeys) {
                        deletionFailure = deletionFailure ?? error
                    }
                }
                identityBatches = batches
                try saveIdentityBatches()
            }
            mergeStatusCacheFromDisk()
            try WalletFiles.saveStatusCache(statusCache, checkedAt: statusCheckedAt, environment: environment)
            let failureText = deletionFailure.map { walletScreenMessage($0, fallback: "A signing key could not be updated.") }
            let message = firstOffline ?? failureText
            statusMessage = message
            return message
        } catch {
            let message = walletScreenMessage(error, fallback: "The status list could not be refreshed.")
            statusMessage = message
            return message
        }
    }

    func rememberStatusList(uri: String, token: String, fetchedAt: Int, maxAge: Int) throws {
        mergeStatusCacheFromDisk()
        statusCache[uri] = StatusCacheEntry(token: token, fetchedAt: fetchedAt, maxAge: maxAge)
        try WalletFiles.saveStatusCache(statusCache, checkedAt: statusCheckedAt, environment: environment)
    }

    func statusCacheAge(uri: String, now: Int = Int(Date().timeIntervalSince1970)) -> Int? {
        guard let fetchedAt = statusCache[uri]?.fetchedAt else { return nil }
        return statusCacheAgeSeconds(fetchedAt: fetchedAt, now: now)
    }

    func issueIdentityBatch(origin: String, bearer: String, owner: IdentityBatchOwner? = nil, count: Int = openID4VCIBatchDefault, advertisedBatchSize: Int? = nil, trust: TrustStore? = nil, transport: (any OpenID4VCITransport)? = nil) async throws -> CredentialBatch {
        guard stage == .ready else {
            throw WalletError(code: "not_found", message: "The wallet is not open.")
        }
        let pinnedTrust = try trust ?? TrustStore.bundled()
        let service = environment.holderService
        Self.beginBatchIssuance(service: service)
        defer { Self.endBatchIssuance(service: service) }
        let keys = SecureEnclaveKeyStore(service: service)
        let authentication = BatchAuthentication()
        #if !targetEnvironment(simulator)
        try await authenticateBatch(authentication.context)
        #endif
        let now = Int(Date().timeIntervalSince1970)
        let origin = try issuerOrigin(origin)
        let client = transport ?? URLSessionOpenID4VCI(origin: origin)
        let advertised: Int
        if let session = client as? URLSessionOpenID4VCI {
            advertised = try await session.identityBatchSize()
        } else {
            advertised = advertisedBatchSize ?? 1
        }
        let batch = try await Last1WalletCore.issueIdentityBatch(
            origin: origin,
            bearer: bearer,
            count: count,
            now: now,
            vct: origin + "/vct/identity",
            transport: client,
            trust: pinnedTrust,
            advertisedBatchSize: advertised,
            deleteKeys: keys,
            makeKey: {
                let createdKey = try keys.generateSigningKey(requireUserPresence: true, authenticationContext: authentication.context)
                let id = createdKey.id
                let signer = HolderSigner { try keys.sign(keyId: id, data: $0, authenticationContext: authentication.context) }
                return (keyId: id, jwk: createdKey.jwk, signer: signer)
            }
        )
        do {
            try storeIdentityBatch(batch, owner: owner)
        } catch {
            for copy in batch.copies {
                try? keys.deleteHolderKey(copy.holderKeyId)
            }
            throw error
        }
        return batch
    }

    private func storeIdentityBatch(_ batch: CredentialBatch, owner: IdentityBatchOwner? = nil) throws {
        guard stage == .ready else {
            throw WalletError(code: "not_found", message: "The wallet is not open.")
        }
        try rejectStoredCopies(identityBatches + [batch])
        identityBatches.append(batch)
        do {
            try saveIdentityBatches()
        } catch {
            identityBatches.removeLast()
            throw error
        }
        if let owner {
            batchOwners[batch.batchId] = owner
            // The batch is saved; a lost owner only means it shows under the
            // first account, as batches from before accounts were tracked do.
            try? records?.saveBatchOwners(batchOwners)
        }
    }

    func revokeIdentityBatch(id: String, origin: String, bearer: String, transport: (any OpenID4VCITransport)? = nil) async throws {
        guard identityBatches.contains(where: { $0.batchId == id }) else {
            throw WalletError(code: "not_found", message: "The batch is not on this device.")
        }
        let origin = try issuerOrigin(origin)
        revokingBatches.insert(id)
        defer { revokingBatches.remove(id) }
        let client = transport ?? URLSessionOpenID4VCI(origin: origin)
        try await postBatchRevocation(origin: origin, batchId: id, bearer: bearer, transport: client)
        guard let index = identityBatches.firstIndex(where: { $0.batchId == id }) else {
            throw WalletError(code: "not_found", message: "The batch is not on this device.")
        }
        var revoked = identityBatches[index]
        let keys = SecureEnclaveKeyStore(service: environment.holderService)
        do {
            try markBatchRevoked(&revoked, keys: keys)
            identityBatches[index] = revoked
            try saveIdentityBatches()
        } catch {
            identityBatches[index] = revoked
            try saveIdentityBatches()
            throw error
        }
    }

    /// Presents one copy. `request` is the challenge from `resolveVerifierRequest`
    /// (a signed request object, or the unsigned `L1R1` code). The audience and nonce come only from that request.
    /// A signed request's presentation audience is the authenticated `client_id`. An unsigned request is shown as an unverified verifier.
    /// A batch that already has this verifier is used before a new copy is assigned from an earlier batch.
    /// A new audience is refused for `batchNewAudienceInterval` seconds after the previous new audience,
    /// so a rotating audience cannot drain the batch. The same audience still reuses its copy.
    /// A missing or stale status list leaves the copy presentable and reports `not_checked`.
    /// An unreadable status token fails this presentation and does not assign a different copy.
    func presentFromBatch(request: VerifierRequest, disclose: [String], trust: TrustStore? = nil) async throws -> BatchPresentation {
        guard stage == .ready else {
            throw WalletError(code: "not_found", message: "The wallet is not open.")
        }
        let now = Int(Date().timeIntervalSince1970)
        if now >= request.expiresAt {
            throw WalletError(code: "request_expired", message: "The verifier request has expired.")
        }
        guard !request.aud.isEmpty, !request.aud.contains(" "), !request.nonce.isEmpty, !request.nonce.contains(" ") else {
            throw WalletError(code: "malformed", message: "The verifier request could not be read.")
        }
        var pinnedTrust = try trust ?? TrustStore.bundled()
        #if DEBUG
        pinnedTrust = DebugDemoData.trust(pinnedTrust)
        #endif
        let holderKeys = SecureEnclaveKeyStore(service: environment.holderService)
        var batches = identityBatches
        var chosen: (index: Int, copy: BatchCopy, needsRefill: Bool)?
        var reported: WalletError?
        let eligible = batches.indices.filter {
            !batches[$0].revoked && !revokingBatches.contains(batches[$0].batchId) && belongsToSelectedAccount(batches[$0])
        }
        let preferred = eligible.filter { batches[$0].assignedAudience[request.aud] != nil }
        let fresh = eligible.filter { batches[$0].assignedAudience[request.aud] == nil }
        for index in preferred + fresh {
            let keys = pinnedTrust.keysByIssuer[batches[index].issuer] ?? []
            do {
                try applyCachedStatus(&batches[index], cache: statusCache, keys: keys, now: now, deleteKeys: holderKeys)
            } catch let error as WalletError {
                reported = reported ?? error
            }
            if let error = sweepUnusableCopies(&batches[index], now: now, deleteKeys: holderKeys) {
                reported = reported ?? error
            }
            if batches[index].revoked { continue }
            let selection: PairwiseSelection
            do {
                selection = try selectPairwise(batch: &batches[index], audience: request.aud, now: now, newAudienceInterval: batchNewAudienceInterval, deleteKeys: holderKeys)
            } catch let error as WalletError where error.code == "batch_exhausted" {
                continue
            } catch let error as WalletError {
                reported = error
                break
            }
            guard let copy = batches[index].copies.first(where: { $0.jti == selection.jti && !$0.revoked && !$0.statusUnreadable && now < $0.exp }) else { continue }
            chosen = (index, copy, selection.needsRefill)
            break
        }
        let previous = identityBatches
        identityBatches = batches
        do {
            try saveIdentityBatches()
        } catch {
            identityBatches = previous
            throw error
        }
        if let reported, (chosen == nil || reported.code == "keychain") {
            throw reported
        }
        guard let chosen else {
            throw WalletError(code: "batch_exhausted", message: "The identity batch needs a refill.")
        }
        let records = try chosen.copy.disclosures.map { try disclosureRecord(from: $0) }
        let service = environment.holderService
        let keyId = chosen.copy.holderKeyId
        let sdJwt = chosen.copy.sdJwt
        let audience = request.aud
        let nonce = request.nonce
        let allowed = walletIdentityDisclose(disclose)
        let presentation = try await Task.detached {
            try Self.signPresentation(
                service: service,
                keyId: keyId,
                sdJwt: sdJwt,
                disclosures: records,
                disclose: allowed,
                audience: audience,
                nonce: nonce,
                iat: now
            )
        }.value
        return BatchPresentation(presentation: presentation, needsRefill: chosen.needsRefill, jti: chosen.copy.jti)
    }

    private func authenticateBatch(_ context: LAContext) async throws {
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            throw WalletError(code: "keychain", message: "The device could not authenticate this batch.")
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Issue your identity credentials") { success, _ in
                if success {
                    continuation.resume()
                } else {
                    continuation.resume(throwing: WalletError(code: "keychain", message: "The device could not authenticate this batch."))
                }
            }
        }
    }

    func present(credential: StoredCredential, disclose: [String], request: VerifierRequest) async throws -> HeldPresentation {
        if presentationBlockedForReissue(credential) {
            throw WalletError(code: "needs_reissue", message: "This credential needs a new signing key before it can be presented. The backup did not include the Secure Enclave key.")
        }
        let now = Int(Date().timeIntervalSince1970)
        if now >= request.expiresAt {
            throw WalletError(code: "request_expired", message: "The verifier request has expired.")
        }
        guard !request.aud.isEmpty, !request.aud.contains(" "), !request.nonce.isEmpty else {
            throw WalletError(code: "malformed", message: "The verifier request could not be read.")
        }
        let service = environment.holderService
        let keyId = credential.holderKeyId
        let sdJwt = credential.sdJwt
        let disclosures = try disclosureRecords(credential.disclosures)
        let audience = request.aud
        let nonce = request.nonce
        let allowed = freeIdentityDisclose(disclose)
        let presentation = try await Task.detached {
            try Self.signPresentation(
                service: service,
                keyId: keyId,
                sdJwt: sdJwt,
                disclosures: disclosures,
                disclose: allowed,
                audience: audience,
                nonce: nonce,
                iat: now
            )
        }.value
        let frames = try PresentationQR.encode(presentation)
        return HeldPresentation(
            frames: frames,
            audience: audience,
            nonce: nonce,
            expiresAt: Date(timeIntervalSince1970: TimeInterval(request.expiresAt))
        )
    }

    func verify(presentation: String, vct: String) async throws -> VerifiedScan {
        let now = Int(Date().timeIntervalSince1970)
        let vct = vct.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !vct.isEmpty else {
            throw WalletError(code: "malformed", message: "Enter the credential type.")
        }
        let binding = try unverifiedKeyBinding(presentation)
        let aud = try requestBook().aud
        let burnedDisplayed = openRequest?.nonce == binding.nonce
        // Burn the nonce on the shared book before any await. A later failure does not put it back.
        try updateBook { book in
            try book.consume(nonce: binding.nonce, now: now)
        }
        if burnedDisplayed {
            _ = try issueRequest()
        }
        #if DEBUG
        if let verificationPause {
            try await verificationPause()
        }
        #endif
        guard binding.audience == aud else {
            throw WalletError(code: "aud_mismatch", message: "KB-JWT aud does not match")
        }
        let result = try await verifyPresentationOffline(
            presentation,
            options: try verifierOptions(audience: aud, nonce: binding.nonce, vct: vct, now: now)
        )
        let disclosed = result.status == "revoked" ? [] : result.disclosed
        return VerifiedScan(disclosed: disclosed, holderBinding: result.holderBinding, status: result.status, statusCacheAge: result.statusCacheAge)
    }

    #if DEBUG
    func debugScanFrames() async throws -> [String] {
        guard let credential = credentials.first else {
            throw WalletError(code: "not_found", message: "Add a credential before the test scan.")
        }
        guard let request = openRequest else {
            throw WalletError(code: "malformed", message: "Issue a verifier request before the test scan.")
        }
        let now = Int(Date().timeIntervalSince1970)
        let service = environment.holderService
        let keyId = credential.holderKeyId
        let sdJwt = credential.sdJwt
        let disclosures = try disclosureRecords(credential.disclosures)
        let presentation = try await Task.detached {
            try Self.signPresentation(
                service: service,
                keyId: keyId,
                sdJwt: sdJwt,
                disclosures: disclosures,
                disclose: ["proof_of_age"],
                audience: request.aud,
                nonce: request.nonce,
                iat: now
            )
        }.value
        var frames = try PresentationQR.encode(presentation)
        frames.reverse()
        return frames
    }
    #endif

    nonisolated private static func signPresentation(service: String, keyId: String, sdJwt: String, disclosures: [DisclosureRecord], disclose: [String], audience: String, nonce: String, iat: Int) throws -> String {
        let keys = SecureEnclaveKeyStore(service: service)
        let signer = HolderSigner { data in
            try keys.sign(keyId: keyId, data: data)
        }
        return try presentCredential(
            sdJwt: sdJwt,
            disclosures: disclosures,
            disclose: disclose,
            holder: signer,
            aud: audience,
            nonce: nonce,
            iat: iat
        )
    }

    private func requestBook() throws -> VerifierRequestBook {
        if let requests { return requests }
        let created = VerifierRequestBook(aud: try WalletFiles.verifierAudience(environment))
        requests = created
        return created
    }

    /// Applies a synchronous book change and stores that result. Callers do not write an older copy back after an await.
    private func updateBook(_ body: (inout VerifierRequestBook) throws -> Void) throws {
        var book = try requestBook()
        try body(&book)
        requests = book
    }

    private func verifierOptions(audience: String, nonce: String, vct: String, now: Int) throws -> VerifyOptions {
        var trust = try TrustStore.bundled()
        #if DEBUG
        trust.keysByIssuer[DebugTestIssuer.iss] = [try DebugTestIssuer.jwk()]
        #endif
        return VerifyOptions(
            expectedAud: audience,
            expectedNonce: nonce,
            expectedVct: vct,
            now: now,
            jwksByIssuer: trust.keysByIssuer,
            statusLists: statusCache,
            offline: true,
            kbMaxAgeSeconds: PresentationQR.lifetimeSeconds,
            acceptListUntilExp: true
        )
    }

    func readBackupBundle() throws -> BackupBundle {
        let data = try Data(contentsOf: environment.backupURL)
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw WalletError(code: "malformed", message: "The backup file could not be read.")
        }
        return try parseBackupBundle(object)
    }

    private func sealedBackup(credentials: [StoredCredential]) throws -> BackupBundle {
        let seed = try BackupKeyStore.load(service: environment.backupService)
        let rows = try credentials.map(backupCredential(from:))
        let bundle = try exportBackup(
            credentials: rows,
            exportedAt: Int(Date().timeIntervalSince1970),
            key: .bip39Seed(seed)
        )
        let opened = try decryptBackup(bundle: bundle, key: .bip39Seed(seed))
        guard opened.credentials.count == rows.count else {
            throw WalletError(code: "malformed", message: "The backup did not include every credential.")
        }
        return bundle
    }

    private static let issuanceLock = NSLock()
    private static var issuanceDepth: [String: Int] = [:]

    static func beginBatchIssuance(service: String) {
        issuanceLock.lock()
        issuanceDepth[service, default: 0] += 1
        issuanceLock.unlock()
    }

    static func endBatchIssuance(service: String) {
        issuanceLock.lock()
        let next = (issuanceDepth[service] ?? 1) - 1
        if next > 0 {
            issuanceDepth[service] = next
        } else {
            issuanceDepth[service] = nil
        }
        issuanceLock.unlock()
    }

    static func batchIssuanceInFlight(service: String) -> Bool {
        issuanceLock.lock()
        defer { issuanceLock.unlock() }
        return (issuanceDepth[service] ?? 0) > 0
    }

    private func sweepStoredHolderState(now: Int, deviceKeyId: String) {
        let keys = SecureEnclaveKeyStore(service: environment.holderService)
        for index in identityBatches.indices {
            _ = sweepUnusableCopies(&identityBatches[index], now: now, deleteKeys: keys)
        }
        let referenced = Set(credentials.map(\.holderKeyId) + identityBatches.flatMap { $0.copies.map(\.holderKeyId) })
        if let ids = try? keys.holderKeyIds() {
            for id in ids where id != deviceKeyId && !referenced.contains(id) {
                try? keys.delete(keyId: id)
            }
        }
        try? saveIdentityBatches()
    }

    private func saveIdentityBatches() throws {
        guard let records else {
            throw WalletError(code: "not_found", message: "The wallet is not open.")
        }
        try records.saveBatches(identityBatches)
    }

    private func refuseExistingWallet() throws {
        let holders = holderKeyCount(service: environment.holderService)
        if holders < 0 {
            throw WalletError(code: "keychain", message: "The signing keys could not be read.")
        }
        if WalletFiles.protectsStoredWallet(environment)
            || WalletFiles.recordKeyExists(environment)
            || BackupKeyStore.exists(service: environment.backupService)
            || holders > 0 {
            throw WalletError(
                code: "wallet_exists",
                message: "A wallet is already on this device. Setup will not replace it."
            )
        }
    }

    func portableBackupData() throws -> Data {
        try portableBackup().data
    }

    /// The sealed file, and what went into it.
    func portableBackup() throws -> (data: Data, contents: BackupContents) {
        guard let walletID = currentWalletID() else {
            throw WalletError(code: "not_found", message: "The wallet is not open.")
        }
        // Every file carries the recovery wrap, so pieces set up later, or a
        // move from this iPhone, can open it.
        try ownRecovery()
        let seed = try BackupKeyStore.load(service: environment.backupService)
        let rows = try credentials.map(backupCredential(from:))
        // Saved passwords go inside the same sealed file, so the 24-word
        // phrase brings them back on a new iPhone.
        let passwords = try PasswordVault(environment: passkeyStore.environment).allWithPasswords()
        let logins = passwords.saved.map { item in
            BackupLogin(
                site: item.record.site,
                username: item.record.username,
                password: item.password,
                createdAt: Int(item.record.createdAt.timeIntervalSince1970),
                updatedAt: Int(item.record.updatedAt.timeIntervalSince1970),
                otpauth: item.code?.uri
            )
        }
        // Passkeys for other sites, so a lost iPhone does not lock the person out.
        let passkeys = try passkeyStore.allForBackup()
        // Which Last1 ID accounts were signed in, so a restore can ask for
        // each again. Their passkeys never leave this iPhone, so only who is kept.
        let accounts = last1Accounts.map { BackupAccount(identityId: $0.identityId, email: $0.email, name: $0.name) }
            + accountsToRestore.map { BackupAccount(identityId: $0.identityId, email: $0.email, name: $0.name) }
        let profiles = autofillStore.loadBook().profiles.filter { !$0.profile.isEmpty }.map { item in
            BackupAutofillProfile(
                id: item.id,
                name: item.name,
                values: item.profile.values,
                fromLast1: item.profile.fromLast1.sorted(),
                updatedAt: item.profile.updatedAt.map { Int($0.timeIntervalSince1970) }
            )
        }
        let requests = deletionRequests.all().map { request in
            BackupDeletionRequest(
                id: request.id,
                site: request.site,
                law: request.law,
                sentFrom: request.sentFrom,
                to: request.to,
                sentAt: Int(request.sentAt.timeIntervalSince1970),
                dueAt: Int(request.dueAt.timeIntervalSince1970)
            )
        }
        let bundle = try exportPortableBackup(
            credentials: rows,
            logins: logins,
            passkeys: passkeys.saved.map { item in
                BackupPasskey(
                    credentialId: item.record.credentialID,
                    site: item.record.relyingPartyID,
                    userName: item.record.userName,
                    userHandle: item.record.userHandle,
                    name: item.record.displayName,
                    algorithm: item.record.coseAlgorithm,
                    createdAt: Int(item.record.createdAt.timeIntervalSince1970),
                    key: item.key
                )
            },
            accounts: accounts,
            autofillProfiles: profiles,
            deletionRequests: requests,
            recovery: recovery,
            exportedAt: Int(Date().timeIntervalSince1970),
            walletID: walletID,
            key: .bip39Seed(seed)
        )
        let data = try JSONSerialization.data(withJSONObject: portableBackupObject(bundle), options: [.sortedKeys])
        return (data, BackupContents(
            passwords: logins.count,
            missingPasswords: passwords.missing.count,
            codes: logins.filter { $0.otpauth != nil }.count,
            passkeys: passkeys.saved.count,
            missingPasskeys: passkeys.missing.count,
            credentials: rows.count,
            profiles: profiles.count,
            accounts: accounts.count
        ))
    }

    func notePortableBackupSaved() {
        let record = BackupHealthRecord(
            savedAt: Int(Date().timeIntervalSince1970),
            credentialIDs: credentials.map(\.credentialId),
            includesProfiles: true
        )
        try? WalletFiles.saveBackupHealth(record, environment: environment)
        refreshBackupNudge()
    }

    func restorePortableBackup(data: Data, phrase: String) throws {
        try refuseRestoreOverExistingWallet()
        var phrase = phrase
        defer { phrase.removeAll() }
        let seed = try bip39BackupSeed(phrase: phrase)
        phrase.removeAll()
        try restorePortableBackup(data: data, seed: seed)
    }

    func useFaceIDUnlock() async {
        if faceIDUnlockEnabled {
            await assertFaceIDUnlock()
        } else {
            await addFaceIDUnlock()
        }
    }

    func addFaceIDUnlock() async {
        guard beginUnlock() else { return }
        defer { endUnlock() }
        guard stage == .ready else {
            unlockMessage = "A 24-word recovery phrase is required before Face ID unlock can be added."
            return
        }
        guard let walletID = currentWalletID() else {
            unlockMessage = "This wallet could not be identified, so Face ID unlock was not stored."
            return
        }
        do {
            let context = try await evaluateFaceID(reason: "Turn on Face ID unlock for Last1 Wallet on this iPhone.")
            let recordKey = try WalletFiles.copyRecordKey(environment)
            let store = DeviceUnlockKeyStore(service: environment.storeService)
            let wrapped = try store.wrapRecordKey(
                recordKey: recordKey,
                walletID: walletID,
                authenticationContext: context
            )
            do {
                try WalletFiles.saveDeviceUnlockWrap(wrapped, environment)
            } catch {
                store.delete()
                throw error
            }
            faceIDUnlockEnabled = true
            unlockMessage = "Face ID unlock is on for this iPhone. It does not replace the 24-word phrase, and it does not survive a lost device."
        } catch let error as WalletError where error.code == "canceled" {
            unlockMessage = canceledUnlockMessage
        } catch is CancellationError {
            unlockMessage = canceledUnlockMessage
        } catch let error as LAError where error.code == .userCancel || error.code == .appCancel || error.code == .systemCancel {
            unlockMessage = canceledUnlockMessage
        } catch {
            unlockMessage = walletScreenMessage(error, fallback: "Face ID unlock could not be completed. The 24-word phrase is unchanged.")
        }
    }

    func assertFaceIDUnlock() async {
        guard beginUnlock() else { return }
        defer { endUnlock() }
        guard stage == .ready || stage == .needsRecovery else {
            unlockMessage = "A 24-word recovery phrase is required before Face ID unlock can be used."
            return
        }
        let wasLocked = stage == .needsRecovery
        do {
            guard let wrapped = try WalletFiles.loadDeviceUnlockWrap(environment) else {
                faceIDUnlockEnabled = false
                unlockMessage = "No Face ID unlock is stored. The 24-word phrase is unchanged."
                return
            }
            guard let walletID = currentWalletID() else {
                unlockMessage = "This wallet could not be identified, so Face ID unlock was not used."
                return
            }
            let context = try await evaluateFaceID(reason: "Unlock Last1 Wallet on this iPhone.")
            let recordKey = try DeviceUnlockKeyStore(service: environment.storeService).unwrapRecordKey(
                wrapped,
                walletID: walletID,
                authenticationContext: context
            )
            try WalletFiles.matchOrRestoreRecordKey(recordKey, environment)
            if wasLocked {
                try reopenAfterQuickUnlock()
                unlockMessage = "Face ID restored the store key on this iPhone. It does not replace the 24-word phrase, and it does not survive a lost device."
            } else {
                unlockMessage = "Face ID matched the store key on this iPhone. It does not replace the 24-word phrase."
            }
        } catch let error as WalletError where error.code == "decrypt_failed" {
            unlockMessage = "Face ID did not unlock the store key. The 24-word phrase is unchanged."
        } catch let error as WalletError where error.code == "device_unlock" || error.code == "store_unreadable" {
            unlockMessage = walletScreenMessage(error, fallback: "Face ID unlock could not be completed. The 24-word phrase is unchanged.")
        } catch let error as WalletError where error.code == "canceled" {
            unlockMessage = canceledUnlockMessage
        } catch is CancellationError {
            unlockMessage = canceledUnlockMessage
        } catch let error as LAError where error.code == .userCancel || error.code == .appCancel || error.code == .systemCancel {
            unlockMessage = canceledUnlockMessage
        } catch {
            unlockMessage = walletScreenMessage(error, fallback: "Face ID unlock could not be completed. The 24-word phrase is unchanged.")
        }
    }

    func removeFaceIDUnlock() {
        guard beginUnlock() else { return }
        defer { endUnlock() }
        WalletFiles.deleteDeviceUnlock(environment)
        faceIDUnlockEnabled = false
        unlockMessage = "Face ID unlock was removed from this iPhone. The 24-word phrase is unchanged."
    }

    func reloadSavedPasskeys() {
        reloadLast1Accounts()
        do {
            savedPasskeys = try passkeyStore.list().sorted { lhs, rhs in
                if lhs.relyingPartyID == rhs.relyingPartyID {
                    return lhs.title.localizedCaseInsensitiveCompare(rhs.title) == .orderedAscending
                }
                return lhs.relyingPartyID.localizedCaseInsensitiveCompare(rhs.relyingPartyID) == .orderedAscending
            }
            passkeyListMessage = nil
        } catch {
            savedPasskeys = []
            passkeyListMessage = "Saved passkeys could not be read."
        }
    }

    func renameSavedPasskey(id: Data, displayName: String) {
        do {
            try passkeyStore.updateDisplayName(credentialID: id, displayName: displayName)
            passkeyListMessage = nil
            reloadSavedPasskeys()
        } catch {
            passkeyListMessage = "That passkey could not be renamed."
        }
    }

    func deleteSavedPasskey(id: Data) {
        do {
            let record = try passkeyStore.record(credentialID: id)
            try passkeyStore.delete(credentialID: id)
            if let record {
                PasskeyIdentitySync.remove(record)
            }
            passkeyListMessage = nil
            reloadSavedPasskeys()
        } catch {
            passkeyListMessage = "That passkey could not be deleted."
        }
    }

    func beginUnlock() -> Bool {
        guard !unlockInFlight else { return false }
        unlockInFlight = true
        return true
    }

    func endUnlock() {
        unlockInFlight = false
    }

    private func evaluateFaceID(reason: String) async throws -> LAContext? {
        #if targetEnvironment(simulator)
        return nil
        #else
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            throw WalletError(
                code: "biometry",
                message: "Turn on Face ID in iPhone Settings, then try again. The 24-word phrase is unchanged."
            )
        }
        do {
            let ok = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
            guard ok else {
                throw WalletError(code: "canceled", message: canceledUnlockMessage)
            }
            return context
        } catch let error as WalletError {
            throw error
        } catch let error as LAError where error.code == .userCancel || error.code == .appCancel || error.code == .systemCancel {
            throw WalletError(code: "canceled", message: canceledUnlockMessage)
        } catch {
            throw WalletError(
                code: "biometry",
                message: "Face ID could not be used. The 24-word phrase is unchanged."
            )
        }
        #endif
    }

    private func currentWalletID() -> String? {
        guard case .ready(let record) = WalletFiles.readSetup(environment), !record.id.isEmpty else { return nil }
        return record.id
    }

    private func reopenAfterQuickUnlock() throws {
        guard case .ready(let record) = WalletFiles.readSetup(environment) else {
            throw WalletError(code: "store_unreadable", message: "The wallet setup could not be read.")
        }
        try openReadyWallet(record)
    }

    private func openReadyWallet(_ record: SetupRecord) throws {
        let store = try CredentialRecordStore(environment: environment)
        credentials = try store.load()
        identityBatches = try store.loadBatches()
        batchOwners = store.loadBatchOwners()
        receivedEvents = store.loadReceivedEvents()
        recovery = try store.loadRecovery()
        records = store
        keyBackend = KeyBackend(rawValue: record.keyBackend) ?? SecureEnclaveKeyStore.backend
        if !Self.batchIssuanceInFlight(service: environment.holderService) {
            sweepStoredHolderState(now: Int(Date().timeIntervalSince1970), deviceKeyId: record.deviceKeyId)
        }
        notice = nil
        markReady()
    }

    private func markReady() {
        faceIDUnlockEnabled = WalletFiles.deviceUnlockWrapExists(environment)
        reloadSavedPasskeys()
        stage = .ready
        loadAutomaticBackupRecord()
        refreshBackupNudge()
        #if DEBUG
        DebugDemoData.seedIfNeeded(self)
        #endif
    }

    /// The seed comes from the 24 words or from two recovery pieces.
    func restorePortableBackup(data: Data, seed: Data) throws {
        try refuseRestoreOverExistingWallet()
        guard seed.count == 64 else {
            throw WalletError(code: "malformed", message: "backup seed must be 64 bytes")
        }
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw WalletError(code: "malformed", message: "The backup file could not be read.")
        }
        let bundle = try parsePortableBackup(object)
        if bundle.v != portableBackupVersion {
            throw WalletError(code: "malformed", message: "This backup file is not a version 2 wallet backup.")
        }
        let expected = bundle.walletID
        let opened = try openPortableBackup(bundle: bundle, key: .bip39Seed(seed), walletID: expected)
        let restored = opened.credentials.map { credential -> StoredCredential in
            StoredCredential(
                credentialId: credential.credentialId,
                sdJwt: credential.sdJwt,
                disclosures: credential.disclosures.map(\.disclosure),
                holderKeyId: "",
                holderBinding: credential.holderBinding,
                status: "needs re-issue",
                statusIndex: credential.statusIndex,
                statusURI: credential.statusURI,
                vct: credential.vct,
                iss: credential.iss,
                claims: [],
                needsReissue: true
            )
        }
        try installRestoredWallet(seed: seed, walletID: expected, credentials: restored)
        // Keeps the same recovery key, so pieces already given out stay good.
        var lostPieces = false
        if let recovery = opened.recovery {
            do { try saveRecovery(recovery) } catch { lostPieces = true }
        }
        let restoredLogins = restoreLogins(opened.logins)
        let restoredPasskeys = restorePasskeys(opened.passkeys)
        let restoredProfiles = restoreProfiles(opened.autofillProfiles)
        restoreDeletionRequests(opened.deletionRequests)
        rememberAccountsToRestore(opened.accounts.map { RestoredAccount(identityId: $0.identityId, email: $0.email, name: $0.name) })
        let accountCount = accountsToRestore.count
        let health = BackupHealthRecord(savedAt: opened.exportedAt, credentialIDs: restored.map(\.credentialId), includesProfiles: true)
        try? WalletFiles.saveBackupHealth(health, environment: environment)
        refreshBackupNudge()
        notice = "Backup restored. These credentials need a new signing key before they can be presented. The Secure Enclave key was not in the backup."
            + (restoredLogins > 0 ? " \(restoredLogins) saved \(restoredLogins == 1 ? "password was" : "passwords were") restored." : "")
            + (restoredProfiles > 0 ? " \(restoredProfiles) AutoFill \(restoredProfiles == 1 ? "profile was" : "profiles were") restored." : "")
            + (accountCount > 0 ? " Sign back in to your \(accountCount == 1 ? "Last1 ID" : "\(accountCount) Last1 IDs") on the Me tab." : "")
        if restoredPasskeys.count > 0 {
            notice?.append(" \(restoredPasskeys.count) \(restoredPasskeys.count == 1 ? "passkey was" : "passkeys were") restored.")
        }
        if !restoredPasskeys.failedSites.isEmpty {
            notice?.append(" These sites' passkeys could not be restored: \(restoredPasskeys.failedSites.joined(separator: ", ")). Keep this backup and add a new passkey on each site.")
        }
        if lostPieces {
            notice?.append(" Your recovery pieces could not be kept. Set them up again on the Me tab, under Recovery.")
        }
    }

    /// Puts saved passwords from a backup file back in the vault and the
    /// QuickType bar. Returns how many were restored.
    private func restoreLogins(_ logins: [BackupLogin]) -> Int {
        let vault = PasswordVault(environment: passkeyStore.environment)
        var count = 0
        for login in logins {
            guard let record = try? vault.save(
                site: login.site,
                username: login.username,
                password: login.password,
                code: login.otpauth.flatMap { try? OneTimeCode($0) },
                now: Date(timeIntervalSince1970: TimeInterval(login.updatedAt)),
                createdAt: Date(timeIntervalSince1970: TimeInterval(login.createdAt))
            ) else { continue }
            LoginIdentitySync.save(record)
            count += 1
        }
        return count
    }

    /// Puts passkeys for other sites back. Returns how many, and the sites whose
    /// passkey could not be restored. Last1 ID keys are never in a backup, so an
    /// entry that claims to be one is ignored.
    private func restorePasskeys(_ passkeys: [BackupPasskey]) -> (count: Int, failedSites: [String]) {
        var count = 0
        var failedSites: [String] = []
        for item in passkeys where !PasskeyAlgorithm.isLast1(item.site) {
            guard let publicKey = try? PasskeyKeyStore.publicKey(blob: item.key, algorithm: item.algorithm) else {
                failedSites.append(item.site)
                continue
            }
            let record = PasskeyRecord(
                credentialID: item.credentialId,
                relyingPartyID: item.site,
                userName: item.userName,
                userHandle: item.userHandle,
                displayName: item.name,
                coseAlgorithm: item.algorithm,
                signCount: 0,
                createdAt: Date(timeIntervalSince1970: TimeInterval(item.createdAt)),
                backend: .keychain,
                publicKey: publicKey
            )
            do {
                guard try passkeyStore.restore(record, key: item.key) else { continue }
                PasskeyIdentitySync.save(record)
                count += 1
            } catch {
                failedSites.append(item.site)
            }
        }
        if count > 0 { reloadSavedPasskeys() }
        return (count, failedSites)
    }

    private var autofillStore: AutofillProfileStore {
        AutofillProfileStore(directory: passkeyStore.environment.directory)
    }

    /// Puts AutoFill profiles from a backup file back. Returns how many.
    private func restoreProfiles(_ profiles: [BackupAutofillProfile]) -> Int {
        guard !profiles.isEmpty else { return 0 }
        var book = autofillStore.loadBook()
        book.restore(profiles.map { item in
            NamedAutofillProfile(
                id: item.id,
                name: item.name,
                profile: AutofillProfile(
                    values: item.values,
                    fromLast1: Set(item.fromLast1),
                    updatedAt: item.updatedAt.map { Date(timeIntervalSince1970: TimeInterval($0)) }
                )
            )
        })
        do {
            try autofillStore.saveBook(book)
            return profiles.count
        } catch {
            return 0
        }
    }

    private func restoreDeletionRequests(_ requests: [BackupDeletionRequest]) {
        let known = Set(deletionRequests.all().map(\.id))
        for request in requests where !known.contains(request.id) {
            try? deletionRequests.add(SentDeletionRequest(
                id: request.id,
                site: request.site,
                law: request.law,
                sentFrom: request.sentFrom,
                to: request.to,
                sentAt: Date(timeIntervalSince1970: TimeInterval(request.sentAt)),
                dueAt: Date(timeIntervalSince1970: TimeInterval(request.dueAt))
            ))
        }
    }

    /// Restore installs a wallet only when this device does not already have one.
    private func refuseRestoreOverExistingWallet() throws {
        if stage == .ready || records != nil || currentWalletID() != nil || WalletFiles.protectsStoredWallet(environment) {
            throw WalletError(
                code: "wallet_exists",
                message: "A wallet is already on this device. Restore will not replace it."
            )
        }
    }

    private func mergeStatusCacheFromDisk() {
        let stored = WalletFiles.loadStatusCache(environment)
        for (uri, entry) in stored.entries {
            if let current = statusCache[uri], current.fetchedAt >= entry.fetchedAt {
                continue
            }
            statusCache[uri] = entry
        }
        for (uri, checked) in stored.checkedAt {
            if let current = statusCheckedAt[uri], current >= checked {
                continue
            }
            statusCheckedAt[uri] = checked
        }
    }

    /// Opens the credential store when the record key is available. A locked or missing store skips batch work.
    private func openStoreForStatusRefresh() -> Bool {
        if records != nil { return true }
        guard WalletFiles.databaseExists(environment), WalletFiles.recordKeyExists(environment) else {
            return false
        }
        do {
            let store = try CredentialRecordStore(environment: environment)
            let loaded = try store.load()
            let batches = try store.loadBatches()
            recovery = try store.loadRecovery()
            records = store
            credentials = loaded
            identityBatches = batches
            batchOwners = store.loadBatchOwners()
            receivedEvents = store.loadReceivedEvents()
            return true
        } catch {
            records = nil
            return false
        }
    }

    private func installRestoredWallet(seed: Data, walletID: String, credentials restored: [StoredCredential]) throws {
        try refuseExistingWallet()
        var createdKeyID: String?
        var createdBackupKey = false
        var createdBackup = false
        var createdStore = false
        do {
            try BackupKeyStore.save(seed: seed, service: environment.backupService)
            createdBackupKey = true
            let rows = try restored.map(backupCredential(from:))
            let bundle = try exportBackup(credentials: rows, exportedAt: Int(Date().timeIntervalSince1970), key: .bip39Seed(seed))
            try WalletFiles.writeBackup(bundle, environment: environment, mode: .createNew)
            createdBackup = true
            let created = try SecureEnclaveKeyStore(service: environment.holderService).generateSigningKey(requireUserPresence: true)
            createdKeyID = created.id
            try WalletFiles.writeSetup(
                SetupRecord(id: walletID, recovery: "bip39", deviceKeyId: created.id, keyBackend: created.backend.rawValue),
                environment: environment
            )
            createdStore = true
            let store = try CredentialRecordStore(environment: environment)
            try store.save(restored)
            records = store
            credentials = restored
            keyBackend = created.backend
            notice = nil
            markReady()
        } catch {
            if let createdKeyID {
                try? SecureEnclaveKeyStore(service: environment.holderService).delete(keyId: createdKeyID)
            }
            if createdBackupKey {
                BackupKeyStore.delete(service: environment.backupService)
            }
            if createdStore {
                WalletFiles.deleteRecordKey(environment)
                WalletFiles.removeCreatedStore(environment)
            }
            if createdBackup {
                WalletFiles.removeCreatedBackup(environment)
            }
            throw error
        }
    }

    func saveRecovery(_ state: RecoveryState) throws {
        guard let records else {
            throw WalletError(code: "store_unreadable", message: "Unlock the wallet first.")
        }
        try records.saveRecovery(state)
        recovery = state
    }

    /// Keeps one account's received events in the encrypted store.
    func saveReceivedEvents(_ saved: SavedReceivedEvents, account: String) throws {
        guard let records else {
            throw WalletError(code: "store_unreadable", message: "Unlock the wallet first.")
        }
        var all = receivedEvents
        all[account] = saved
        try records.saveReceivedEvents(all)
        receivedEvents = all
    }

    func removeReceivedEvents(account: String) {
        guard receivedEvents.removeValue(forKey: account) != nil else { return }
        try? records?.saveReceivedEvents(receivedEvents)
    }

    func refreshBackupNudge() {
        if automaticBackupEnabled, automaticBackup?.coversReminder(now: Date()) == true {
            backupNudge = automaticBackup?.contents?.missingPasswordsText
            return
        }
        let health = WalletFiles.loadBackupHealth(environment)
        let filledProfiles = autofillStore.loadBook().profiles.filter { !$0.profile.isEmpty }
        backupNudge = BackupHealth.nudge(
            savedAt: health?.savedAt,
            savedCredentialIDs: Set(health?.credentialIDs ?? []),
            currentCredentialIDs: Set(credentials.map(\.credentialId)),
            passwordsChangedAt: (PasswordVault(environment: passkeyStore.environment).list().map(\.updatedAt)
                + ((try? passkeyStore.list()) ?? []).filter(\.isBackedUp).map(\.createdAt))
                .map { Int($0.timeIntervalSince1970) }.max(),
            profilesChangedAt: filledProfiles.compactMap { $0.profile.updatedAt.map { Int($0.timeIntervalSince1970) } }.max(),
            profilesMissing: !filledProfiles.isEmpty && health?.includesProfiles != true,
            now: Int(Date().timeIntervalSince1970)
        )
    }

    /// Erases this wallet from this iPhone: credentials, holder keys, the store
    /// key, Face ID unlock, saved passkeys, sent account deletion requests, and the
    /// backup bundle inside the app.
    /// Backups in Files and iCloud stay where they are. Used after
    /// Last1 ID account deletion (App Store guideline 5.1.1(v)) and on its own.
    func eraseWallet() {
        records = nil
        requests = nil
        openRequest = nil
        statusCache = [:]
        statusCheckedAt = [:]
        revokingBatches = []
        authorization = OAuthAuthorization()
        webAuth = nil
        issuanceRequested = false
        recoverySignIn = nil
        issuanceInFlight = false
        authorizationReturned = false

        for record in (try? passkeyStore.list()) ?? [] {
            PasskeyIdentitySync.remove(record)
        }
        // Saved passwords live in the same keychain service and folder, so
        // reset() deletes them; take them out of the QuickType bar first.
        for login in PasswordVault(environment: passkeyStore.environment).list() {
            LoginIdentitySync.remove(login)
        }
        passkeyStore.reset()
        deletionRequests.removeAll()
        DesktopPairingStore.live.removeAll()
        DesktopCenter.shared.forgetPushTokens()
        RoomsModel.shared.erase()
        RoomsModel.practice().erase()
        RoomAccess.shared.forget()
        // Stops alerts now. Removing the phone from the account's list needs a
        // signature, so that is done on the Rooms screen or the website.
        UIApplication.shared.unregisterForRemoteNotifications()
        last1Accounts = []
        accountsToRestore = []
        approvalAccountID = nil
        WalletFiles.deleteRecordKey(environment)
        WalletFiles.discardLegacyPasskeyState(environment)
        WalletFiles.deleteDeviceUnlock(environment)
        BackupKeyStore.delete(service: environment.backupService)
        WalletFiles.reset(environment)

        credentials = []
        identityBatches = []
        batchOwners = [:]
        receivedEvents = [:]
        recovery = RecoveryState()
        selectedIdentityAccount = nil
        savedPasskeys = []
        faceIDUnlockEnabled = false
        unlockMessage = nil
        backupNudge = nil
        automaticBackup = nil
        automaticBackupProblem = nil
        statusMessage = nil
        passkeyListMessage = nil
        authorizationMessage = nil
        issuanceMessage = nil
        issuanceSuccessMessage = nil
        verifierID = ""
        verifierRequestQR = ""
        verifierRequestCode = ""
        verifierRequestExpiresAt = nil
        notice = nil
        stage = .onboarding
    }

    /// True when iOS copied this app from another iPhone: the in-app bundle came
    /// along, but the store and every key stayed on the old iPhone. There is
    /// nothing here to open, so restoring over it loses nothing.
    var movedFromAnotherIPhone: Bool {
        stage == .needsRecovery
            && WalletFiles.readSetup(environment) == .missing
            && !WalletFiles.databaseExists(environment)
            && WalletFiles.backupExists(environment)
            && !WalletFiles.recordKeyExists(environment)
            && !WalletFiles.deviceUnlockWrapExists(environment)
            && !BackupKeyStore.exists(service: environment.backupService)
            && holderKeyCount(service: environment.holderService) == 0
    }

    /// Goes to the welcome screen on a moved iPhone, where a backup can be
    /// restored. The bundle that came along is renamed, not deleted.
    func setUpMovedIPhone() throws {
        guard movedFromAnotherIPhone else {
            throw WalletError(code: "wallet_exists", message: "A wallet is already on this device. Setup will not replace it.")
        }
        try FileManager.default.moveItem(
            at: environment.backupURL,
            to: environment.exportDirectory.appendingPathComponent("moved-\(UUID().uuidString).json")
        )
        notice = nil
        stage = .onboarding
    }

    private func enterRecovery(_ message: String) {
        notice = message
        faceIDUnlockEnabled = WalletFiles.deviceUnlockWrapExists(environment)
        stage = .needsRecovery
    }

    private var recoveryNotice: String {
        "This wallet is already on this device, but it could not be opened. Starting setup again would erase it, so this screen does not create a new wallet."
    }

    private var quickUnlockNotice: String {
        "The store key is missing on this iPhone. Face ID unlock can restore it here. It does not replace the 24-word phrase, and it does not survive a lost device."
    }

    private var canceledUnlockMessage: String {
        "Face ID unlock was canceled. The 24-word phrase is unchanged."
    }
}

private final class BatchAuthentication: @unchecked Sendable {
    let context = SecureEnclaveKeyStore.batchAuthenticationContext()
}

struct BatchPresentation: Equatable {
    var presentation: String
    var needsRefill: Bool
    var jti: String
}

struct HeldPresentation: Equatable {
    var frames: [String]
    var audience: String
    var nonce: String
    var expiresAt: Date
}

struct VerifiedScan: Equatable {
    var disclosed: [DisclosedClaim]
    var holderBinding: String?
    var status: String
    var statusCacheAge: Int?
}

func scanStatusLabel(_ scan: VerifiedScan) -> String {
    switch scan.status {
    case "valid":
        return "valid"
    case "revoked":
        return "revoked"
    case "valid_as_of":
        let age = readableCacheAge(scan.statusCacheAge ?? 0)
        return "not revoked as of \(age) ago (offline list)"
    case "not_checked":
        let age = readableCacheAge(scan.statusCacheAge ?? 0)
        return "not checked (stale cache, \(age) old)"
    default:
        return "not checked"
    }
}

func coversSensitiveScreen(sceneIsActive: Bool) -> Bool {
    !sceneIsActive
}

protocol StatusListRefreshing: Sendable {
    /// Fetches one status-list URL. Callers must not pass credential contents.
    func refresh(uri: String, keys: [PublicJWK], now: Int) async throws -> StatusCacheEntry
    /// Fetches an issuer's status list index and returns the list URLs it names.
    func index(uri: String, issuer: String) async throws -> [String]
}

extension StatusListRefreshing {
    func index(uri: String, issuer: String) async throws -> [String] { [] }
}

struct URLSessionStatusRefresh: StatusListRefreshing {
    func refresh(uri: String, keys: [PublicJWK], now: Int) async throws -> StatusCacheEntry {
        let session = URLSession(configuration: .ephemeral)
        return try await refreshStatusList(uri: uri, keys: keys, now: now, session: session)
    }

    func index(uri: String, issuer: String) async throws -> [String] {
        guard let origin = try? issuerOrigin(issuer), statusListOrigin(uri) == origin, let url = URL(string: uri) else {
            throw WalletError(code: "malformed", message: "status list index is not on the issuer's origin")
        }
        let session = URLSession(configuration: .ephemeral)
        let (data, response) = try await session.data(from: url)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw WalletError(code: "status_invalid", message: "status list index fetch failed")
        }
        return try statusListIndexURIs(data, issuer: issuer)
    }
}

func statusCacheAgeSeconds(fetchedAt: Int, now: Int) -> Int {
    max(0, now - fetchedAt)
}

func readableCacheAge(_ seconds: Int) -> String {
    let seconds = max(0, seconds)
    if seconds < 60 {
        return seconds == 1 ? "1 second" : "\(seconds) seconds"
    }
    if seconds < 3_600 {
        let minutes = seconds / 60
        let remainder = seconds % 60
        let minuteText = minutes == 1 ? "1 minute" : "\(minutes) minutes"
        if remainder == 0 { return minuteText }
        let secondText = remainder == 1 ? "1 second" : "\(remainder) seconds"
        return "\(minuteText), \(secondText)"
    }
    let hours = seconds / 3_600
    let minutes = (seconds % 3_600) / 60
    let hourText = hours == 1 ? "1 hour" : "\(hours) hours"
    if minutes == 0 { return hourText }
    let minuteText = minutes == 1 ? "1 minute" : "\(minutes) minutes"
    return "\(hourText), \(minuteText)"
}

func offlineStatusMessage(fetchedAt: Int?, now: Int) -> String {
    guard let fetchedAt else {
        return "The status list could not be refreshed, and there is no cached list."
    }
    let age = readableCacheAge(statusCacheAgeSeconds(fetchedAt: fetchedAt, now: now))
    return "The status list could not be refreshed. The cached list is \(age) old."
}

enum BackupHealth {
    /// A saved file older than this gets a nudge. 30 days.
    static let staleAfterSeconds = 30 * 24 * 60 * 60

    static func nudge(
        savedAt: Int?,
        savedCredentialIDs: Set<String>,
        currentCredentialIDs: Set<String>,
        passwordsChangedAt: Int? = nil,
        profilesChangedAt: Int? = nil,
        profilesMissing: Bool = false,
        now: Int
    ) -> String? {
        guard let savedAt else {
            return "No backup is saved in Files yet. Save one when you can. The 24-word phrase stays the way to restore it."
        }
        if !currentCredentialIDs.isSubset(of: savedCredentialIDs) {
            return "New credentials are not in the saved backup."
        }
        if let passwordsChangedAt, passwordsChangedAt > savedAt {
            return "Passwords saved or changed since your last backup are not in it."
        }
        if profilesMissing {
            return "Your AutoFill profiles are not in the saved backup. Save a new one to add them."
        }
        if let profilesChangedAt, profilesChangedAt > savedAt {
            return "AutoFill details changed since your last backup are not in it."
        }
        if now - savedAt >= staleAfterSeconds {
            return "The saved backup is more than 30 days old."
        }
        return nil
    }
}

enum StatusRefreshTask {
    static let identifier = "app.last1.wallet.status-refresh"
}

/// Screen text for a wallet error. The error code and the core message stay as they are.
/// Message for a failed "Get my Last1 ID credential". `untrusted_issuer` means this build does not pin
/// the server's credential key yet (see docs/CLIENT_REGISTRATION.md).
func identityIssuanceMessage(_ error: Error) -> String {
    if let walletError = error as? WalletError {
        switch walletError.code {
        case "untrusted_issuer":
            return "Last1 ID sent your credential, but this version of Last1 Wallet cannot check Last1 ID's signature yet. Update the app, then try again."
        case "invalid_token", "insufficient_scope", "access_denied", "unauthorized_client":
            return "Last1 ID did not allow this wallet to download your credential. Try again later."
        case "credential_request_denied":
            return "Your Last1 ID has nothing to put in a credential yet. Confirm your email or phone, then try again."
        case "issuer_not_configured":
            return "Last1 ID cannot issue credentials right now. Try again later."
        default:
            break
        }
    }
    return walletScreenMessage(error, fallback: "Your Last1 ID credential could not be downloaded.")
}

func walletScreenMessage(_ error: Error, fallback: String) -> String {
    guard let walletError = error as? WalletError else { return fallback }
    switch walletError.code {
    case "holder_key_reused":
        return "Restore tried to reuse the original signing key. Each credential needs a new signing key."
    case "keychain" where mentionsHolderKey(walletError.message):
        return "The signing key could not be used on this device."
    case "not_found" where mentionsHolderKey(walletError.message):
        return "The signing key is not on this device."
    case "malformed" where mentionsHolderKey(walletError.message):
        return "A signing key needs you to confirm on this device."
    default:
        if mentionsHolderKey(walletError.message) {
            return "The signing key could not be used. Try again."
        }
        guard let first = walletError.message.first, first.isUppercase else { return fallback }
        return walletError.message
    }
}

private func mentionsHolderKey(_ message: String) -> Bool {
    message.range(of: "holder key", options: .caseInsensitive) != nil
}

final class IssuerAuthBox: @unchecked Sendable {
    weak var model: WalletModel?
}

final class IssuerWebAuth: NSObject, ASWebAuthenticationPresentationContextProviding, @unchecked Sendable {
    private var session: ASWebAuthenticationSession?
    private let onFinish: @Sendable (URL?, Error?) -> Void

    init(onFinish: @escaping @Sendable (URL?, Error?) -> Void) {
        self.onFinish = onFinish
    }

    /// A private window does not share Safari cookies.
    func start(_ url: URL, privateWindow: Bool) -> Bool {
        let onFinish = self.onFinish
        let session = ASWebAuthenticationSession(
            url: url,
            callback: .https(host: Last1OAuthClient.redirectHost, path: Last1OAuthClient.redirectPath),
            completionHandler: { callbackURL, error in
                onFinish(callbackURL, error)
            }
        )
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = privateWindow
        self.session = session
        return session.start()
    }

    func cancel() {
        session?.cancel()
        session = nil
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        appPresentationAnchorOnMain()
    }
}

/// A Last1 ID on the ID tab: a signed-in account, or a credential whose
/// account was signed out. `id` is the identity id, or empty for a credential
/// that predates accounts on a wallet that was never signed in.
struct IdentityCard: Identifiable, Equatable {
    let id: String
    let label: String
    let batch: CredentialBatch?
    let signedIn: Bool
}
