@preconcurrency import AuthenticationServices
import LocalAuthentication
import SwiftUI
import UIKit

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let store = PasskeyStore(environment: .live)
    private let vault = PasswordVault(environment: .live)
    private var hosting: UIHostingController<AnyView>?
    private var isShown = false
    private var whenShown: (() -> Void)?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor { traits in
            traits.userInterfaceStyle == .dark
                ? UIColor(red: 10 / 255, green: 12 / 255, blue: 15 / 255, alpha: 1)
                : UIColor(red: 246 / 255, green: 247 / 255, blue: 249 / 255, alpha: 1)
        }
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        isShown = true
        let action = whenShown
        whenShown = nil
        action?()
    }

    /// iOS refuses Face ID while this screen isn't showing yet, and it calls the
    /// prepare methods before then. A tapped suggestion has to wait for the screen.
    private func afterShowing(_ action: @escaping () -> Void) {
        if isShown { action() } else { whenShown = action }
    }

    override func prepareInterfaceForExtensionConfiguration() {
        show(PasskeyProviderScreen(
            model: PasskeyProviderModel(
                mode: .configuration,
                onCancel: { [weak self] in
                    self?.extensionContext.completeExtensionConfigurationRequest()
                },
                onConfirm: { [weak self] in
                    self?.extensionContext.completeExtensionConfigurationRequest()
                }
            )
        ))
    }

    /// A password field (iOS asks this, not the passkey variant, when the page
    /// has no passkey request). Lists saved passwords for the site first.
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let site = serviceIdentifiers.lazy.compactMap { PasswordVault.host(from: $0.identifier) }.first
        show(PasswordPickerScreen(
            site: site,
            matching: vault.logins(matching: serviceIdentifiers),
            all: vault.list(),
            onCancel: { [weak self] in self?.cancel() },
            onSelect: { [weak self] record in self?.fillPassword(record) }
        ))
    }

    /// A two-factor code field.
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        show(PasswordPickerScreen(
            kind: .code,
            site: serviceIdentifiers.lazy.compactMap { PasswordVault.host(from: $0.identifier) }.first,
            matching: vault.logins(matching: serviceIdentifiers).filter { $0.hasCode == true },
            all: vault.list().filter { $0.hasCode == true },
            onCancel: { [weak self] in self?.cancel() },
            onSelect: { [weak self] record in self?.fillCode(record) }
        ))
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        if requestParameters.relyingPartyIdentifier == PasskeyAlgorithm.walletRelyingPartyID {
            showWalletRPRefusal(rpID: requestParameters.relyingPartyIdentifier)
            return
        }
        let allowed = requestParameters.allowedCredentials
        let records = ((try? store.records(
            relyingPartyID: requestParameters.relyingPartyIdentifier,
            allowedCredentialIDs: allowed
        )) ?? []).filter { $0.relyingPartyID != PasskeyAlgorithm.walletRelyingPartyID }
        show(PasskeyProviderScreen(
            model: PasskeyProviderModel(
                mode: .pick(
                    records: records,
                    serviceIdentifiers: [requestParameters.relyingPartyIdentifier]
                ),
                onCancel: { [weak self] in self?.cancel() },
                onSelect: { [weak self] record in
                    self?.completeAssertion(
                        record: record,
                        clientDataHash: requestParameters.clientDataHash,
                        request: nil
                    )
                },
                logins: vault.logins(matching: serviceIdentifiers),
                onSelectLogin: { [weak self] login in self?.fillPassword(login) }
            )
        ))
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            fail("Last1 Wallet could not read that passkey request.")
            return
        }
        let algorithms = coseAlgorithmInts(request.supportedAlgorithms)
        let rpID = identity.relyingPartyIdentifier
        let userName = identity.userName
        let algorithm: Int
        do {
            try PasskeyAlgorithm.refuseWalletRelyingParty(rpID)
            algorithm = try PasskeyAlgorithm.choose(rpID: rpID, supportedAlgorithms: algorithms)
        } catch let error as PasskeyError where error.code == "wallet_rp" {
            show(PasskeyProviderScreen(
                model: PasskeyProviderModel(
                    mode: .error(
                        title: "Use Face ID on this iPhone",
                        message: error.message,
                        rpID: rpID
                    ),
                    onCancel: { [weak self] in self?.cancel() }
                )
            ))
            return
        } catch let error as PasskeyError {
            show(PasskeyProviderScreen(
                model: PasskeyProviderModel(
                    mode: .error(title: "Last1 Wallet can't make this passkey", message: error.message, rpID: rpID),
                    onCancel: { [weak self] in self?.fail(error.message) }
                )
            ))
            return
        } catch {
            fail("Last1 Wallet could not read that passkey request.")
            return
        }
        show(PasskeyProviderScreen(
            model: PasskeyProviderModel(
                mode: .register(rpID: rpID, userName: userName, algorithm: algorithm),
                onCancel: { [weak self] in self?.cancel() },
                onConfirm: { [weak self] in
                    self?.completeRegistration(request: request, identity: identity, algorithms: algorithms)
                }
            )
        ))
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        if let passwordRequest = credentialRequest as? ASPasswordCredentialRequest {
            guard let identity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity,
                  let recordID = identity.recordIdentifier,
                  let record = vault.record(id: recordID) else {
                fail("That password is not on this iPhone.")
                return
            }
            afterShowing { [weak self] in self?.fillPassword(record) }
            return
        }
        if let codeRequest = credentialRequest as? ASOneTimeCodeCredentialRequest {
            guard let identity = codeRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
                  let recordID = identity.recordIdentifier,
                  let record = vault.record(id: recordID) else {
                fail("That two-factor code is not on this iPhone.")
                return
            }
            afterShowing { [weak self] in self?.fillCode(record) }
            return
        }
        guard let request = credentialRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            fail("Last1 Wallet could not read that passkey request.")
            return
        }
        if identity.relyingPartyIdentifier == PasskeyAlgorithm.walletRelyingPartyID {
            showWalletRPRefusal(rpID: identity.relyingPartyIdentifier)
            return
        }
        let record: PasskeyRecord?
        if identity.credentialID.isEmpty {
            record = (try? store.records(
                relyingPartyID: identity.relyingPartyIdentifier,
                allowedCredentialIDs: []
            ))?.first
        } else {
            record = try? store.record(credentialID: identity.credentialID)
        }
        guard let record, record.relyingPartyID == identity.relyingPartyIdentifier else {
            fail("That passkey is not on this device.")
            return
        }
        if record.relyingPartyID == PasskeyAlgorithm.walletRelyingPartyID {
            showWalletRPRefusal(rpID: record.relyingPartyID)
            return
        }
        show(PasskeyProviderScreen(
            model: PasskeyProviderModel(
                mode: .assert(record: record),
                onCancel: { [weak self] in self?.cancel() },
                onConfirm: { [weak self] in
                    self?.completeAssertion(
                        record: record,
                        clientDataHash: request.clientDataHash,
                        request: request
                    )
                }
            )
        ))
    }

    /// AutoFill > Passwords on any text field, in any app or site. Offers the
    /// person's AutoFill profile; nothing is sent anywhere but the field.
    override func prepareInterfaceForUserChoosingTextToInsert() {
        // Profile details first, then relay addresses made in the app.
        let entries = AutofillProfileStore.live.loadBook().entries + RelayAliasCache.live.autofillEntries()
        show(AutofillTextPickerScreen(
            entries: entries,
            codes: vault.list().filter { $0.hasCode == true },
            onCancel: { [weak self] in self?.cancel() },
            onSelect: { [weak self] entry in self?.insertText(entry) },
            onSelectCode: { [weak self] record in self?.insertCode(record) }
        ))
    }

    /// Face ID or passcode, then hand the username and password to iOS.
    private func fillPassword(_ record: LoginRecord) {
        Task { @MainActor in
            do {
                try await LoginUserVerification.evaluate(site: record.site)
                let password = try vault.password(id: record.id)
                vault.markUsed(id: record.id)
                let credential = ASPasswordCredential(user: record.username, password: password)
                extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
            } catch let error as PasskeyError {
                fail(error.message)
            } catch {
                fail("Last1 Wallet could not fill that password.")
            }
        }
    }

    private func fillCode(_ record: LoginRecord) {
        Task { @MainActor in
            do {
                try await LoginUserVerification.evaluate(reason: "Confirm it is you to use your two-factor code for \(record.site).")
                let credential = ASOneTimeCodeCredential(code: try vault.code(id: record.id).code())
                _ = await extensionContext.completeOneTimeCodeRequest(using: credential)
            } catch let error as PasskeyError {
                fail(error.message)
            } catch {
                fail("Last1 Wallet could not fill that code.")
            }
        }
    }

    /// The same code, for a field that iOS treats as plain text.
    private func insertCode(_ record: LoginRecord) {
        Task { @MainActor in
            do {
                try await LoginUserVerification.evaluate(reason: "Confirm it is you to use your two-factor code for \(record.site).")
                _ = await extensionContext.completeRequest(withTextToInsert: try vault.code(id: record.id).code())
            } catch let error as PasskeyError {
                fail(error.message)
            } catch {
                fail("Last1 Wallet could not fill that code.")
            }
        }
    }

    private func insertText(_ entry: AutofillEntry) {
        Task { @MainActor in
            do {
                if entry.needsUserVerification {
                    try await AutofillUserVerification.evaluate(label: entry.label)
                }
                _ = await extensionContext.completeRequest(withTextToInsert: entry.text)
            } catch let error as PasskeyError {
                fail(error.message)
            } catch {
                fail("Last1 Wallet could not fill that field.")
            }
        }
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        let error = NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.userInteractionRequired.rawValue
        )
        extensionContext.cancelRequest(withError: error)
    }

    private func completeRegistration(
        request: ASPasskeyCredentialRequest,
        identity: ASPasskeyCredentialIdentity,
        algorithms: [Int]
    ) {
        Task { @MainActor in
            do {
                let context = try await PasskeyUserVerification.evaluate(rpID: identity.relyingPartyIdentifier)
                let result = try PasskeyProviderCeremony.register(
                    store: store,
                    rpID: identity.relyingPartyIdentifier,
                    userName: identity.userName,
                    userHandle: identity.userHandle,
                    clientDataHash: request.clientDataHash,
                    supportedAlgorithms: algorithms,
                    excludedCredentialIDs: (request.excludedCredentials ?? []).map(\.credentialID),
                    authenticationContext: context
                )
                PasskeyIdentitySync.save(result.record)
                let credential = ASPasskeyRegistrationCredential(
                    relyingParty: identity.relyingPartyIdentifier,
                    clientDataHash: request.clientDataHash,
                    credentialID: result.credentialID,
                    attestationObject: result.attestationObject
                )
                await extensionContext.completeRegistrationRequest(using: credential)
            } catch let error as PasskeyError where error.code == "wallet_rp" {
                showWalletRPRefusal(rpID: identity.relyingPartyIdentifier)
            } catch let error as PasskeyError where error.code == "excluded" {
                fail(error.message, code: .matchedExcludedCredential)
            } catch let error as PasskeyError {
                fail(error.message)
            } catch {
                fail("The passkey could not be created.")
            }
        }
    }

    private func completeAssertion(
        record: PasskeyRecord,
        clientDataHash: Data,
        request: ASPasskeyCredentialRequest?
    ) {
        let hash = request?.clientDataHash ?? clientDataHash
        guard !hash.isEmpty else {
            fail("Last1 Wallet could not read that passkey request.")
            return
        }
        Task { @MainActor in
            do {
                try PasskeyAlgorithm.requireUsable(rpID: record.relyingPartyID, coseAlgorithm: record.coseAlgorithm)
                let context = try await PasskeyUserVerification.evaluate(rpID: record.relyingPartyID)
                let result = try PasskeyProviderCeremony.assert(
                    store: store,
                    record: record,
                    clientDataHash: hash,
                    authenticationContext: context
                )
                let credential = ASPasskeyAssertionCredential(
                    userHandle: record.userHandle,
                    relyingParty: record.relyingPartyID,
                    signature: result.signature,
                    clientDataHash: hash,
                    authenticatorData: result.authenticatorData,
                    credentialID: record.credentialID
                )
                await extensionContext.completeAssertionRequest(using: credential)
            } catch let error as PasskeyError where error.code == "wallet_rp" {
                showWalletRPRefusal(rpID: record.relyingPartyID)
            } catch let error as PasskeyError {
                fail(error.message)
            } catch {
                fail("The passkey could not be used.")
            }
        }
    }

    private func show<Content: View>(_ view: Content) {
        hosting?.willMove(toParent: nil)
        hosting?.view.removeFromSuperview()
        hosting?.removeFromParent()
        let controller = UIHostingController(rootView: AnyView(view))
        controller.view.backgroundColor = .clear
        addChild(controller)
        controller.view.translatesAutoresizingMaskIntoConstraints = false
        self.view.addSubview(controller.view)
        NSLayoutConstraint.activate([
            controller.view.leadingAnchor.constraint(equalTo: self.view.leadingAnchor),
            controller.view.trailingAnchor.constraint(equalTo: self.view.trailingAnchor),
            controller.view.topAnchor.constraint(equalTo: self.view.topAnchor),
            controller.view.bottomAnchor.constraint(equalTo: self.view.bottomAnchor),
        ])
        controller.didMove(toParent: self)
        hosting = controller
    }

    private func showWalletRPRefusal(rpID: String) {
        let message = PasskeyAlgorithm.walletRelyingPartyMessage
        show(PasskeyProviderScreen(
            model: PasskeyProviderModel(
                mode: .error(title: "Use Face ID on this iPhone", message: message, rpID: rpID),
                onCancel: { [weak self] in self?.cancel() }
            )
        ))
    }

    private func coseAlgorithmInts(_ identifiers: [ASCOSEAlgorithmIdentifier]) -> [Int] {
        identifiers.map { Int($0.rawValue) }
    }

    private func cancel() {
        let error = NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.userCanceled.rawValue
        )
        extensionContext.cancelRequest(withError: error)
    }

    private func fail(_ message: String, code: ASExtensionError.Code = .failed) {
        let error = NSError(
            domain: ASExtensionErrorDomain,
            code: code.rawValue,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
        extensionContext.cancelRequest(withError: error)
    }
}

// MARK: - Saving passwords (iOS 26.2+)

@available(iOS 26.2, *)
extension CredentialProviderViewController {
    /// Nothing to ask when this exact login is already saved; otherwise show
    /// the save screen. Never save without the person agreeing.
    override func performWithoutUserInteractionIfPossible(savePasswordRequest request: ASSavePasswordRequest) {
        if isAlreadySaved(request) {
            extensionContext.completeSavePasswordRequest(completionHandler: nil)
            return
        }
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.userInteractionRequired.rawValue
        ))
    }

    override func prepareInterface(for request: ASSavePasswordRequest) {
        let vault = PasswordVault(environment: .live)
        guard let site = PasswordVault.host(from: request.serviceIdentifier.identifier) else {
            extensionContext.cancelRequest(withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.failed.rawValue
            ))
            return
        }
        let username = request.credential.user
        let password = request.credential.password
        let existing = vault.list().contains { $0.site == site && $0.username == username }
        show(SavePasswordScreen(
            site: site,
            username: username,
            replacesExisting: existing,
            onCancel: { [weak self] in
                self?.extensionContext.cancelRequest(withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.userCanceled.rawValue
                ))
            },
            onSave: { [weak self] in
                guard let self else { return }
                do {
                    let old = vault.list().first { $0.site == site && $0.username == username }
                    let record = try vault.save(site: site, username: username, password: password)
                    if let old { LoginIdentitySync.replace(old, with: record) } else { LoginIdentitySync.save(record) }
                    extensionContext.completeSavePasswordRequest(completionHandler: nil)
                } catch let error as PasskeyError {
                    extensionContext.cancelRequest(withError: NSError(
                        domain: ASExtensionErrorDomain,
                        code: ASExtensionError.failed.rawValue,
                        userInfo: [NSLocalizedDescriptionKey: error.message]
                    ))
                } catch {
                    extensionContext.cancelRequest(withError: NSError(
                        domain: ASExtensionErrorDomain,
                        code: ASExtensionError.failed.rawValue
                    ))
                }
            }
        ))
    }

    private func isAlreadySaved(_ request: ASSavePasswordRequest) -> Bool {
        let vault = PasswordVault(environment: .live)
        guard let site = PasswordVault.host(from: request.serviceIdentifier.identifier),
              let record = vault.list().first(where: { $0.site == site && $0.username == request.credential.user }),
              let saved = try? vault.password(id: record.id) else {
            return false
        }
        return saved == request.credential.password
    }
}
