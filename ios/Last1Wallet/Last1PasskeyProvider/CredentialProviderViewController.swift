@preconcurrency import AuthenticationServices
import LocalAuthentication
import SwiftUI
import UIKit

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let store = PasskeyStore(environment: .live)
    private var hosting: UIHostingController<AnyView>?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor { traits in
            traits.userInterfaceStyle == .dark
                ? UIColor(red: 10 / 255, green: 12 / 255, blue: 15 / 255, alpha: 1)
                : UIColor(red: 246 / 255, green: 247 / 255, blue: 249 / 255, alpha: 1)
        }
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

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let rpIDs = Set(serviceIdentifiers.compactMap(\.identifier))
        if let walletRP = rpIDs.first(where: { $0 == PasskeyAlgorithm.walletRelyingPartyID }), rpIDs.count == 1 {
            showWalletRPRefusal(rpID: walletRP)
            return
        }
        let records = (try? store.list())?.filter {
            $0.relyingPartyID != PasskeyAlgorithm.walletRelyingPartyID
                && (rpIDs.isEmpty || rpIDs.contains($0.relyingPartyID))
        } ?? []
        show(PasskeyProviderScreen(
            model: PasskeyProviderModel(
                mode: .pick(records: records, serviceIdentifiers: serviceIdentifiers.map(\.identifier)),
                onCancel: { [weak self] in self?.cancel() },
                onSelect: { [weak self] record in
                    self?.completeAssertion(record: record, clientDataHash: Data(), request: nil)
                }
            )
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
                }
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
        do {
            try PasskeyAlgorithm.refuseWalletRelyingParty(rpID)
            try PasskeyAlgorithm.requireMLDSA65(supportedAlgorithms: algorithms)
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
                    mode: .error(title: "This site is not lattice-only", message: error.message, rpID: rpID),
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
                mode: .register(rpID: rpID, userName: userName, algorithms: algorithms),
                onCancel: { [weak self] in self?.cancel() },
                onConfirm: { [weak self] in
                    self?.completeRegistration(request: request, identity: identity, algorithms: algorithms)
                }
            )
        ))
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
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
        guard let record else {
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
        let entries = AutofillProfileStore.live.load().entries
        show(AutofillTextPickerScreen(
            entries: entries,
            onCancel: { [weak self] in self?.cancel() },
            onSelect: { [weak self] entry in self?.insertText(entry) }
        ))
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
                try PasskeyAlgorithm.refuseClassicalAssertion(coseAlgorithm: record.coseAlgorithm)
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

    private func fail(_ message: String) {
        let error = NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.failed.rawValue,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
        extensionContext.cancelRequest(withError: error)
    }
}
