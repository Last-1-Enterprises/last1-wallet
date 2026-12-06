import AuthenticationServices
import CryptoKit
import Last1WalletCore
import UIKit

struct PasskeyCeremony: Equatable, Sendable {
    var credentialID: Data
    var prfOutput: Data?
    var prfSupported: Bool
}

protocol PasskeyAuthorizing: Sendable {
    func create(challenge: Data, userID: Data, displayName: String, prfSalt: Data) async throws -> PasskeyCeremony
    func assert(challenge: Data, credentialID: Data, prfSalt: Data) async throws -> PasskeyCeremony
}

struct PlatformPasskeyAuthorizer: PasskeyAuthorizing {
    func create(challenge: Data, userID: Data, displayName: String, prfSalt: Data) async throws -> PasskeyCeremony {
        if PasskeyPlatform.isSimulator {
            return PasskeyCeremony(credentialID: Data(), prfOutput: nil, prfSupported: false)
        }
        return try await PlatformPasskeyController().create(
            challenge: challenge,
            userID: userID,
            displayName: displayName,
            prfSalt: prfSalt
        )
    }

    func assert(challenge: Data, credentialID: Data, prfSalt: Data) async throws -> PasskeyCeremony {
        if PasskeyPlatform.isSimulator {
            return PasskeyCeremony(credentialID: credentialID, prfOutput: nil, prfSupported: false)
        }
        return try await PlatformPasskeyController().assert(
            challenge: challenge,
            credentialID: credentialID,
            prfSalt: prfSalt
        )
    }
}

enum PasskeyPlatform {
    static var isSimulator: Bool {
        #if targetEnvironment(simulator)
        true
        #else
        false
        #endif
    }
}

/// Presents `ASAuthorizationPlatformPublicKeyCredentialProvider` with the PRF extension.
/// Unit tests use a stand-in. The simulator returns before this runs, so UI tests do not wait on a system sheet.
private final class PlatformPasskeyController: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<PasskeyCeremony, Error>?
    private var controller: ASAuthorizationController?

    func create(challenge: Data, userID: Data, displayName: String, prfSalt: Data) async throws -> PasskeyCeremony {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: PasskeyRelyingParty.id)
        let request = provider.createCredentialRegistrationRequest(
            challenge: challenge,
            name: displayName,
            userID: userID
        )
        let values = ASAuthorizationPublicKeyCredentialPRFRegistrationInput.InputValues(saltInput1: prfSalt, saltInput2: nil)
        request.prf = ASAuthorizationPublicKeyCredentialPRFRegistrationInput.inputValues(values)
        return try await perform(request: request)
    }

    func assert(challenge: Data, credentialID: Data, prfSalt: Data) async throws -> PasskeyCeremony {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: PasskeyRelyingParty.id)
        let request = provider.createCredentialAssertionRequest(challenge: challenge)
        let values = ASAuthorizationPublicKeyCredentialPRFAssertionInput.InputValues(saltInput1: prfSalt, saltInput2: nil)
        request.allowedCredentials = [ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: credentialID)]
        request.prf = ASAuthorizationPublicKeyCredentialPRFAssertionInput.inputValues(
            values,
            perCredentialInputValues: [credentialID: values]
        )
        return try await perform(request: request)
    }

    private func perform(request: ASAuthorizationRequest) async throws -> PasskeyCeremony {
        try await withCheckedThrowingContinuation { continuation in
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            lock.lock()
            self.continuation = continuation
            self.controller = controller
            lock.unlock()
            controller.performRequests()
        }
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        finish { continuation in
            continuation.resume(returning: Self.ceremony(from: authorization))
        }
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        finish { continuation in
            continuation.resume(throwing: error)
        }
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        if Thread.isMainThread {
            return Self.keyWindow()
        }
        return DispatchQueue.main.sync { Self.keyWindow() }
    }

    private func finish(_ body: (CheckedContinuation<PasskeyCeremony, Error>) -> Void) {
        lock.lock()
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        if let continuation {
            body(continuation)
        }
    }

    private static func ceremony(from authorization: ASAuthorization) -> PasskeyCeremony {
        if let registration = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration {
            let prf = prfBytes(registration.prf)
            // isSupported can be true when registration returns no eval output. The caller then asserts with the same salt.
            let supported = registration.prf?.isSupported == true
            return PasskeyCeremony(credentialID: registration.credentialID, prfOutput: prf, prfSupported: supported)
        }
        if let assertion = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion {
            let prf = prfBytes(assertion.prf)
            return PasskeyCeremony(credentialID: assertion.credentialID, prfOutput: prf, prfSupported: prf != nil)
        }
        return PasskeyCeremony(credentialID: Data(), prfOutput: nil, prfSupported: false)
    }

    private static func prfBytes(_ output: ASAuthorizationPublicKeyCredentialPRFRegistrationOutput?) -> Data? {
        guard let output else { return nil }
        return bytes(output.first)
    }

    private static func prfBytes(_ output: ASAuthorizationPublicKeyCredentialPRFAssertionOutput?) -> Data? {
        guard let output else { return nil }
        return bytes(output.first)
    }

    /// The Swift overlay exposes PRF `first` as `Data` or `SymmetricKey`, depending on the SDK.
    private static func bytes(_ value: Any?) -> Data? {
        let data: Data?
        if let bytes = value as? Data {
            data = bytes
        } else if let key = value as? SymmetricKey {
            data = key.withUnsafeBytes { Data($0) }
        } else {
            data = nil
        }
        guard let data, data.count >= PasskeyRecordKeyWrap.minimumPrfLength else { return nil }
        return data
    }

    private static func keyWindow() -> ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.flatMap(\.windows).first(where: \.isKeyWindow) ?? scenes.first?.windows.first ?? UIWindow()
    }
}
