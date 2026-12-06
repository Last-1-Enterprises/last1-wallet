import Foundation
import LocalAuthentication

enum PasskeyUserVerification {
    static func reason(rpID: String) -> String {
        "Confirm it is you to use the Last1 passkey for \(rpID)."
    }

    static func evaluate(rpID: String) async throws -> LAContext {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        let policy = LAPolicy.deviceOwnerAuthentication
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else {
            throw PasskeyError(
                code: "uv",
                message: "Face ID or the device passcode is required to use a Last1 passkey."
            )
        }
        do {
            let ok = try await context.evaluatePolicy(policy, localizedReason: reason(rpID: rpID))
            guard ok else {
                throw PasskeyError(code: "uv", message: "User verification was cancelled.")
            }
            return context
        } catch let error as PasskeyError {
            throw error
        } catch {
            throw PasskeyError(code: "uv", message: "Face ID or the device passcode is required to use a Last1 passkey.")
        }
    }
}
