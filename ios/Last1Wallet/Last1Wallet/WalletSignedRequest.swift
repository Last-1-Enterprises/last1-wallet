import Foundation
import Last1WalletCore
import LocalAuthentication

/// Sends one request to Last1 ID signed with the post-quantum passkey this
/// wallet linked to the account (headers X-Last1-Wallet-*). No access token
/// is stored: last1.id checks the key is linked to the account and takes each
/// signature once, within two minutes. Used by relay addresses and paired
/// computers.
@MainActor
struct WalletSignedRequest {
    let account: Last1Account
    let store: PasskeyStore
    let context: LAContext
    var issuer = Last1OAuthClient.issuer
    var session: URLSession = .shared

    /// `allowedPath` is a regular expression the path must match whole.
    func send(_ method: String, _ path: String, json: [String: Any]?, allowedPath: String) async throws -> (Data, Int) {
        guard path.range(of: allowedPath, options: .regularExpression) != nil,
              let url = URL(string: issuer + path) else {
            throw WalletError(code: "malformed", message: "That could not be found.")
        }
        guard let record = try store.record(credentialID: account.credentialID) else {
            throw WalletError(code: "not_linked", message: "Sign in to Last1 ID on the Me tab first.")
        }
        let body = try json.map { try JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys]) } ?? Data()
        let time = Int(Date().timeIntervalSince1970)
        let message = RelayClient.binding(issuer: issuer, identityId: account.identityId, method: method, path: path, time: time, body: body)
        let signature = try PasskeyKeyStore.sign(
            blob: try store.keyBlob(credentialID: account.credentialID),
            backend: record.backend,
            message: Data(message.utf8),
            authenticationContext: context
        )

        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if json != nil {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
        }
        request.setValue(record.publicKey.base64URL, forHTTPHeaderField: "X-Last1-Wallet-Key")
        request.setValue(account.identityId, forHTTPHeaderField: "X-Last1-Wallet-Identity")
        request.setValue(String(time), forHTTPHeaderField: "X-Last1-Wallet-Time")
        request.setValue(signature.base64URL, forHTTPHeaderField: "X-Last1-Wallet-Signature")

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw WalletError(code: "network", message: "Last1 ID could not be reached.")
        }
        return (data, http.statusCode)
    }

    /// Turns a non-2xx answer into the error the person sees.
    static func failure(_ data: Data, status: Int) -> WalletError {
        let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        let fallback = status == 401
            ? "Last1 ID did not accept this wallet. Sign in to Last1 ID again on the Me tab."
            : "Last1 ID could not be reached."
        let message = (object?["error"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? fallback
        return WalletError(code: "http_\(status)", message: status == 401 ? fallback : message)
    }
}
