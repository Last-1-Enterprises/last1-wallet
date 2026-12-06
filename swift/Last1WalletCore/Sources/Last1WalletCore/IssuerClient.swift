import Foundation

/// Ordinary public native client of `https://auth.last1.id`.
/// The client id is a slug. It is not a row UUID. The built app reads
/// `Last1OAuthClientID` from Info.plist, which comes from `WALLET_OAUTH_CLIENT_ID`.
/// An empty value uses `defaultClientID`. Registration values are in `docs/CLIENT_REGISTRATION.md`.
public enum Last1OAuthClient {
    public static let issuer = "https://auth.last1.id"
    public static let defaultClientID = "last1-wallet"
    /// Universal link on the Last1 ID host. The app handles it with
    /// `ASWebAuthenticationSession.Callback.https` (iOS 17.4+, deployment target 18).
    public static let redirectHost = "wallet.last1.id"
    public static let redirectPath = "/oauth/callback"
    public static let redirectURI = "https://wallet.last1.id/oauth/callback"
    /// Requested as a space-separated scope string. `openid4vci:identity` is the issuance scope.
    public static let scopes = ["openid", "offline_access", "openid4vci:identity"]

    public static func clientID(configured: String?) -> String {
        let trimmed = configured?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if trimmed.isEmpty { return defaultClientID }
        return trimmed
    }

    public static var scopeString: String { scopes.joined(separator: " ") }

    /// True for the registered https callback, including the authorization response query.
    public static func isCallback(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "https",
              url.host?.lowercased() == redirectHost,
              url.path == redirectPath,
              url.port == nil || url.port == 443 else {
            return false
        }
        return true
    }
}
