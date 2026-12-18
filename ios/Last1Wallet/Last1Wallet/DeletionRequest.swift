import Foundation

/// A formal request asking a site to delete an account and its data,
/// under the EU/UK GDPR (Article 17) or California's CCPA. The person
/// reads it and sends it themselves, from the account's relay address.
struct DeletionRequest: Equatable, Sendable {
    enum Law: String, CaseIterable, Identifiable, Sendable {
        case gdpr, ccpa

        var id: String { rawValue }

        var title: String {
            switch self {
            case .gdpr: return "GDPR (EU and UK)"
            case .ccpa: return "CCPA (California)"
            }
        }

        /// The legal reply window: one month under GDPR Article 12(3),
        /// 45 days under the CCPA (Cal. Civ. Code 1798.130(a)(2)).
        func deadline(from sent: Date, calendar: Calendar = .current) -> Date {
            switch self {
            case .gdpr: return calendar.date(byAdding: .month, value: 1, to: sent) ?? sent
            case .ccpa: return calendar.date(byAdding: .day, value: 45, to: sent) ?? sent
            }
        }
    }

    var siteName: String
    /// The email the account uses (usually its relay address).
    var accountEmail: String
    var username: String?
    var law: Law

    var subject: String {
        "Request to delete my account and personal data (\(siteName))"
    }

    var body: String {
        var identify = "the account registered with the email address \(accountEmail)"
        if let username, !username.isEmpty, username.lowercased() != accountEmail.lowercased() {
            identify += " (username \(username))"
        }
        let basis: String
        let window: String
        switch law {
        case .gdpr:
            basis = "Under Article 17 of the General Data Protection Regulation, I ask you to erase"
            window = "within one month of receiving it, as Article 12(3) requires"
        case .ccpa:
            basis = "Under the California Consumer Privacy Act (Cal. Civ. Code 1798.105), I ask you to delete"
            window = "within 45 days of receiving it, as Cal. Civ. Code 1798.130 requires"
        }
        return """
        Hello,

        \(basis) \(identify) and all personal data you hold about me, and to tell any service providers you have shared it with to delete it too.

        Please confirm by replying to this email once the account and data are deleted. I expect your answer \(window). This message comes from the email address on the account, which confirms the request is mine.

        Thank you.
        """
    }

    /// A Mail draft to the relay's compose address, so the request goes out
    /// from the account's relay address.
    func mailURL(to composeAddress: String) -> URL? {
        var parts = URLComponents()
        parts.scheme = "mailto"
        parts.path = composeAddress
        parts.queryItems = [URLQueryItem(name: "subject", value: subject), URLQueryItem(name: "body", value: body)]
        return parts.url
    }
}
