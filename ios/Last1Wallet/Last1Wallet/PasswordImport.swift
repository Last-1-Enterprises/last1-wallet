import AuthenticationServices
import Foundation

/// One password for a website, read from another app's export.
struct ImportedLogin: Equatable {
    var site: String
    var username: String
    var password: String
    var createdAt: Date?
    var code: OneTimeCode?
}

/// What an export holds, before anything is saved.
struct PasswordImportBatch: Equatable {
    /// The app the passwords came from, such as "Passwords", or "CSV file".
    var source: String
    var logins: [ImportedLogin] = []
    /// Passkeys are left behind: Last1 Wallet makes only post-quantum
    /// passkeys, and imported ones are classical.
    var passkeysSkipped = 0
    /// Entries that are not a website password (notes, cards, Wi-Fi, app-only
    /// logins), or have no site or no password.
    var otherSkipped = 0
    /// Two-factor codes with no password to go with, or of a kind the wallet
    /// can't make.
    var codesSkipped = 0

    var codes: Int { logins.filter { $0.code != nil }.count }
}

/// What saving a batch did.
struct PasswordImportOutcome: Equatable {
    var added = 0
    /// Same site and username already in the wallet, or twice in the file.
    /// The wallet's copy is kept.
    var alreadySaved = 0
    var failed = 0
    /// Two-factor codes saved, also onto logins the wallet already had.
    var codes = 0
}

enum PasswordImporter {
    /// The site for an imported web address. Only web addresses count: an
    /// Android app link (android://...) or another scheme has no site to fill.
    static func site(from raw: String) -> String? {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let range = text.range(of: "://") {
            let scheme = text[..<range.lowerBound].lowercased()
            guard scheme == "http" || scheme == "https" else { return nil }
        }
        return PasswordVault.host(from: text)
    }

    /// Saves the batch. A login whose site and username are already in the
    /// wallet is left as it is, so an import never overwrites a password the
    /// person saved or changed here. Its two-factor code is added when the
    /// wallet's copy has none.
    static func save(_ batch: PasswordImportBatch, into vault: PasswordVault, now: Date = Date()) -> (PasswordImportOutcome, [LoginRecord]) {
        var outcome = PasswordImportOutcome()
        var saved: [LoginRecord] = []
        var known: [String: LoginRecord] = [:]
        for record in vault.list() { known[key(site: record.site, username: record.username)] = record }
        for login in batch.logins {
            guard let site = PasswordVault.host(from: login.site) else {
                outcome.failed += 1
                continue
            }
            let username = login.username.trimmingCharacters(in: .whitespacesAndNewlines)
            let loginKey = key(site: site, username: username)
            if let mine = known[loginKey] {
                outcome.alreadySaved += 1
                if let code = login.code, mine.hasCode != true, let updated = try? vault.setCode(code, id: mine.id, now: now) {
                    known[loginKey] = updated
                    saved.removeAll { $0.id == updated.id }
                    saved.append(updated)
                    outcome.codes += 1
                }
                continue
            }
            do {
                let record = try vault.save(site: site, username: username, password: login.password, code: login.code, now: now, createdAt: login.createdAt)
                known[loginKey] = record
                if login.code != nil { outcome.codes += 1 }
                saved.append(record)
                outcome.added += 1
            } catch {
                outcome.failed += 1
            }
        }
        return (outcome, saved)
    }

    private static func key(site: String, username: String) -> String {
        site + "\n" + username
    }
}

// MARK: CSV files

/// Reads the password CSV files that Apple Passwords, Chrome, Firefox, Edge,
/// 1Password, Bitwarden, LastPass, Dashlane and most other managers export.
/// Columns are found by their header, whatever order they come in.
enum PasswordCSV {
    static let siteHeaders = ["url", "login_uri", "website", "web site", "login url", "uri", "urls"]
    static let usernameHeaders = ["username", "login_username", "user name", "login", "email", "user", "username1"]
    static let passwordHeaders = ["password", "login_password"]
    static let codeHeaders = ["otpauth", "login_totp", "totp", "otpurl", "otpsecret", "otp", "one-time password"]

    static func parse(_ rawText: String) throws -> PasswordImportBatch {
        var text = rawText
        if text.hasPrefix("\u{FEFF}") { text.removeFirst() }
        var table = rows(text)
        guard !table.isEmpty else {
            throw PasskeyError(code: "csv_empty", message: "This file is empty.")
        }
        let header = table.removeFirst().map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        func column(_ names: [String]) -> Int? {
            for name in names {
                if let index = header.firstIndex(of: name) { return index }
            }
            return nil
        }
        guard let siteColumn = column(siteHeaders), let passwordColumn = column(passwordHeaders) else {
            throw PasskeyError(
                code: "csv_columns",
                message: "This file has no website and password columns. Export a passwords CSV from Apple Passwords, Chrome, Firefox, 1Password, Bitwarden or LastPass."
            )
        }
        let usernameColumn = column(usernameHeaders)
        let codeColumn = column(codeHeaders)
        // Bitwarden puts notes and cards in the same file, marked by type.
        let typeColumn = header.firstIndex(of: "type")

        var batch = PasswordImportBatch(source: "CSV file")
        for row in table {
            func value(_ index: Int?) -> String {
                guard let index, index < row.count else { return "" }
                return row[index]
            }
            if let typeColumn {
                let type = value(typeColumn).trimmingCharacters(in: .whitespaces).lowercased()
                if !type.isEmpty && type != "login" {
                    batch.otherSkipped += 1
                    continue
                }
            }
            // Bitwarden can list several addresses in one cell. The first web one wins.
            let addresses = value(siteColumn).split(whereSeparator: { $0 == "," || $0.isNewline }).map(String.init)
            let password = value(passwordColumn)
            let codeText = value(codeColumn).trimmingCharacters(in: .whitespacesAndNewlines)
            let code = codeText.isEmpty ? nil : try? OneTimeCode(codeText)
            guard let site = addresses.lazy.compactMap(PasswordImporter.site(from:)).first, !password.isEmpty else {
                if codeText.isEmpty { batch.otherSkipped += 1 } else { batch.codesSkipped += 1 }
                continue
            }
            if !codeText.isEmpty, code == nil { batch.codesSkipped += 1 }
            batch.logins.append(ImportedLogin(
                site: site,
                username: value(usernameColumn).trimmingCharacters(in: .whitespacesAndNewlines),
                password: password,
                createdAt: nil,
                code: code
            ))
        }
        return batch
    }

    /// RFC 4180 rows: quoted fields may hold commas, quotes ("") and line
    /// breaks. Blank lines are dropped.
    static func rows(_ text: String) -> [[String]] {
        var rows: [[String]] = []
        var row: [String] = []
        var field = ""
        var quoted = false
        var fieldStarted = false
        let characters = Array(text)
        var index = 0
        func endRow() {
            row.append(field)
            if row.contains(where: { !$0.isEmpty }) { rows.append(row) }
            row = []
            field = ""
            fieldStarted = false
        }
        while index < characters.count {
            let character = characters[index]
            if quoted {
                if character == "\"" {
                    if index + 1 < characters.count && characters[index + 1] == "\"" {
                        field.append("\"")
                        index += 1
                    } else {
                        quoted = false
                    }
                } else {
                    field.append(character)
                }
            } else if character == "\"" && !fieldStarted {
                quoted = true
                fieldStarted = true
            } else if character == "," {
                row.append(field)
                field = ""
                fieldStarted = false
            } else if character.isNewline {
                // "\r\n" is one Character in Swift, so it ends one row.
                endRow()
            } else {
                field.append(character)
                fieldStarted = true
            }
            index += 1
        }
        if fieldStarted || !row.isEmpty { endRow() }
        return rows
    }

    /// The file's text. Exports are UTF-8; older ones may be Latin-1.
    static func text(from data: Data) -> String? {
        String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1)
    }
}

// MARK: Apple Passwords and other managers (Credential Exchange)

/// Passwords handed over by another app through iOS Credential Exchange:
/// in the Passwords app, Export Data to Another App, then Last1 Wallet.
enum CredentialExchangeImport {
    /// Nil when the wallet can't make this kind of code.
    static func oneTimeCode(from code: ASImportableCredential.TOTP) -> OneTimeCode? {
        // The exchange format names the algorithm in lowercase text.
        struct Named: Decodable { var algorithm: String }
        guard let data = try? JSONEncoder().encode(code),
              let named = try? JSONDecoder().decode(Named.self, from: data),
              let algorithm = OneTimeCode.algorithm(named: named.algorithm) else { return nil }
        return try? OneTimeCode(key: code.secret, algorithm: algorithm, digits: Int(code.digits), period: Int(code.period))
    }

    static func batch(from data: ASExportedCredentialData) -> PasswordImportBatch {
        var batch = PasswordImportBatch(source: data.exporterDisplayName)
        for account in data.accounts {
            for item in account.items {
                let site = item.scope?.urls.lazy.compactMap { PasswordImporter.site(from: $0.absoluteString) }.first
                let codes = item.credentials.compactMap { credential -> ASImportableCredential.TOTP? in
                    if case .totp(let code) = credential { code } else { nil }
                }
                let code = codes.lazy.compactMap(oneTimeCode(from:)).first
                var tookSomething = false
                var hadPasskey = false
                for credential in item.credentials {
                    switch credential {
                    case .basicAuthentication(let login):
                        guard let site, let password = login.password?.value, !password.isEmpty else { continue }
                        batch.logins.append(ImportedLogin(
                            site: site,
                            username: login.userName?.value ?? "",
                            password: password,
                            createdAt: item.created,
                            code: code
                        ))
                        tookSomething = true
                    case .passkey:
                        hadPasskey = true
                    default:
                        // Two-factor codes were read above. Notes, cards, Wi-Fi and the rest
                        // have no place in the wallet yet.
                        break
                    }
                }
                if hadPasskey { batch.passkeysSkipped += 1 }
                batch.codesSkipped += codes.count - (tookSomething && code != nil ? 1 : 0)
                if !tookSomething && !hadPasskey && codes.isEmpty { batch.otherSkipped += 1 }
            }
        }
        return batch
    }
}
