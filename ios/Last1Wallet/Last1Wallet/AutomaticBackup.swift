import CryptoKit
import Foundation
import Last1WalletCore
import UIKit

/// One encrypted backup file in the person's own iCloud Drive.
struct AutomaticBackupFile: Equatable, Identifiable, Sendable {
    var url: URL
    var savedAt: Date

    var id: URL { url }
    /// Saved while some passwords could not be read.
    var isPartial: Bool { url.lastPathComponent.contains(AutomaticBackupFiles.partialMark) }
}

/// Counts of what one backup holds. No names, so it is safe to keep on disk.
struct BackupContents: Codable, Equatable, Sendable {
    var passwords = 0
    /// Logins whose password or two-factor setup this iPhone no longer has.
    var missingPasswords = 0
    /// Two-factor codes saved with those passwords.
    var codes = 0
    /// Passkeys for other sites. Nil in records older apps saved.
    var passkeys: Int?
    var missingPasskeys: Int?
    var credentials = 0
    var profiles = 0
    var accounts = 0

    var isPartial: Bool { missingPasswords > 0 || (missingPasskeys ?? 0) > 0 }

    /// "12 passwords, 1 credential and 1 Last1 ID". Passwords are always named,
    /// so an empty vault says so.
    var summary: String {
        func count(_ number: Int, _ one: String, _ many: String) -> String? {
            number == 0 ? nil : "\(number) \(number == 1 ? one : many)"
        }
        return [
            count(passwords, "password", "passwords") ?? "no passwords",
            count(codes, "two-factor code", "two-factor codes"),
            count(passkeys ?? 0, "passkey", "passkeys"),
            count(credentials, "credential", "credentials"),
            count(profiles, "AutoFill profile", "AutoFill profiles"),
            count(accounts, "Last1 ID", "Last1 IDs"),
        ].compactMap { $0 }.formatted(.list(type: .and).locale(Locale(identifier: "en_US")))
    }

    var missingPasswordsText: String? {
        guard isPartial else { return nil }
        if let missingPasskeys, missingPasskeys > 0 {
            let total = missingPasswords + missingPasskeys
            return "\(total) saved \(total == 1 ? "passkey" : "passwords and passkeys") can't be read on this iPhone, so \(total == 1 ? "it is" : "they are") not in your backup. See Automatic backup on the Me tab."
        }
        return missingPasswords == 1
            ? "1 saved password can't be read on this iPhone, so it is not in your backup. See Automatic backup on the Me tab."
            : "\(missingPasswords) saved passwords can't be read on this iPhone, so they are not in your backup. See Automatic backup on the Me tab."
    }
}

/// Where automatic backups go. The app uses the person's iCloud Drive; tests
/// use a plain folder.
protocol BackupFolder: Sendable {
    /// Nil when iCloud Drive is off or signed out. Can block, so it is never
    /// called on the main thread.
    func directory() -> URL?
    /// Reports backups as they are found, newest first. On a new iPhone iCloud
    /// can take a while to list files it has not downloaded.
    @MainActor func find(_ found: @MainActor ([AutomaticBackupFile]) -> Void) async
    /// Nil when the file is not an iCloud item.
    func isUploaded(_ url: URL) -> Bool?
}

extension BackupFolder {
    func isUploaded(_ url: URL) -> Bool? { AutomaticBackupFiles.isUploaded(url) }
}

struct ICloudBackupFolder: BackupFolder {
    func directory() -> URL? {
        FileManager.default.url(forUbiquityContainerIdentifier: nil)?
            .appendingPathComponent("Documents", isDirectory: true)
    }

    @MainActor
    func find(_ found: @MainActor ([AutomaticBackupFile]) -> Void) async {
        guard await runOffMain({ directory() }) != nil else { return }
        let query = NSMetadataQuery()
        query.searchScopes = [NSMetadataQueryUbiquitousDocumentsScope]
        query.predicate = NSPredicate(format: "%K BEGINSWITH %@", NSMetadataItemFSNameKey, AutomaticBackupFiles.prefix)
        guard query.start() else { return }
        defer { query.stop() }
        var last: [AutomaticBackupFile] = []
        // The first answer on a new iPhone is often empty, so keep looking.
        for _ in 0..<60 {
            do {
                try await Task.sleep(for: .milliseconds(500))
            } catch {
                return
            }
            query.disableUpdates()
            let files = query.results.compactMap { result -> AutomaticBackupFile? in
                guard let item = result as? NSMetadataItem,
                      let url = item.value(forAttribute: NSMetadataItemURLKey) as? URL,
                      AutomaticBackupFiles.isBackup(url) else { return nil }
                let date = item.value(forAttribute: NSMetadataItemFSContentChangeDateKey) as? Date
                return AutomaticBackupFile(url: url, savedAt: date ?? .distantPast)
            }.sorted { $0.savedAt > $1.savedAt }
            query.enableUpdates()
            if files != last {
                last = files
                found(files)
            }
        }
    }
}

/// Runs blocking file work away from the main thread and the Swift
/// concurrency pool. iCloud calls can wait on the network.
func runOffMain<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
    await withCheckedContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(returning: work())
        }
    }
}

/// File names, writing, pruning and reading. One file per day for each wallet
/// and iPhone, so a bad day never replaces an older good copy, and two iPhones
/// with the same wallet never write over each other.
enum AutomaticBackupFiles {
    static let prefix = "last1-wallet-backup-"
    /// Days with a backup that are kept, for this wallet on this iPhone.
    static let keep = 14

    static func day(_ date: Date, timeZone: TimeZone = .current) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        let parts = calendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", parts.year ?? 0, parts.month ?? 0, parts.day ?? 0)
    }

    /// Short, stable and says nothing about the wallet or the iPhone.
    static func tag(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).prefix(4).map { String(format: "%02x", $0) }.joined()
    }

    static func suffix(walletID: String, deviceKeyID: String) -> String {
        "-\(tag(walletID))-\(tag(deviceKeyID)).json"
    }

    static let partialMark = "-partial-"

    /// A partial backup gets its own name, so it never replaces a full one
    /// saved the same day.
    static func name(day: String, walletID: String, deviceKeyID: String, partial: Bool = false) -> String {
        prefix + day + (partial ? String(partialMark.dropLast()) : "") + suffix(walletID: walletID, deviceKeyID: deviceKeyID)
    }

    static func isBackup(_ url: URL) -> Bool {
        url.lastPathComponent.hasPrefix(prefix) && url.pathExtension == "json"
    }

    /// Writes the file, reads it back, and only then removes copies past `keep`.
    /// `prune` is off for a partial backup: an older copy may be the last one
    /// with the missing passwords.
    static func write(_ data: Data, named name: String, suffix: String, prune: Bool = true, in directory: URL) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let url = directory.appendingPathComponent(name)
        try coordinate(writing: url, options: .forReplacing) { target in
            // iCloud uploads while the iPhone is locked, so the file can't use
            // complete protection. Its contents are already sealed.
            try data.write(to: target, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
        guard try Data(contentsOf: url) == data else {
            throw WalletError(code: "malformed", message: "The backup did not save correctly.")
        }
        guard prune else { return url }
        let mine = try names(in: directory).filter { $0.hasSuffix(suffix) }.sorted(by: >)
        for old in mine.dropFirst(keep) {
            try? delete(directory.appendingPathComponent(old))
        }
        return url
    }

    static func names(in directory: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: directory.path)
            .map { placeholderTarget($0) ?? $0 }
            .filter { $0.hasPrefix(prefix) && $0.hasSuffix(".json") }
    }

    /// iCloud can list a file that is not on this iPhone as ".name.icloud".
    private static func placeholderTarget(_ name: String) -> String? {
        guard name.hasPrefix("."), name.hasSuffix(".icloud") else { return nil }
        return String(name.dropFirst().dropLast(".icloud".count))
    }

    /// Removes every automatic backup of one wallet, from any iPhone.
    static func deleteAll(walletID: String, except kept: String? = nil, in directory: URL) throws {
        guard FileManager.default.fileExists(atPath: directory.path) else { return }
        for name in try names(in: directory) where name != kept && name.contains("-\(tag(walletID))-") {
            try delete(directory.appendingPathComponent(name))
        }
    }

    /// Downloads the file from iCloud first when it is not on this iPhone.
    static func read(_ url: URL) throws -> Data {
        var coordinationError: NSError?
        var result: Result<Data, Error>?
        NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &coordinationError) { source in
            result = Result { try Data(contentsOf: source) }
        }
        if let coordinationError { throw coordinationError }
        guard let result else { throw CocoaError(.fileReadUnknown) }
        return try result.get()
    }

    /// Nil when the file is not an iCloud item.
    static func isUploaded(_ url: URL) -> Bool? {
        var fresh = url
        fresh.removeAllCachedResourceValues()
        return try? fresh.resourceValues(forKeys: [.ubiquitousItemIsUploadedKey]).ubiquitousItemIsUploaded
    }

    private static func delete(_ url: URL) throws {
        let placeholder = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).icloud")
        let onlyPlaceholder = !FileManager.default.fileExists(atPath: url.path)
            && FileManager.default.fileExists(atPath: placeholder.path)
        try coordinate(writing: onlyPlaceholder ? placeholder : url, options: .forDeleting) {
            try FileManager.default.removeItem(at: $0)
        }
    }

    private static func coordinate(writing url: URL, options: NSFileCoordinator.WritingOptions, _ body: (URL) throws -> Void) throws {
        var coordinationError: NSError?
        var bodyError: Error?
        NSFileCoordinator().coordinate(writingItemAt: url, options: options, error: &coordinationError) { target in
            do { try body(target) } catch { bodyError = error }
        }
        if let error = coordinationError ?? bodyError { throw error }
    }
}

/// What this iPhone remembers about its automatic backups. Kept in the wallet
/// folder, so erasing the wallet clears it.
struct AutomaticBackupRecord: Codable, Equatable, Sendable {
    var firstSavedAt: Date
    var savedAt: Date
    var fileName: String
    /// Changes when anything in the backup changes. Holds no passwords.
    var fingerprint: String
    /// Save time of the newest backup iCloud has finished uploading.
    var uploadedAt: Date?
    /// Nil in records from versions that did not count.
    var contents: BackupContents?

    var isUploaded: Bool { uploadedAt == savedAt }

    /// Once a day, and again the same day when something changed.
    func isDue(fingerprint current: String, now: Date) -> Bool {
        contents == nil || fingerprint != current || savedAt > now || AutomaticBackupFiles.day(savedAt) != AutomaticBackupFiles.day(now)
    }

    /// iCloud has had days to upload and has not, such as when storage is full.
    func uploadIsStuck(now: Date) -> Bool {
        now.timeIntervalSince(uploadedAt ?? firstSavedAt) > Self.quietPeriod && !isUploaded
    }

    /// The backup reminder stays away while automatic backups keep up.
    func coversReminder(now: Date) -> Bool {
        now.timeIntervalSince(savedAt) < Self.quietPeriod && !uploadIsStuck(now: now)
    }

    static let quietPeriod: TimeInterval = 3 * 24 * 60 * 60
}

enum OlderBackupRemoval: Equatable, Sendable {
    case done
    /// iCloud has not finished uploading the newest backup.
    case waiting
    case failed
}

enum AutomaticBackupProblem: Equatable {
    case iCloudOff
    /// The saved passwords could not be read, so nothing was written.
    case passwordsUnreadable
    case failed
}

private struct FolderCheck: Sendable {
    var directory: URL?
    var fileExists = false
    var uploaded: Bool?
}

extension WalletModel {
    static let automaticBackupOffKey = "automaticBackup.off"
    static let automaticBackupNoticeSeenKey = "automaticBackup.noticeSeen"

    /// Backups are on by default, so the first one is announced once, with a
    /// way to turn them off.
    var showsAutomaticBackupNotice: Bool {
        automaticBackupEnabled && automaticBackup != nil && !backupDefaults.bool(forKey: Self.automaticBackupNoticeSeenKey)
    }

    func dismissAutomaticBackupNotice() {
        objectWillChange.send()
        backupDefaults.set(true, forKey: Self.automaticBackupNoticeSeenKey)
    }

    var automaticBackupURL: URL {
        environment.storeDirectory.appendingPathComponent("automatic-backup.json")
    }

    var automaticBackupEnabled: Bool {
        !backupDefaults.bool(forKey: Self.automaticBackupOffKey)
    }

    func setAutomaticBackup(_ on: Bool) {
        objectWillChange.send()
        backupDefaults.set(!on, forKey: Self.automaticBackupOffKey)
        automaticBackupProblem = nil
        refreshBackupNudge()
    }

    func loadAutomaticBackupRecord() {
        automaticBackup = (try? Data(contentsOf: automaticBackupURL))
            .flatMap { try? JSONDecoder().decode(AutomaticBackupRecord.self, from: $0) }
    }

    /// Writes a sealed backup to the person's iCloud Drive when one is due.
    /// Runs when the wallet opens, when it leaves the screen, and when iOS
    /// gives it background time while the iPhone is unlocked.
    func backUpAutomatically(force: Bool = false, now: Date = Date()) async {
        guard stage == .ready, automaticBackupEnabled, !automaticBackupInFlight,
              case .ready(let setup) = WalletFiles.readSetup(environment) else { return }
        #if DEBUG
        if DebugDemoData.isOn { return }
        #endif
        automaticBackupInFlight = true
        defer {
            automaticBackupInFlight = false
            refreshBackupNudge()
        }
        if automaticBackup == nil { loadAutomaticBackupRecord() }

        let folder = backupFolder
        let lastName = automaticBackup?.fileName
        let check = await runOffMain { () -> FolderCheck in
            guard let directory = folder.directory() else { return FolderCheck() }
            guard let lastName else { return FolderCheck(directory: directory) }
            let url = directory.appendingPathComponent(lastName)
            return FolderCheck(
                directory: directory,
                fileExists: FileManager.default.fileExists(atPath: url.path),
                uploaded: folder.isUploaded(url)
            )
        }
        guard isStillOpen(setup.id) else { return }
        guard let directory = check.directory else {
            automaticBackupProblem = .iCloudOff
            return
        }
        if check.uploaded == true, var record = automaticBackup, !record.isUploaded {
            record.uploadedAt = record.savedAt
            saveAutomaticBackupRecord(record)
        }
        // Made here so the fingerprint below already includes it.
        _ = try? ownRecovery()
        let fingerprint = automaticBackupFingerprint()
        if !force, check.fileExists, let record = automaticBackup, !record.isDue(fingerprint: fingerprint, now: now) {
            automaticBackupProblem = nil
            await removeOlderBackupsIfAsked(now: now)
            return
        }
        // Passwords can't be read while the iPhone is locked. Skip instead of
        // saving a backup without them.
        guard UIApplication.shared.isProtectedDataAvailable else { return }

        let suffix = AutomaticBackupFiles.suffix(walletID: setup.id, deviceKeyID: setup.deviceKeyId)
        do {
            let (data, contents) = try portableBackup()
            let name = AutomaticBackupFiles.name(
                day: AutomaticBackupFiles.day(now),
                walletID: setup.id,
                deviceKeyID: setup.deviceKeyId,
                partial: contents.isPartial
            )
            let written = await runOffMain {
                Result { try AutomaticBackupFiles.write(data, named: name, suffix: suffix, prune: !contents.isPartial, in: directory) }
            }
            _ = try written.get()
            // The wallet could have been erased while iCloud was busy.
            guard isStillOpen(setup.id) else { return }
            saveAutomaticBackupRecord(AutomaticBackupRecord(
                firstSavedAt: automaticBackup?.firstSavedAt ?? now,
                savedAt: now,
                fileName: name,
                fingerprint: fingerprint,
                uploadedAt: automaticBackup?.uploadedAt,
                contents: contents
            ))
            automaticBackupProblem = nil
            await removeOlderBackupsIfAsked(now: now)
        } catch is PasskeyError {
            automaticBackupProblem = .passwordsUnreadable
        } catch {
            automaticBackupProblem = .failed
        }
    }

    /// Sites whose saved password or passkey is gone from this iPhone.
    func sitesWithMissingPasswords() -> [String] {
        PasswordVault(environment: passkeyStore.environment).missingPasswords().map(\.site)
            + ((try? passkeyStore.allForBackup().missing) ?? []).map(\.relyingPartyID)
    }

    /// Background time from iOS. A cold background launch has not opened the
    /// wallet yet; it opens here only when the iPhone is unlocked.
    func backUpInBackground() async {
        guard UIApplication.shared.isProtectedDataAvailable,
              case .ready = WalletFiles.readSetup(environment) else { return }
        bootstrap()
        await backUpAutomatically()
    }

    /// Turns automatic backup off and removes this wallet's files from iCloud.
    func deleteAutomaticBackups() async {
        guard case .ready(let setup) = WalletFiles.readSetup(environment) else { return }
        setAutomaticBackup(false)
        let folder = backupFolder
        let deleted = await runOffMain { () -> Result<Bool, Error> in
            Result {
                guard let directory = folder.directory() else { return false }
                try AutomaticBackupFiles.deleteAll(walletID: setup.id, in: directory)
                return true
            }
        }
        switch deleted {
        case .success(true):
            automaticBackup = nil
            try? FileManager.default.removeItem(at: automaticBackupURL)
            automaticBackupProblem = nil
        case .success(false):
            automaticBackupProblem = .iCloudOff
        case .failure:
            automaticBackupProblem = .failed
        }
        refreshBackupNudge()
    }

    static let removeOlderBackupsKey = "automaticBackup.removeOlder"

    /// Remembered until it is done, so it survives a slow upload or a restart.
    func askToRemoveOlderBackups() {
        guard case .ready(let setup) = WalletFiles.readSetup(environment) else { return }
        backupDefaults.set(setup.id, forKey: Self.removeOlderBackupsKey)
    }

    private func removeOlderBackupsIfAsked(now: Date) async {
        guard case .ready(let setup) = WalletFiles.readSetup(environment),
              backupDefaults.string(forKey: Self.removeOlderBackupsKey) == setup.id else { return }
        if await deleteBackupsBeforeNewest(now: now) == .done {
            backupDefaults.removeObject(forKey: Self.removeOlderBackupsKey)
        }
    }

    /// After the recovery key changed: removes files the old pieces open, but
    /// only once the new file is in iCloud and not just on this iPhone.
    func deleteBackupsBeforeNewest(now: Date = Date()) async -> OlderBackupRemoval {
        guard automaticBackupEnabled else { return .failed }
        guard case .ready(let setup) = WalletFiles.readSetup(environment),
              automaticBackupProblem == nil,
              let newest = automaticBackup, newest.contents?.isPartial != true, newest.fingerprint == automaticBackupFingerprint() else { return .failed }
        let folder = backupFolder
        // Right after a save iCloud can still report the file it replaced.
        let settled = now.timeIntervalSince(newest.savedAt) >= 60
        return await runOffMain { () -> OlderBackupRemoval in
            guard let directory = folder.directory() else { return .failed }
            if let uploaded = folder.isUploaded(directory.appendingPathComponent(newest.fileName)), !(uploaded && settled) {
                return .waiting
            }
            do {
                try AutomaticBackupFiles.deleteAll(walletID: setup.id, except: newest.fileName, in: directory)
                return .done
            } catch {
                return .failed
            }
        }
    }

    private func isStillOpen(_ walletID: String) -> Bool {
        guard stage == .ready, case .ready(let setup) = WalletFiles.readSetup(environment) else { return false }
        return setup.id == walletID
    }

    private func saveAutomaticBackupRecord(_ record: AutomaticBackupRecord) {
        automaticBackup = record
        try? JSONEncoder().encode(record).write(to: automaticBackupURL, options: .atomic)
    }

    /// Built from what the backup lists, never from the passwords themselves.
    private func automaticBackupFingerprint() -> String {
        let passkeyFolder = passkeyStore.environment
        var parts = credentials.map { "credential|\($0.credentialId)" }
        parts += PasswordVault(environment: passkeyFolder).list().map {
            "login|\($0.id)|\($0.site)|\($0.username)|\($0.updatedAt.timeIntervalSince1970)"
        }
        parts += ((try? passkeyStore.list()) ?? []).filter(\.isBackedUp).map { "passkey|\($0.id)|\($0.displayName)" }
        // Only filled profiles are in a backup. The id is left out: a book that
        // was never saved gets a new random one each time it is loaded.
        parts += AutofillProfileStore(directory: passkeyFolder.directory).loadBook().profiles.filter { !$0.profile.isEmpty }.map {
            "profile|\($0.name)|\($0.profile.updatedAt?.timeIntervalSince1970 ?? 0)"
        }
        parts += last1Accounts.map { "account|\($0.identityId)" }
        parts += accountsToRestore.map { "account|\($0.identityId)" }
        parts += deletionRequests.all().map { "request|\($0.id)" }
        if let own = recovery.own {
            parts.append("recovery|\(own.setName)|\(own.last1Identity ?? "")|\(own.personName ?? "")|\(own.hasCard)")
        }
        parts += recovery.kept.map { "kept|\($0.owner)|\($0.savedAt.timeIntervalSince1970)" }
        return SHA256.hash(data: Data(parts.sorted().joined(separator: "\n").utf8))
            .map { String(format: "%02x", $0) }.joined()
    }
}

/// Keeps the app running for the few seconds a backup needs after it leaves
/// the screen.
@MainActor
final class BackgroundGrace {
    private var identifier: UIBackgroundTaskIdentifier = .invalid

    func begin() {
        guard identifier == .invalid else { return }
        identifier = UIApplication.shared.beginBackgroundTask(withName: "wallet-backup") { [weak self] in
            MainActor.assumeIsolated { self?.end() }
        }
    }

    func end() {
        guard identifier != .invalid else { return }
        UIApplication.shared.endBackgroundTask(identifier)
        identifier = .invalid
    }
}
