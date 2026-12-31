import AuthenticationServices
import BackgroundTasks
import Last1WalletCore
import SwiftUI

@main
struct Last1WalletApp: App {
    @StateObject private var model: WalletModel
    @UIApplicationDelegateAdaptor(WalletAppDelegate.self) private var appDelegate
    @State private var passwordExchange: CredentialExchangeRequest?

    init() {
        let model = WalletModel()
        _model = StateObject(wrappedValue: model)
        StatusRefreshCoordinator.shared.model = model
        // iOS calls this on a background queue. Without @Sendable the closure would
        // belong to the main thread, like this init, and the app would stop there.
        BGTaskScheduler.shared.register(forTaskWithIdentifier: StatusRefreshTask.identifier, using: nil) { @Sendable task in
            StatusRefreshCoordinator.shared.start(task)
        }
    }

    var body: some Scene {
        WindowGroup {
            RootView(model: model, passwordExchange: $passwordExchange)
                .onOpenURL { url in
                    // A site's two-factor setup link, when the wallet is
                    // chosen under "Set Up Codes In".
                    if let link = OneTimeCodeLink(url: url) {
                        OneTimeCodeLinkCenter.shared.open(link)
                        return
                    }
                    // A computer's pairing QR (wallet.last1.id/pair) opens the pair sheet.
                    if let link = DesktopPairLink(url: url) {
                        DesktopCenter.shared.pairLink = link
                        return
                    }
                    // A room's link from the assistant's chat, or a request in it.
                    if let link = RoomLink(url: url) {
                        RoomsModel.shared.link = link
                        return
                    }
                    model.receiveAuthorizationCallback(url)
                }
                // Universal links (wallet.last1.id/approve from the iPhone
                // Camera, Safari or Messages) can arrive as a browsing-web user
                // activity instead of an open-URL, above all on a cold launch.
                // Only approval links are taken here (opening the same approval
                // twice is harmless); the OAuth callback keeps its one path.
                .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
                    if let url = activity.webpageURL, let link = DesktopPairLink(url: url) {
                        DesktopCenter.shared.pairLink = link
                    } else if let url = activity.webpageURL, let link = RoomLink(url: url) {
                        RoomsModel.shared.link = link
                    } else if let url = activity.webpageURL, isWalletApprovalAppLink(url) {
                        model.receiveAuthorizationCallback(url)
                    }
                }
                // Apple Passwords (or another manager) hands its passwords
                // over with Export Data to Another App. The token only lets
                // this app ask for them; nothing is saved until the person
                // confirms on the import sheet.
                .onContinueUserActivity(ASCredentialExchangeActivity) { activity in
                    if let token = activity.userInfo?[ASCredentialImportToken] as? UUID {
                        passwordExchange = CredentialExchangeRequest(token: token)
                    }
                }
                .task {
                    model.bootstrap()
                    StatusRefreshRegistration.schedule()
                    DesktopCenter.shared.registerIfAllowed()
                }
        }
    }
}

enum StatusRefreshRegistration {
    static func schedule() {
        let request = BGAppRefreshTaskRequest(identifier: StatusRefreshTask.identifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 6 * 60 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }
}

final class StatusRefreshCoordinator: @unchecked Sendable {
    static let shared = StatusRefreshCoordinator()
    @MainActor var model: WalletModel?

    func start(_ task: BGTask) {
        guard let incoming = task as? BGAppRefreshTask else {
            task.setTaskCompleted(success: false)
            return
        }
        // BGAppRefreshTask is not Sendable. This callback owns it, and the system
        // invokes expirationHandler and setTaskCompleted on its own threads.
        nonisolated(unsafe) let refresh = incoming
        let work = Task { @MainActor () -> Bool? in
            guard let model = self.model else { return nil }
            await model.backUpInBackground()
            await DesktopTrust.sync(model.last1Accounts)
            _ = await model.refreshStatusLists()
            return !Task.isCancelled
        }
        refresh.expirationHandler = {
            work.cancel()
        }
        Task {
            if let success = await work.value {
                refresh.setTaskCompleted(success: success)
                StatusRefreshRegistration.schedule()
            } else {
                refresh.setTaskCompleted(success: false)
            }
        }
    }
}

private struct RootView: View {
    @ObservedObject var model: WalletModel
    @Binding var passwordExchange: CredentialExchangeRequest?
    @ObservedObject private var codeLinks = OneTimeCodeLinkCenter.shared
    @ObservedObject private var desktop = DesktopCenter.shared
    @ObservedObject private var rooms = RoomsModel.shared
    @ObservedObject private var roomAccess = RoomAccess.shared
    @Environment(\.scenePhase) private var scenePhase
    @State private var backupGrace = BackgroundGrace()
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system

    var body: some View {
        screens
            // A new, restored or just opened wallet.
            .onChange(of: model.stage) { _, stage in
                if stage == .ready { Task { await catchUp() } }
            }
            .onChange(of: scenePhase) { _, phase in
                switch phase {
                case .active:
                    PasskeyIdentitySync.refreshAll(model.passkeyStore.environment)
                    Task { await catchUp() }
                case .background:
                    // Catches anything changed while the wallet was open.
                    backupGrace.begin()
                    desktop.putOffLogins = []
                    Task {
                        await catchUp()
                        backupGrace.end()
                    }
                default:
                    break
                }
            }
            .sheet(item: passwordExchangeShown) { request in
                PasswordImportSheet(source: .exchange(request.token)) {
                    passwordExchange = nil
                }
            }
            .sheet(item: codeLinkShown) { link in
                NewOneTimeCodeView(vault: PasswordVault(environment: .live), link: link) { codeLinks.close(over: nil) }
            }
            .tint(BrandColor.primaryText)
            .preferredColorScheme(BrandAppearance.screenshotOverride ?? appearance.colorScheme)
            .sheet(isPresented: approvalShown) {
                Last1ApprovalSheet(model: model)
                    .presentationDetents([.medium, .large])
            }
            .sheet(item: pairLinkShown) { link in
                DesktopPairSheet(model: model, link: link) { desktop.pairLink = nil }
                    .presentationDetents([.medium, .large])
            }
            .sheet(isPresented: requestsShown) {
                DesktopRequestsSheet(model: model) { desktop.showRequests = false }
            }
            .sheet(item: roomShown) { link in
                RoomLinkSheet(rooms: rooms, link: link) { rooms.link = nil }
            }
            .alert("Change a saved password?", isPresented: changedLoginShown, presenting: desktop.changedLogins.first) { login in
                Button("Change with Face ID") { Task { await answer(login, change: true) } }
                Button("Keep the old one", role: .destructive) { Task { await answer(login, change: false) } }
                // Asked again the next time the wallet opens.
                Button("Later", role: .cancel) { forget(login) }
            } message: { login in
                Text("\(login.computer) sent a different password for \(login.username.isEmpty ? login.host : "\(login.username) on \(login.host)"). Change it only if you just used it there.")
            }
    }

    /// Trusted computers and the iCloud backup.
    private func catchUp() async {
        guard model.stage == .ready else { return }
        // Side by side, so a slow network never holds up the backup.
        async let trusted: Void = DesktopTrust.sync(model.last1Accounts)
        await model.backUpAutomatically()
        await trusted
    }

    private var changedLoginShown: Binding<Bool> {
        Binding(
            get: { model.stage == .ready && !desktop.showRequests && desktop.pairLink == nil && !desktop.changedLogins.isEmpty },
            set: { _ in }
        )
    }

    private func forget(_ login: DesktopSavedLogin) {
        desktop.putOffLogins.insert(login.sid)
        desktop.changedLogins.removeAll { $0.id == login.id }
    }

    private func answer(_ login: DesktopSavedLogin, change: Bool) async {
        // Gone from the screen first. If Face ID is canceled, it's asked again next time.
        forget(login)
        if change {
            guard let account = model.last1Accounts.first,
                  (try? await PasskeyUserVerification.evaluate(rpID: account.rpID)) != nil else { return }
        }
        try? await DesktopTrust().resolve(login, change: change)
    }

    /// A computer's pairing QR, once the wallet is set up and open.
    private var pairLinkShown: Binding<DesktopPairLink?> {
        Binding(
            get: { model.stage == .ready && DesktopPairingFeature.isAvailable ? desktop.pairLink : nil },
            set: { if $0 == nil { desktop.pairLink = nil } }
        )
    }

    /// Login requests from paired computers (after a notification tap).
    private var requestsShown: Binding<Bool> {
        Binding(
            get: { model.stage == .ready && desktop.pairLink == nil && desktop.showRequests },
            set: { if !$0 { desktop.showRequests = false } }
        )
    }

    /// A room named by an alert or a link, for accounts that may use rooms.
    private var roomShown: Binding<RoomLink?> {
        Binding(
            get: { model.stage == .ready && roomAccess.account(in: model.last1Accounts) != nil ? rooms.link : nil },
            set: { if $0 == nil { rooms.link = nil } }
        )
    }

    /// A password hand-off waits until the wallet is set up and open.
    private var passwordExchangeShown: Binding<CredentialExchangeRequest?> {
        Binding(
            get: { model.stage == .ready ? passwordExchange : nil },
            set: { if $0 == nil { passwordExchange = nil } }
        )
    }

    /// A two-factor setup link waits until the wallet is set up and open.
    private var codeLinkShown: Binding<OneTimeCodeLink?> {
        Binding(
            get: { model.stage == .ready ? codeLinks.link(over: nil) : nil },
            set: { if $0 == nil { codeLinks.close(over: nil) } }
        )
    }

    /// A Last1 ID approval (scanned, or opened from wallet.last1.id/approve) or its error.
    private var approvalShown: Binding<Bool> {
        Binding(
            get: { model.stage == .ready && (model.pendingApproval != nil || model.approvalMessage != nil) },
            set: { shown in
                if !shown { model.dismissApproval() }
            }
        )
    }

    @ViewBuilder
    private var screens: some View {
        switch model.stage {
        case .onboarding:
            OnboardingView(model: model)
        case .ready:
            MainTabView(model: model)
        case .needsRecovery:
            RecoveryRequiredView(model: model)
        }
    }
}

struct RecoveryRequiredView: View {
    @ObservedObject var model: WalletModel
    @State private var setupError: String?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BrandSpace.md) {
                    BrandMark(side: 72, decorative: true)
                        .frame(maxWidth: .infinity)
                    Text("This wallet could not be opened.")
                        .font(BrandFont.title)
                        .foregroundStyle(BrandColor.foreground)
                        .accessibilityAddTraits(.isHeader)
                    Text(model.movedFromAnotherIPhone
                        ? "This iPhone was set up from another one. Wallet keys never leave the iPhone they were made on, so your wallet has to be restored here from a backup and your 24 words. Nothing is lost on the old iPhone."
                        : model.notice ?? "Starting setup again would erase it, so this screen does not create a new wallet.")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("recovery.required")
                    if model.faceIDUnlockEnabled {
                        Text("Face ID unlock can restore the store key on this iPhone. It does not replace the 24-word phrase, and it does not survive a lost device.")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                        Button("Unlock with Face ID on this iPhone") {
                            Task { await model.assertFaceIDUnlock() }
                        }
                        .buttonStyle(BrandPrimaryButtonStyle())
                        .disabled(model.unlockInFlight)
                        .accessibilityIdentifier("unlock.faceid")
                        if let unlockMessage = model.unlockMessage {
                            Text(unlockMessage)
                                .font(BrandFont.footnote)
                                .foregroundStyle(BrandColor.foreground)
                                .fixedSize(horizontal: false, vertical: true)
                                .accessibilityIdentifier("unlock.message")
                        }
                    }
                    if model.movedFromAnotherIPhone {
                        Button("Set up this iPhone") {
                            do {
                                try model.setUpMovedIPhone()
                            } catch {
                                setupError = walletScreenMessage(error, fallback: "This iPhone could not be set up.")
                            }
                        }
                        .buttonStyle(BrandPrimaryButtonStyle())
                        .accessibilityIdentifier("recovery.moved.setup")
                        if let setupError {
                            Text(setupError)
                                .font(BrandFont.footnote)
                                .foregroundStyle(BrandColor.danger)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    } else {
                        Text("This screen does not restore a backup over the wallet already on this device. Restore a backup from the welcome screen on a device that does not already have a wallet. The 24-word phrase opens that file. Restored credentials need a new signing key.")
                            .font(BrandFont.footnote)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(BrandSpace.lg)
            }
            .brandScreen()
            .navigationTitle("Last1 Wallet")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}
