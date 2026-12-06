import BackgroundTasks
import SwiftUI

@main
struct Last1WalletApp: App {
    @StateObject private var model: WalletModel

    init() {
        let model = WalletModel()
        _model = StateObject(wrappedValue: model)
        StatusRefreshCoordinator.shared.model = model
        BGTaskScheduler.shared.register(forTaskWithIdentifier: StatusRefreshTask.identifier, using: nil) { task in
            StatusRefreshCoordinator.shared.start(task)
        }
    }

    var body: some Scene {
        WindowGroup {
            RootView(model: model)
                .onOpenURL { url in
                    model.receiveAuthorizationCallback(url)
                }
                .task {
                    model.bootstrap()
                    StatusRefreshRegistration.schedule()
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

    var body: some View {
        screens
            .tint(BrandColor.primaryText)
            .preferredColorScheme(BrandAppearance.screenshotOverride)
    }

    @ViewBuilder
    private var screens: some View {
        switch model.stage {
        case .onboarding:
            OnboardingView(model: model)
        case .ready:
            CredentialListView(model: model)
        case .needsRecovery:
            RecoveryRequiredView(model: model)
        }
    }
}

struct RecoveryRequiredView: View {
    @ObservedObject var model: WalletModel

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
                    Text(model.notice ?? "Starting setup again would erase it, so this screen does not create a new wallet.")
                        .font(BrandFont.body)
                        .foregroundStyle(BrandColor.foreground)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("recovery.required")
                    if model.passkeyUnlockEnabled {
                        Text("Passkey quick unlock can restore the store key on this device. It does not replace the 24-word phrase, and it does not survive a lost device.")
                            .font(BrandFont.body)
                            .foregroundStyle(BrandColor.mutedForeground)
                            .fixedSize(horizontal: false, vertical: true)
                        Button("Quick unlock with passkey") {
                            Task { await model.assertPasskeyUnlock() }
                        }
                        .buttonStyle(BrandPrimaryButtonStyle())
                        .disabled(model.passkeyInFlight)
                        .accessibilityIdentifier("passkey.quickUnlock")
                        if let passkeyMessage = model.passkeyMessage {
                            Text(passkeyMessage)
                                .font(BrandFont.footnote)
                                .foregroundStyle(BrandColor.foreground)
                                .fixedSize(horizontal: false, vertical: true)
                                .accessibilityIdentifier("passkey.message")
                        }
                    }
                    Text("This screen does not restore a backup over the wallet already on this device. Restore a backup from the welcome screen on a device that does not already have a wallet. The 24-word phrase opens that file. A synced passkey plus the file opens the same backup. Restored credentials need a new signing key.")
                        .font(BrandFont.footnote)
                        .foregroundStyle(BrandColor.mutedForeground)
                        .fixedSize(horizontal: false, vertical: true)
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
