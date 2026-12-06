import SwiftUI

/// Host process for the package tests. The iOS Simulator's xctest process has no
/// keychain-access-groups entitlement, so SecItem returns errSecMissingEntitlement.
/// This app carries that entitlement and the tests run inside it.
@main
struct Last1WalletHostApp: App {
    var body: some Scene {
        WindowGroup {
            Color.clear
        }
    }
}
