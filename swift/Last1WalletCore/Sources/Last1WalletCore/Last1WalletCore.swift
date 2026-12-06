import Foundation

/// Acceptance tests this package runs.
/// 1 is the cross-language check in CI. 2, 3, 4, 5, 6, 7, and 8 run in the Swift tests.
/// 6 on a physical device is the manual procedure in docs/SECURE_ENCLAVE_MANUAL_TEST.md.
/// The simulator runs the software-fallback half of test 6.
public enum Milestone {
    public static let claimedAcceptanceTests = [1, 2, 3, 4, 5, 6, 7, 8]
}
