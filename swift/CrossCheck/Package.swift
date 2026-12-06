// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "CrossCheck",
    platforms: [
        .macOS(.v26),
    ],
    dependencies: [
        .package(path: "../Last1WalletCore"),
    ],
    targets: [
        .executableTarget(
            name: "CrossCheck",
            dependencies: ["Last1WalletCore"]
        ),
    ]
)
