// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "CrossCheck",
    platforms: [
        .macOS(.v15),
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
