// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Last1WalletCore",
    platforms: [
        .iOS(.v18),
        .macOS(.v15),
    ],
    products: [
        .library(name: "Last1WalletCore", targets: ["Last1WalletCore"]),
    ],
    dependencies: [
        .package(url: "https://github.com/groue/GRDB.swift.git", exact: "7.12.0"),
    ],
    targets: [
        .target(
            name: "Last1WalletCore",
            dependencies: [
                .product(name: "GRDB", package: "GRDB.swift"),
            ],
            resources: [
                .process("Trust"),
            ]
        ),
        .testTarget(
            name: "Last1WalletCoreTests",
            dependencies: ["Last1WalletCore"],
            resources: [
                .copy("Vectors"),
            ]
        ),
    ]
)
