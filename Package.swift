// swift-tools-version:6.0
//
// pontive-swift: the Pontive SDK for Apple platforms (pontive-spec 64).
// Hosted sign-in in the system browser (OIDC authorization code + PKCE via
// ASWebAuthenticationSession), a credentials manager with serialized refresh,
// and Keychain storage. No third-party runtime dependencies (spec 64 D6).

import PackageDescription

let package = Package(
    name: "Pontive",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
        .visionOS(.v1),
    ],
    products: [
        .library(name: "Pontive", targets: ["Pontive"]),
    ],
    targets: [
        .target(
            name: "Pontive",
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "PontiveTests",
            dependencies: ["Pontive"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
    ]
)
