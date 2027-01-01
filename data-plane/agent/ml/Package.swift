// swift-tools-version:6.2
// datashield-ml: runs Apple's on-device language model for the DataShield agent (AI layer A1
// and A2). Build on a Mac with Xcode 26 or later: `swift build -c release` (see README.md).
import PackageDescription

let package = Package(
    name: "datashield-ml",
    platforms: [.macOS("26.0")],
    targets: [
        .executableTarget(
            name: "datashield-ml",
            path: "Sources/datashield-ml"
        ),
    ],
    swiftLanguageModes: [.v5]
)
