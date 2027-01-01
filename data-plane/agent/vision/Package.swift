// swift-tools-version:5.9
// datashield-vision: reads the text in photos and scanned PDF pages for the DataShield agent
// (sensitive files step 3), with Apple's Vision framework, on the Mac. See README.md.
import PackageDescription

let package = Package(
    name: "datashield-vision",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(
            name: "datashield-vision",
            path: "Sources/datashield-vision"
        ),
    ]
)
