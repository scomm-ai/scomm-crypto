// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "scomm_crypto",
  platforms: [
    .iOS("14.0")
  ],
  products: [
    // The Flutter tooling requires the library product name to be the
    // dasherized plugin name.
    .library(name: "scomm-crypto", targets: ["scomm_crypto"])
  ],
  targets: [
    .target(
      name: "scomm_crypto",
      dependencies: ["libscomm_crypto"]
    ),
    // Built by CI (.github/workflows/prebuilt.yml), which also writes the two
    // values below. SwiftPM refuses a file with another checksum. It holds dynamic
    // frameworks, so Xcode embeds and signs it and users can relink the LGPL library.
    .binaryTarget(
      name: "libscomm_crypto",
      url: "https://github.com/scomm-ai/scomm-crypto/releases/download/prebuilt-fa05862d9580-46.1/ios-xcframework-libscomm_crypto.xcframework.zip",
      checksum: "0c75c3c0089b415f9be38f020b3fd195a21cb0f81b0b892df4d3f68b6960f991"
    ),
  ]
)
