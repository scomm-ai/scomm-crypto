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
      url: "https://github.com/scomm-ai/scomm-crypto/releases/download/prebuilt-301fa453ab3d-45.1/ios-xcframework-libscomm_crypto.xcframework.zip",
      checksum: "6d4944cbb89a9c131dea9b86e4392831f6d52521947a208682df5c7d9e9b9b63"
    ),
  ]
)
