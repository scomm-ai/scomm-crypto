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
    // Prebuilt by CI (.github/workflows/prebuilt.yml). It holds dynamic
    // frameworks, so Xcode embeds and signs it and users can relink the LGPL library.
    .binaryTarget(
      name: "libscomm_crypto",
      path: "Frameworks/libscomm_crypto.xcframework"
    ),
  ]
)
