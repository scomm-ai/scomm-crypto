// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "scomm_openpgp",
  platforms: [
    .macOS("10.15")
  ],
  products: [
    // The Flutter tooling requires the library product name to be the
    // dasherized plugin name.
    .library(name: "scomm-openpgp", targets: ["scomm_openpgp"])
  ],
  targets: [
    // Empty target so Flutter can build the app with Swift Package Manager.
    // The dylib is not linked here: the app embeds libscomm_openpgp.dylib
    // itself in a build phase.
    .target(name: "scomm_openpgp")
  ]
)
