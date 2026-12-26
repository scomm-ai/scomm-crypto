// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "scomm_crypto_flutter",
  platforms: [
    .iOS("15.0")
  ],
  products: [
    // The Flutter tooling requires the library product name to be the
    // dasherized plugin name.
    .library(name: "scomm-crypto-flutter", targets: ["scomm_crypto_flutter"])
  ],
  dependencies: [
    .package(name: "FlutterFramework", path: "../FlutterFramework")
  ],
  targets: [
    // No dependency on scomm_crypto: the plugin finds the engine with dlsym,
    // and the app links and embeds it through the scomm_crypto plugin.
    .target(
      name: "scomm_crypto_flutter",
      dependencies: [
        .product(name: "FlutterFramework", package: "FlutterFramework")
      ]
    )
  ]
)
