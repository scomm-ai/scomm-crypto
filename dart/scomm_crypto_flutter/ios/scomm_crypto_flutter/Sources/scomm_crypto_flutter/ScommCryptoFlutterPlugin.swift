import Flutter
import Foundation
import Security
#if canImport(ManagedApp)
import ManagedApp
#endif

/// Identities device management gave the app (secMail10 openspec
/// `refactor-device-key-stores`; first `add-apple-device-certificates` A5).
/// Read through the ManagedApp framework (iOS 18.4 and later) and handed to
/// the S/MIME engine, which keeps them in memory. Nothing is written to any
/// keychain or file, and no key leaves the identity.
public final class ScommCryptoFlutterPlugin: NSObject, FlutterPlugin {
  /// `scomm_smime_keychain_set_managed_v1` (S/MIME ABI 20).
  private typealias SetManaged = @convention(c) (UnsafeRawPointer?) -> Int32

  public static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(
      name: "ai.scomm.crypto/managed_identities",
      binaryMessenger: registrar.messenger()
    )
    channel.setMethodCallHandler { call, result in
      switch call.method {
      case "refresh":
        load { identities in
          let code = hand(identities)
          DispatchQueue.main.async {
            result(code == 0 ? identities.count : -1)
          }
        }
      case "clear":
        result(hand([]) == 0 ? 0 : -1)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  /// The current managed identities; none before iOS 18.4 or without an
  /// SDK that has the framework.
  private static func load(_ done: @escaping ([SecIdentity]) -> Void) {
    #if canImport(ManagedApp)
    if #available(iOS 18.4, *) {
      Task {
        var found: [SecIdentity] = []
        let provider = ManagedAppIdentitiesProvider()
        do {
          // The first value is the current list; later values are updates.
          for try await ids in await provider.identifiers {
            for id in ids {
              if let identity = try? await provider.identity(withIdentifier: id) {
                found.append(identity)
              }
            }
            break
          }
        } catch {
          found = []
        }
        done(found)
      }
      return
    }
    #endif
    done([])
  }

  /// Replaces the engine's managed identities: 0 on success.
  private static func hand(_ identities: [SecIdentity]) -> Int32 {
    // RTLD_DEFAULT: the engine library is already loaded by Dart.
    guard
      let symbol = dlsym(
        UnsafeMutableRawPointer(bitPattern: -2),
        "scomm_smime_keychain_set_managed_v1"
      )
    else { return -1 }
    let setManaged = unsafeBitCast(symbol, to: SetManaged.self)
    let array = identities as CFArray
    return withExtendedLifetime(array) {
      setManaged(UnsafeRawPointer(Unmanaged.passUnretained(array).toOpaque()))
    }
  }
}
