# Device certificates

S/MIME keys that the operating system, a token or another component holds.
The keys never leave where they are. The engine reads certificates, asks the
holder for one private-key step, and does all CMS work itself.

Design: secMail10 openspec `refactor-device-key-stores` (R1 to R8, N1 to N7).

## Packages

| Package | Needs Flutter | What it has |
|---|---|---|
| `dart/scomm_crypto` | No | The FFI, the typed API below, the CLI example. Its `flutter: plugin:` section only bundles the native library in Flutter apps. |
| `dart/scomm_crypto_flutter` | Yes | Android KeyChain (`AndroidKeyChain`) and iOS managed identities (`ManagedIdentities`). Depends on `scomm_crypto` by path. |

Plain Dart:

```
set SCOMM_CRYPTO_LIB=C:\path\to\scomm_crypto.dll
dart run example/device_keys.dart list
dart compile exe example/device_keys.dart -o device_keys.exe
```

## API

`package:scomm_crypto/scomm_smime.dart`:

- `SystemKeyStore.windows()`, `.macos()`, `.ios()`: the OS prompts itself.
- `Pkcs11KeyStore()`: Linux tokens. The application asks for PINs
  (`withPin`, `runWithPkcs11Pin`); the store never keeps one.
- `ExternalKeyStore(source)`: keys another component performs operations
  with, in passes (`AndroidKeyChain` from the Flutter package).
- `DeviceCertificate`: certificate facts (addresses, validity, what the key
  can do, interaction). No policy.
- `smimeRecipientsOf(message)`, `decryptionCandidates(recipients, certs)`.
- `DeviceKeyException` with `DeviceKeyErrorKind`.

### Semantics

| Call | Input | Output | Never |
|---|---|---|---|
| `list()` | – | Certificates with a key, expired ones included | Opens a key, prompts |
| `publicCertificates(email)` | An address | Certificates naming it that can receive encrypted mail, without keys (Windows `AddressBook` and `My`) | Trusts them: check each |
| `sign(cert, data)` | `data`: the canonical MIME entity, CRLF line ends, exactly as sent | Detached SignedData DER and micalg, verified against `cert` before it is returned | Signs other bytes |
| `decrypt(message, candidates)` | DER EnvelopedData or AuthEnvelopedData; candidates in order | Plaintext, format, the certificate used | Lets the holder see the content |

With `interactive: false` nothing prompts: a key that needs the user fails
with `authorizationRequired`.

### Errors

| Kind | Meaning |
|---|---|
| `authorizationRequired` | A silent call needs the user, or a token needs a login |
| `cancelled` | The user cancelled the prompt |
| `keyUnavailable` | The certificate or key is not there now (card removed) |
| `accessDenied` | The key's policy refused, or the PIN was wrong or locked |
| `unsupported` | Key type or operation not supported |
| `wrongKey` | None of the candidates opens the message |
| `failed` | Anything else |

## Security

- **RSA implicit rejection (N1).** OpenSSL's CMS code already hides a failed
  key decryption when a certificate is given. The provider now also
  answers a PKCS #1 v1.5 data error with a synthetic plaintext, built as
  OpenSSL builds its own (HMAC-SHA256 PRF, length from the "length"
  label). OpenSSL keys the PRF with a hash of the private exponent; the OS
  never reveals it, so the key here is a random per-process secret plus the
  modulus. Authorization, cancel, access and availability errors are kept
  and survive CMS's error hiding.
- **PINs (N2).** The engine never keeps a PIN after login. A key that asks
  for its PIN on every use takes it with one operation (`pkcs11_sign_v2`,
  `pkcs11_decrypt_v2`).
- **Signatures (N3).** Every signature made with a device key is verified
  against its certificate before it is returned.
- **Android buffers (N4).** Binary answers, plaintext in its own buffer,
  answers and freed buffers wiped. Known limit: Flutter's MethodChannel and
  the Dart heap make copies the engine cannot wipe.
- **Test-only stores (N5).** Keychain files, `group:`, `module:` and `nssdb:`
  need the `test-stores` cargo feature. Release libraries refuse them.
- **Inputs (N6, N7).** Certificate hashes must be 64 ASCII hex digits. A NUL
  in a store name is refused.

## Platforms

Windows is validated first. The other sources are built and unit tested but
stay off in production until validated on devices (owner decision
2026-12-14).

Not yet: OS recipient certificates outside Windows (`publicCertificates`
returns empty there).
