/// Device certificates: S/MIME keys the operating system, a token or another
/// process holds (secMail10 openspec `refactor-device-key-stores`, R2, R3).
///
/// Keys never leave where they are. This library reads certificates and
/// asks the holder to sign, to unwrap an RSA content key or to agree an EC
/// secret; the engine does all CMS work. Nothing here decides which
/// certificate to use: that is the application's policy.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'scomm_smime.dart';
import 'types.dart';

/// Who holds a device certificate's private key.
enum DeviceKeySource {
  /// The Windows certificate store (CNG or a legacy CSP).
  windows,

  /// The user's macOS keychains.
  macos,

  /// iOS token identities and managed identities.
  ios,

  /// PKCS #11 tokens on Linux (smart cards, security keys, NSS database).
  pkcs11,

  /// Keys another component performs operations with, in passes (Android
  /// KeyChain).
  external,
}

/// What using a key may involve.
enum DeviceKeyInteraction {
  /// Never prompts.
  silent,

  /// The OS may show a PIN, smart-card or consent prompt.
  mayPrompt,

  /// A PKCS #11 token that needs its PIN (asked by the application).
  needsPin,

  /// A PKCS #11 token whose reader has a PIN pad.
  pinPad,

  /// The platform hands over only keys the user picked (Android KeyChain).
  userPick,
}

/// Why a device-key operation failed. Each kind keeps its meaning across
/// sources, so the application can act on it.
enum DeviceKeyErrorKind {
  /// A silent call needs the user (PIN, smart card, consent), or a token
  /// needs a login.
  authorizationRequired,

  /// The user cancelled the prompt.
  cancelled,

  /// The certificate or its key is not there now (card removed, deleted).
  keyUnavailable,

  /// The key's policy refused, or a PIN was wrong or locked.
  accessDenied,

  /// The key type or operation is not supported here.
  unsupported,

  /// None of the given keys opens the message.
  wrongKey,

  /// Anything else; [DeviceKeyException.engineCode] says more.
  failed,
}

/// A failed device-key operation. Carries no key material.
final class DeviceKeyException implements Exception {
  const DeviceKeyException(this.kind, {this.engineCode, this.detail});

  /// Maps an engine error; [fallback] for codes with no device meaning.
  factory DeviceKeyException.fromEngine(
    ScommSmimeException e, {
    DeviceKeyErrorKind fallback = DeviceKeyErrorKind.failed,
  }) =>
      DeviceKeyException(
        switch (e.code) {
          scommSmimeAuthorizationRequired =>
            DeviceKeyErrorKind.authorizationRequired,
          scommSmimeUserCancelled => DeviceKeyErrorKind.cancelled,
          scommSmimeKeyUnavailable => DeviceKeyErrorKind.keyUnavailable,
          scommSmimeAccessDenied => DeviceKeyErrorKind.accessDenied,
          scommSmimeWrongPrivateKey => DeviceKeyErrorKind.wrongKey,
          5 => DeviceKeyErrorKind.unsupported,
          _ => fallback,
        },
        engineCode: e.code,
      );

  final DeviceKeyErrorKind kind;

  /// The engine's error code, when the engine reported it.
  final int? engineCode;

  /// Diagnostic text without key material.
  final String? detail;

  @override
  String toString() =>
      'DeviceKeyException(${kind.name}${engineCode == null ? '' : ', $engineCode'}'
      '${detail == null ? '' : ', $detail'})';
}

/// One certificate a device store lists, with what its key can do. Metadata
/// only: no key is opened to build it.
final class DeviceCertificate {
  const DeviceCertificate({
    required this.source,
    required this.store,
    required this.sha256,
    required this.certificateDer,
    required this.emails,
    required this.subject,
    required this.issuer,
    required this.issuerDerHex,
    required this.serialHex,
    required this.algorithm,
    required this.notBefore,
    required this.notAfter,
    required this.signAlgorithms,
    required this.decryptAlgorithms,
    required this.hasPrivateKey,
    this.spkiSha256,
    this.subjectKeyIdHex,
    this.storage,
    this.hardware,
    this.interaction = DeviceKeyInteraction.silent,
    this.keyAfterLogin = false,
    this.pinEachUse = false,
    this.chainPem,
  });

  /// Reads one engine descriptor; null when it lacks what S/MIME needs.
  static DeviceCertificate? fromJson(
    Map<String, Object?> json, {
    required DeviceKeySource source,
    required String store,
    bool hasPrivateKey = true,
  }) {
    final sha = json['sha256'];
    final der = json['cert_der'];
    final emails = [
      for (final e in json['emails'] as List? ?? const [])
        if (e is String) e,
    ];
    if (sha is! String || der is! String || emails.isEmpty) return null;
    DateTime at(String k) => DateTime.fromMillisecondsSinceEpoch(
          ((json[k] as num?) ?? 0).toInt() * 1000,
          isUtc: true,
        );
    List<String> names(String k) => [
          for (final a in json[k] as List? ?? const [])
            if (a is String) a,
        ];
    return DeviceCertificate(
      source: source,
      store: store,
      sha256: sha,
      certificateDer: base64.decode(der),
      emails: emails,
      subject: json['subject'] as String? ?? '',
      issuer: json['issuer'] as String? ?? '',
      issuerDerHex: json['issuer_der'] as String? ?? '',
      serialHex: json['serial'] as String? ?? '',
      algorithm: json['algorithm'] as String? ?? 'unsupported',
      notBefore: at('not_before'),
      notAfter: at('not_after'),
      signAlgorithms: hasPrivateKey ? names('sign_algorithms') : const [],
      decryptAlgorithms: names('decrypt_algorithms'),
      hasPrivateKey: hasPrivateKey,
      spkiSha256: json['spki_sha256'] as String?,
      subjectKeyIdHex: json['ski'] as String?,
      storage: json['storage'] as String?,
      hardware: json['hardware'] as bool?,
      interaction: switch (json['interaction']) {
        'may_prompt' => DeviceKeyInteraction.mayPrompt,
        'needs_pin' => DeviceKeyInteraction.needsPin,
        'pin_pad' => DeviceKeyInteraction.pinPad,
        'user_pick' => DeviceKeyInteraction.userPick,
        _ => DeviceKeyInteraction.silent,
      },
      keyAfterLogin: json['key'] == 'after_login',
      pinEachUse: json['pin_each_use'] == true,
      chainPem: json['chain_pem'] as String?,
    );
  }

  final DeviceKeySource source;

  /// Issuing CA certificates the OS store holds for this certificate,
  /// nearest first, without the root ([SystemKeyStore.publicCertificates]
  /// on Windows). Chain helpers only, never trusted by themselves.
  final String? chainPem;

  /// The store the certificate was listed from (a Windows store name, a
  /// keychain path, a PKCS #11 store, an external storage name).
  final String store;

  /// SHA-256 of the certificate DER, lowercase hex: its identity.
  final String sha256;

  /// SHA-256 of the SubjectPublicKeyInfo DER, lowercase hex.
  final String? spkiSha256;

  final Uint8List certificateDer;

  /// rfc822 names in the certificate, lowercase.
  final List<String> emails;

  /// Display forms only; never compared.
  final String subject;
  final String issuer;

  /// DER of the issuer Name and the serial number, lowercase hex: the
  /// IssuerAndSerialNumber a CMS recipient names.
  final String issuerDerHex;
  final String serialHex;
  final String? subjectKeyIdHex;

  /// `rsa`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521` or `unsupported`.
  final String algorithm;
  final DateTime notBefore;
  final DateTime notAfter;

  /// What the key may do by the certificate's key usage and its type.
  /// Empty: it cannot. Always empty for a certificate without a key.
  final List<String> signAlgorithms;
  final List<String> decryptAlgorithms;

  /// False for recipient certificates read from a store without a key.
  final bool hasPrivateKey;

  /// The holder's own name (Windows key storage provider, token label).
  final String? storage;

  /// True or false only when the holder says; null otherwise.
  final bool? hardware;

  final DeviceKeyInteraction interaction;

  /// A PKCS #11 key hidden until the token's PIN is entered.
  final bool keyAfterLogin;

  /// A PKCS #11 key that asks for the PIN on every use.
  final bool pinEachUse;

  bool get canSign => hasPrivateKey && signAlgorithms.isNotEmpty;

  /// Whether mail encrypted to this certificate can be opened with its key
  /// (or, without a key, whether one may encrypt to it).
  bool get canDecrypt => decryptAlgorithms.isNotEmpty;

  bool namesAddress(String address) =>
      emails.contains(address.trim().toLowerCase());

  bool isValidAt(DateTime at) =>
      !at.isBefore(notBefore) && !at.isAfter(notAfter);

  /// The certificate as PEM.
  String get pem {
    final b64 = base64.encode(certificateDer);
    final lines = [
      for (var i = 0; i < b64.length; i += 64)
        b64.substring(i, i + 64 > b64.length ? b64.length : i + 64),
    ];
    return '-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n'
        '-----END CERTIFICATE-----\n';
  }

  @override
  bool operator ==(Object other) =>
      other is DeviceCertificate &&
      other.source == source &&
      other.store == store &&
      other.sha256 == sha256;

  @override
  int get hashCode => Object.hash(source, store, sha256);

  @override
  String toString() => 'DeviceCertificate(${source.name}, '
      '${sha256.length > 8 ? sha256.substring(0, 8) : sha256})';
}

/// A recipient a CMS message names. Values are DER or raw bytes in
/// lowercase hex, compared byte for byte.
final class SmimeRecipient {
  const SmimeRecipient({
    required this.index,
    this.encryptedKeyIndex,
    this.issuerDerHex,
    this.serialHex,
    this.subjectKeyIdHex,
    this.supported = true,
  });

  static SmimeRecipient fromJson(Map<String, Object?> json) => SmimeRecipient(
        index: json['index'] as int,
        encryptedKeyIndex: json['encrypted_key_index'] as int?,
        issuerDerHex: json['issuer_der'] as String?,
        serialHex: json['serial'] as String?,
        subjectKeyIdHex: json['ski'] as String?,
        supported: json['supported'] as bool? ?? false,
      );

  /// Position of the RecipientInfo in the message.
  final int index;

  /// For KeyAgreeRecipientInfo: position of the RecipientEncryptedKey.
  final int? encryptedKeyIndex;

  final String? issuerDerHex;
  final String? serialHex;
  final String? subjectKeyIdHex;

  /// False for recipient types no certificate key opens (password, KEK).
  final bool supported;

  /// Whether [issuerDerHex] and [serialHex] (or the subject key identifier)
  /// name this certificate. Validity is not considered: an expired
  /// certificate still opens old mail.
  bool matchesCertificate({
    required String issuerDerHex,
    required String serialHex,
    String? subjectKeyIdHex,
  }) {
    if (!supported) return false;
    if (this.issuerDerHex != null && this.serialHex != null) {
      return this.issuerDerHex == issuerDerHex && this.serialHex == serialHex;
    }
    final ski = this.subjectKeyIdHex;
    return ski != null && ski == subjectKeyIdHex;
  }

  bool matches(DeviceCertificate c) => matchesCertificate(
        issuerDerHex: c.issuerDerHex,
        serialHex: c.serialHex,
        subjectKeyIdHex: c.subjectKeyIdHex,
      );
}

/// The recipients of an S/MIME [message], in message order. Parsing only.
List<SmimeRecipient> smimeRecipientsOf(List<int> message) => [
      for (final r in ScommSmime.instance.recipients(message))
        SmimeRecipient.fromJson(r),
    ];

/// The certificates of [certificates] with a key that a recipient of
/// [message] names and that can decrypt: keys that never prompt first, then
/// the rest, each group in the given order (R7). Expired certificates are
/// kept: they open old mail.
List<DeviceCertificate> decryptionCandidates(
  List<SmimeRecipient> recipients,
  Iterable<DeviceCertificate> certificates,
) {
  final named = [
    for (final c in certificates)
      if (c.hasPrivateKey &&
          c.canDecrypt &&
          recipients.any((r) => r.matches(c)))
        c,
  ];
  return [
    for (final c in named)
      if (c.interaction == DeviceKeyInteraction.silent && !c.keyAfterLogin) c,
    for (final c in named)
      if (c.interaction != DeviceKeyInteraction.silent || c.keyAfterLogin) c,
  ];
}

/// A detached CMS SignedData and the RFC 8551 micalg of its digest. The
/// engine checked it against the certificate before returning it.
final class DeviceSignature {
  const DeviceSignature({required this.cmsDer, required this.micalg});

  final Uint8List cmsDer;
  final String micalg;
}

/// An opened message: the plaintext, the engine's format tag (`f1`,
/// `f0-std`, `f0-scomm`) and the certificate whose key opened it.
final class DeviceDecryption {
  const DeviceDecryption({
    required this.plaintext,
    required this.format,
    required this.certificate,
  });

  final Uint8List plaintext;
  final String format;
  final DeviceCertificate certificate;
}

/// A place that holds S/MIME private keys the application cannot read.
///
/// - [list] reads certificates only: no key is opened and nothing prompts.
///   Expired certificates are listed.
/// - [sign] makes a detached SignedData over [data], which must be the
///   canonical MIME entity (CRLF line ends) exactly as it is sent. The
///   signature names [encryptionCertificate] as the sender's encryption
///   certificate when given, else the signing certificate.
/// - [decrypt] opens [message] with the first of [candidates] that works,
///   in order. The engine parses the CMS; the holder performs only the RSA
///   key transport or the ECDH step.
/// - With `interactive: false` nothing prompts: a key that needs the user
///   fails with [DeviceKeyErrorKind.authorizationRequired].
sealed class DeviceKeyStore {
  const DeviceKeyStore();

  DeviceKeySource get source;

  /// Whether the native library supports this store on this platform.
  bool get available;

  Future<List<DeviceCertificate>> list();

  /// Whether the store may have changed since the last call (true first).
  bool changed();

  Future<DeviceSignature> sign(
    DeviceCertificate certificate,
    List<int> data, {
    bool interactive = false,
    DeviceCertificate? encryptionCertificate,
    String? chainPem,
  });

  Future<DeviceDecryption> decrypt(
    List<int> message,
    List<DeviceCertificate> candidates, {
    bool interactive = false,
  });

  void _check(DeviceCertificate c) {
    if (c.source != source || !c.hasPrivateKey) {
      throw ArgumentError.value(c, 'certificate', 'not a key of this store');
    }
  }
}

T _engine<T>(T Function() call, {DeviceKeyErrorKind? fallback}) {
  try {
    return call();
  } on ScommSmimeException catch (e) {
    throw DeviceKeyException.fromEngine(
      e,
      fallback: fallback ?? DeviceKeyErrorKind.failed,
    );
  }
}

bool _safe(bool Function() f) {
  try {
    return f();
  } on Object {
    return false;
  }
}

/// The Windows certificate store, the macOS keychains or iOS identities:
/// the OS prompts itself when a key needs the user.
final class SystemKeyStore extends DeviceKeyStore {
  /// `CurrentUser\<store>` on Windows.
  const SystemKeyStore.windows({this.store = 'My'})
      : source = DeviceKeySource.windows;

  /// The user's keychains on macOS. [keychainPath] is for test builds.
  const SystemKeyStore.macos({String keychainPath = ''})
      : store = keychainPath,
        source = DeviceKeySource.macos;

  /// Token and managed identities on iOS.
  const SystemKeyStore.ios()
      : store = '',
        source = DeviceKeySource.ios;

  @override
  final DeviceKeySource source;

  final String store;

  bool get _windows => source == DeviceKeySource.windows;

  ScommSmime get _e => ScommSmime.instance;

  @override
  bool get available => _safe(
        () => _windows ? _e.supportsWindowsStore : _e.supportsMacKeychain,
      );

  @override
  Future<List<DeviceCertificate>> list() async => [
        for (final j in _engine(
          () => _windows
              ? _e.windowsStoreList(store: store)
              : _e.keychainList(keychainPath: store),
        ))
          if (DeviceCertificate.fromJson(j, source: source, store: store)
              case final c?)
            c,
      ];

  @override
  bool changed() => _safe(
        () => _windows
            ? _e.windowsStoreChanged(store: store)
            : _e.keychainChanged(keychainPath: store),
      );

  /// Recipient certificates for [email] from the OS stores, without keys
  /// (Windows: `AddressBook` and `My`). Expired ones are included. Being in
  /// a store makes none trusted: check each before use (R8). Empty where
  /// the platform is not supported yet.
  Future<List<DeviceCertificate>> publicCertificates(String email) async {
    if (!_windows || !_safe(() => _e.supportsDeviceKeysV2)) return const [];
    return [
      for (final j in _engine(() => _e.osPublicCertificates(email)))
        if (DeviceCertificate.fromJson(
          j,
          source: source,
          store: j['storage'] as String? ?? '',
          hasPrivateKey: false,
        )
            case final c?)
          c,
    ];
  }

  @override
  Future<DeviceSignature> sign(
    DeviceCertificate certificate,
    List<int> data, {
    bool interactive = false,
    DeviceCertificate? encryptionCertificate,
    String? chainPem,
  }) async {
    _check(certificate);
    final r = _engine(
      () => _windows
          ? _e.windowsStoreSign(
              data: data,
              certSha256: certificate.sha256,
              encryptionCertSha256: encryptionCertificate?.sha256,
              chainPem: chainPem,
              interactive: interactive,
              store: certificate.store,
            )
          : _e.keychainSign(
              data: data,
              certSha256: certificate.sha256,
              encryptionCertSha256: encryptionCertificate?.sha256,
              chainPem: chainPem,
              interactive: interactive,
              keychainPath: certificate.store,
            ),
    );
    return DeviceSignature(cmsDer: r.signature, micalg: r.micalg);
  }

  @override
  Future<DeviceDecryption> decrypt(
    List<int> message,
    List<DeviceCertificate> candidates, {
    bool interactive = false,
  }) async {
    candidates.forEach(_check);
    if (candidates.isEmpty) {
      throw const DeviceKeyException(DeviceKeyErrorKind.wrongKey);
    }
    final r = _engine(
      () => _windows
          ? _e.windowsStoreDecrypt(
              message: message,
              candidates: [for (final c in candidates) c.sha256],
              interactive: interactive,
              store: store,
            )
          : _e.keychainDecrypt(
              message: message,
              candidates: [for (final c in candidates) c.sha256],
              interactive: interactive,
              keychainPath: store,
            ),
    );
    return DeviceDecryption(
      plaintext: r.plaintext,
      format: r.format,
      certificate: candidates[r.candidate],
    );
  }
}

/// The PIN for one PKCS #11 operation or login: entered bytes (wiped by the
/// store after use) or the reader's PIN pad.
final class Pkcs11Pin {
  Pkcs11Pin.entered(Uint8List this.bytes);
  const Pkcs11Pin.pinPad() : bytes = null;

  final Uint8List? bytes;

  void _wipe() => bytes?.fillRange(0, bytes!.length, 0);
}

/// Why a PKCS #11 login did not succeed.
enum Pkcs11LoginFailure { pinIncorrect, pinLocked }

/// A login attempt's result, with the token's attempt counters.
final class Pkcs11LoginResult {
  const Pkcs11LoginResult({
    required this.loggedIn,
    this.failure,
    this.countLow = false,
    this.finalTry = false,
  });

  final bool loggedIn;
  final Pkcs11LoginFailure? failure;

  /// The token says few attempts are left.
  final bool countLow;

  /// One attempt is left before the PIN locks.
  final bool finalTry;
}

/// What the application is asked for when a PKCS #11 key needs a PIN.
enum Pkcs11PinPrompt {
  /// First ask.
  enter,

  /// The last PIN was wrong.
  wrong,

  /// Wrong, and few attempts are left.
  countLow,

  /// Wrong, and one attempt is left before the PIN locks.
  finalTry,
}

/// PKCS #11 tokens on Linux: p11-kit's modules and the user's NSS database.
/// The application asks for PINs; the store never keeps one. A key that
/// asks for its PIN on every use ([DeviceCertificate.pinEachUse]) takes it
/// with each operation.
final class Pkcs11KeyStore extends DeviceKeyStore {
  /// [store] other than empty is for test builds only (`module:<path>`,
  /// `nssdb:<dir>`); release libraries refuse it.
  const Pkcs11KeyStore({this.store = ''});

  final String store;

  @override
  DeviceKeySource get source => DeviceKeySource.pkcs11;

  ScommSmime get _e => ScommSmime.instance;

  @override
  bool get available => _safe(() => _e.supportsPkcs11);

  @override
  Future<List<DeviceCertificate>> list() async => [
        for (final j in _engine(() => _e.pkcs11List(store: store)))
          if (DeviceCertificate.fromJson(j, source: source, store: store)
              case final c?)
            c,
      ];

  @override
  bool changed() => _safe(() => _e.pkcs11Changed(store: store));

  /// Logs in to the token holding [certificate] with [pin]. The PIN bytes
  /// are wiped before this returns.
  Pkcs11LoginResult login(DeviceCertificate certificate, Pkcs11Pin pin) {
    _check(certificate);
    try {
      final r = _engine(
        () => _e.pkcs11Login(
          certSha256: certificate.sha256,
          pin: pin.bytes,
          store: store,
        ),
      );
      return Pkcs11LoginResult(
        loggedIn: r['logged_in'] == true,
        failure: switch (r['reason']) {
          'pin_incorrect' => Pkcs11LoginFailure.pinIncorrect,
          'pin_locked' => Pkcs11LoginFailure.pinLocked,
          _ => null,
        },
        countLow: r['count_low'] == true,
        finalTry: r['final_try'] == true,
      );
    } finally {
      pin._wipe();
    }
  }

  /// "Lock card": logs out of the token holding [certificate].
  void logout(DeviceCertificate certificate) {
    _check(certificate);
    _engine(
        () => _e.pkcs11Logout(certSha256: certificate.sha256, store: store));
  }

  /// As [DeviceKeyStore.sign]; [pin] is this signature's PIN for a key that
  /// asks on every use, wiped after the call.
  @override
  Future<DeviceSignature> sign(
    DeviceCertificate certificate,
    List<int> data, {
    bool interactive = false,
    DeviceCertificate? encryptionCertificate,
    String? chainPem,
    Pkcs11Pin? pin,
  }) async {
    _check(certificate);
    try {
      final r = _engine(
        () => pin == null
            ? _e.pkcs11Sign(
                data: data,
                certSha256: certificate.sha256,
                encryptionCertSha256: encryptionCertificate?.sha256,
                chainPem: chainPem,
                interactive: interactive,
                store: store,
              )
            : _e.pkcs11SignWithPin(
                data: data,
                certSha256: certificate.sha256,
                pin: pin.bytes,
                pinPad: pin.bytes == null,
                encryptionCertSha256: encryptionCertificate?.sha256,
                chainPem: chainPem,
                interactive: interactive,
                store: store,
              ),
      );
      return DeviceSignature(cmsDer: r.signature, micalg: r.micalg);
    } finally {
      pin?._wipe();
    }
  }

  /// As [DeviceKeyStore.decrypt]; with [pin], [candidates] must be one.
  @override
  Future<DeviceDecryption> decrypt(
    List<int> message,
    List<DeviceCertificate> candidates, {
    bool interactive = false,
    Pkcs11Pin? pin,
  }) async {
    candidates.forEach(_check);
    if (candidates.isEmpty) {
      throw const DeviceKeyException(DeviceKeyErrorKind.wrongKey);
    }
    try {
      final shas = [for (final c in candidates) c.sha256];
      final r = _engine(
        () => pin == null
            ? _e.pkcs11Decrypt(
                message: message,
                candidates: shas,
                interactive: interactive,
                store: store,
              )
            : _e.pkcs11DecryptWithPin(
                message: message,
                candidates: shas,
                pin: pin.bytes,
                pinPad: pin.bytes == null,
                interactive: interactive,
                store: store,
              ),
      );
      return DeviceDecryption(
        plaintext: r.plaintext,
        format: r.format,
        certificate: candidates[r.candidate],
      );
    } finally {
      pin?._wipe();
    }
  }

  /// Runs [operation]; when the token needs its PIN, asks through [askPin]
  /// and retries ([runWithPkcs11Pin]). Interactive work only.
  Future<T> withPin<T>(
    DeviceCertificate certificate,
    Future<Pkcs11Pin?> Function(Pkcs11PinPrompt prompt) askPin,
    Future<T> Function(Pkcs11Pin? operationPin) operation,
  ) =>
      runWithPkcs11Pin(
        pinEachUse: certificate.pinEachUse,
        askPin: askPin,
        login: (pin) => login(certificate, pin),
        operation: operation,
      );
}

/// Runs [operation]; when it fails with
/// [DeviceKeyErrorKind.authorizationRequired], asks for the PIN and retries.
/// A key that asks on every use ([pinEachUse]) gets the PIN with the
/// operation; otherwise [login] is tried until the token accepts a PIN, the
/// user cancels ([askPin] returns null: [DeviceKeyErrorKind.cancelled]) or
/// the PIN locks ([DeviceKeyErrorKind.accessDenied]).
Future<T> runWithPkcs11Pin<T>({
  required bool pinEachUse,
  required Future<Pkcs11Pin?> Function(Pkcs11PinPrompt prompt) askPin,
  required Pkcs11LoginResult Function(Pkcs11Pin pin) login,
  required Future<T> Function(Pkcs11Pin? operationPin) operation,
}) async {
  try {
    return await operation(null);
  } on DeviceKeyException catch (e) {
    if (e.kind != DeviceKeyErrorKind.authorizationRequired) rethrow;
  }
  if (pinEachUse) {
    final pin = await askPin(Pkcs11PinPrompt.enter);
    if (pin == null) {
      throw const DeviceKeyException(DeviceKeyErrorKind.cancelled);
    }
    return operation(pin);
  }
  var prompt = Pkcs11PinPrompt.enter;
  while (true) {
    final pin = await askPin(prompt);
    if (pin == null) {
      throw const DeviceKeyException(DeviceKeyErrorKind.cancelled);
    }
    final r = login(pin);
    if (r.loggedIn) return operation(null);
    if (r.failure == Pkcs11LoginFailure.pinLocked) {
      throw const DeviceKeyException(
        DeviceKeyErrorKind.accessDenied,
        detail: 'pin locked',
      );
    }
    prompt = r.finalTry
        ? Pkcs11PinPrompt.finalTry
        : r.countLow
            ? Pkcs11PinPrompt.countLow
            : Pkcs11PinPrompt.wrong;
  }
}

/// One private-key operation the engine needs from an external key.
final class ExternalKeyRequest {
  const ExternalKeyRequest(this.op, this.input);

  /// `sign-rsa-pkcs1` (a DigestInfo; raw RSA signature), `sign-ecdsa` (a
  /// digest; DER signature), `decrypt-rsa-pkcs1`, `decrypt-rsa-oaep-sha256`
  /// (the plaintext, or empty when the key reports bad padding), `ecdh` (the
  /// peer's uncompressed point; the shared secret Z).
  final String op;
  final Uint8List input;
}

/// The keys an [ExternalKeyStore] reaches: certificates and the key
/// operations, performed by something outside the engine (the Android
/// KeyChain plugin).
abstract interface class ExternalKeySource {
  /// The storage name descriptors carry (for example `Android`).
  String get storage;

  /// The leaf certificates (DER) whose keys can be used now.
  Future<List<Uint8List>> certificates();

  /// Performs [requests] with the key of the certificate [certDer]; one
  /// output per request, in order. Throws [DeviceKeyException] when the key
  /// is gone or refuses.
  Future<List<Uint8List>> perform(
    Uint8List certDer,
    List<ExternalKeyRequest> requests,
  );

  /// Whether the certificates may have changed since the last call.
  bool changed();
}

const _extOps = {
  'sign-rsa-pkcs1': 1,
  'sign-ecdsa': 2,
  'decrypt-rsa-pkcs1': 3,
  'decrypt-rsa-oaep-sha256': 4,
  'ecdh': 5,
};

/// The binary answer records of S/MIME ABI 23: op, input length, input,
/// output length, output (lengths u32 big-endian).
Uint8List encodeExternalAnswers(
  List<({ExternalKeyRequest request, Uint8List output})> answers,
) {
  final b = BytesBuilder(copy: false);
  final len = ByteData(4);
  for (final a in answers) {
    final op = _extOps[a.request.op];
    if (op == null) {
      throw ArgumentError.value(a.request.op, 'op', 'unknown operation');
    }
    b.addByte(op);
    len.setUint32(0, a.request.input.length);
    b.add(Uint8List.fromList(len.buffer.asUint8List()));
    b.add(a.request.input);
    len.setUint32(0, a.output.length);
    b.add(Uint8List.fromList(len.buffer.asUint8List()));
    b.add(a.output);
  }
  return b.takeBytes();
}

/// Keys used through an [ExternalKeySource], in passes: the engine asks for
/// the private-key operations it needs, the source performs them, and the
/// engine runs again with the answers (S/MIME ABI 23).
final class ExternalKeyStore extends DeviceKeyStore {
  ExternalKeyStore(this._keys, {DateTime Function() now = DateTime.now})
      : _now = now;

  final ExternalKeySource _keys;
  final DateTime Function() _now;

  static const _maxPasses = 3;

  @override
  DeviceKeySource get source => DeviceKeySource.external;

  ScommSmime get _e => ScommSmime.instance;

  @override
  bool get available => _safe(() => _e.supportsDeviceKeysV2);

  @override
  bool changed() => _keys.changed();

  @override
  Future<List<DeviceCertificate>> list() async {
    final out = <DeviceCertificate>[];
    for (final der in await _keys.certificates()) {
      final j = _engine(
        () => _e.extkeyDescribe(certDer: der, storage: _keys.storage),
      );
      final c = j == null
          ? null
          : DeviceCertificate.fromJson(j, source: source, store: _keys.storage);
      if (c != null) out.add(c);
    }
    return out;
  }

  @override
  Future<DeviceSignature> sign(
    DeviceCertificate certificate,
    List<int> data, {
    bool interactive = false,
    DeviceCertificate? encryptionCertificate,
    String? chainPem,
  }) async {
    _check(certificate);
    // One signing time for every pass, so each pass signs the same bytes.
    final time = _now().toUtc().millisecondsSinceEpoch ~/ 1000;
    final r = await _passes(
      certificate,
      (answers) => (
        json: _e.extkeySignBinary(
          certDer: certificate.certificateDer,
          data: data,
          signingTime: time,
          answers: answers,
        ),
        plaintext: null,
      ),
    );
    return DeviceSignature(
      cmsDer: base64.decode(r.json['signature']! as String),
      micalg: r.json['micalg']! as String,
    );
  }

  @override
  Future<DeviceDecryption> decrypt(
    List<int> message,
    List<DeviceCertificate> candidates, {
    bool interactive = false,
  }) async {
    candidates.forEach(_check);
    DeviceKeyException? first;
    for (final c in candidates) {
      try {
        final r = await _passes(
          c,
          (answers) => _e.extkeyDecryptBinary(
            certDer: c.certificateDer,
            message: message,
            answers: answers,
          ),
        );
        return DeviceDecryption(
          plaintext: r.plaintext!,
          format: r.json['format']! as String,
          certificate: c,
        );
      } on DeviceKeyException catch (e) {
        // The user or the key's state stops here; a wrong key moves on.
        if (e.kind == DeviceKeyErrorKind.cancelled ||
            e.kind == DeviceKeyErrorKind.authorizationRequired) {
          rethrow;
        }
        if (e.kind != DeviceKeyErrorKind.wrongKey) first ??= e;
      }
    }
    throw first ?? const DeviceKeyException(DeviceKeyErrorKind.wrongKey);
  }

  Future<({Map<String, Object?> json, Uint8List? plaintext})> _passes(
    DeviceCertificate certificate,
    ({Map<String, Object?> json, Uint8List? plaintext}) Function(
      Uint8List answers,
    ) pass,
  ) async {
    final answers = <({ExternalKeyRequest request, Uint8List output})>[];
    try {
      for (var n = 0; n < _maxPasses; n++) {
        final encoded = encodeExternalAnswers(answers);
        final r = _engine(() => pass(encoded));
        if (r.json['done'] == true) return r;
        final requests = [
          for (final q in (r.json['requests'] as List? ?? const []).cast<Map>())
            ExternalKeyRequest(
              q['op'] as String,
              base64.decode(q['input'] as String),
            ),
        ];
        if (requests.isEmpty) break;
        final outputs =
            await _keys.perform(certificate.certificateDer, requests);
        if (outputs.length != requests.length) {
          throw const DeviceKeyException(
            DeviceKeyErrorKind.failed,
            detail: 'external key answers',
          );
        }
        for (var i = 0; i < requests.length; i++) {
          answers.add((request: requests[i], output: outputs[i]));
        }
      }
    } finally {
      // Content keys and shared secrets do not outlive the operation.
      for (final a in answers) {
        a.output.fillRange(0, a.output.length, 0);
      }
    }
    throw const DeviceKeyException(
      DeviceKeyErrorKind.failed,
      detail: 'external key passes',
    );
  }
}
