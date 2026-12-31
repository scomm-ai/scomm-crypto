import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:scomm_crypto/scomm_openpgp.dart';
import 'package:test/test.dart';

String _hex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

Uint8List _bytes(String hex) => Uint8List.fromList([
      for (var i = 0; i < hex.length; i += 2)
        int.parse(hex.substring(i, i + 2), radix: 16),
    ]);

/// Needs the built library (SCOMM_CRYPTO_LIB).
void main() {
  final missing = !Platform.environment.containsKey('SCOMM_CRYPTO_LIB')
      ? 'SCOMM_CRYPTO_LIB is not set'
      : null;

  group('primitives', () {
    const abcSha256 =
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';

    test('SHA-256 and SHA-512 (FIPS 180-4)', () {
      expect(_hex(nativeSha256(utf8.encode('abc'))), abcSha256);
      expect(
        _hex(nativeSha256(const [])),
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      );
      expect(
        _hex(nativeSha512(utf8.encode('abc'))),
        'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a'
        '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
      );
    });

    test('streaming SHA-256 matches, and is closed once', () {
      final hash = NativeSha256()
        ..add(utf8.encode('a'))
        ..add(const [])
        ..add(utf8.encode('bc'));
      expect(_hex(hash.close()), abcSha256);
      expect(hash.close, throwsStateError);
      expect(() => hash.add([1]), throwsStateError);
    });

    test('HMAC-SHA-256 (RFC 4231 case 2)', () {
      expect(
        _hex(nativeHmacSha256(
          utf8.encode('Jefe'),
          utf8.encode('what do ya want for nothing?'),
        )),
        '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
      );
    });

    test('random gives the length asked for, and not the same twice', () {
      expect(nativeRandom(32), hasLength(32));
      expect(nativeRandom(32), isNot(nativeRandom(32)));
    });

    test('AES-256-GCM (NIST case 14) and a changed tag, text or aad', () {
      final key = Uint8List(32);
      final nonce = Uint8List(12);
      final sealed = nativeAes256GcmEncrypt(
        key: key,
        nonce: nonce,
        plaintext: Uint8List(16),
      );
      expect(_hex(sealed.ciphertext), 'cea7403d4d606b6e074ec5d3baf39d18');
      expect(_hex(sealed.tag), 'd0d1c8a799996bf0265b98b5d48ab919');

      Uint8List open({List<int>? text, List<int>? tag, List<int>? aad}) =>
          nativeAes256GcmDecrypt(
            key: key,
            nonce: nonce,
            ciphertext: text ?? sealed.ciphertext,
            tag: tag ?? sealed.tag,
            aad: aad ?? const [],
          );
      Uint8List flipped(Uint8List bytes) =>
          Uint8List.fromList(bytes)..[0] ^= 1;
      expect(open(), Uint8List(16));
      expect(() => open(tag: flipped(sealed.tag)), throwsStateError);
      expect(() => open(text: flipped(sealed.ciphertext)), throwsStateError);
      expect(() => open(aad: [1]), throwsStateError);
    });

    test('Ed25519 (RFC 8032 test 2)', () {
      final public = nativeEd25519Public(_bytes(
        '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
      ));
      expect(
        _hex(public),
        '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
      );
      final signature = _bytes(
        '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da'
        '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
      );
      expect(nativeEd25519Verify(public, [0x72], signature), isTrue);
      expect(nativeEd25519Verify(public, [0x73], signature), isFalse);
    });

    test('Argon2id depends on the password and the salt', () {
      Uint8List derive(String password, int salt) => nativeArgon2id(
            password: utf8.encode(password),
            salt: Uint8List(16)..[0] = salt,
            iterations: 1,
            lanes: 1,
            memKib: 1024,
            outLen: 32,
          );
      expect(derive('a', 0), hasLength(32));
      expect(derive('a', 0), derive('a', 0));
      expect(derive('a', 0), isNot(derive('b', 0)));
      expect(derive('a', 0), isNot(derive('a', 1)));
    });
  }, skip: missing);
}
