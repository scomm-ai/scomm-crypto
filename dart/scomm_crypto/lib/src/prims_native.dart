import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'scomm_openpgp.dart';

/// The primitives, looked up on [ScommOpenPgp.instance]'s library.
///
/// Not `@Native`: that sees only Dart native assets and the process-global
/// symbol table, and the library is a Flutter FFI plugin opened with
/// `DynamicLibrary.open`.
///
/// Only fixed-size work is a leaf call. A leaf call holds up the isolate
/// group's GC until it returns, which stops a UI isolate too, even when the
/// call runs on a worker. So nothing slow by design, or that grows with its
/// input, is one.
final class _Prims {
  _Prims(DynamicLibrary lib)
      : free = lib.lookupFunction<Void Function(Pointer<Uint8>, Size),
            void Function(Pointer<Uint8>, int)>('scomm_openpgp_buffer_free'),
        sha256Finalizer =
            NativeFinalizer(lib.lookup('scomm_prims_sha256_free')),
        sha256 = lib.lookupFunction<
            Int32 Function(
                Pointer<Uint8>, Size, Pointer<Pointer<Uint8>>, Pointer<Size>),
            int Function(Pointer<Uint8>, int, Pointer<Pointer<Uint8>>,
                Pointer<Size>)>('scomm_prims_sha256'),
        hmacSha256 = lib.lookupFunction<
            Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size,
                Pointer<Pointer<Uint8>>, Pointer<Size>),
            int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Pointer<Uint8>>,
                Pointer<Size>)>('scomm_prims_hmac_sha256'),
        sha512 = lib.lookupFunction<
            Int32 Function(
                Pointer<Uint8>, Size, Pointer<Pointer<Uint8>>, Pointer<Size>),
            int Function(Pointer<Uint8>, int, Pointer<Pointer<Uint8>>,
                Pointer<Size>)>('scomm_prims_sha512'),
        sha256New = lib.lookupFunction<Pointer<Void> Function(),
            Pointer<Void> Function()>('scomm_prims_sha256_new'),
        sha256Update = lib.lookupFunction<
            Int32 Function(Pointer<Void>, Pointer<Uint8>, Size),
            int Function(Pointer<Void>, Pointer<Uint8>,
                int)>('scomm_prims_sha256_update'),
        sha256Final = lib.lookupFunction<
            Int32 Function(Pointer<Void>, Pointer<Uint8>),
            int Function(Pointer<Void>,
                Pointer<Uint8>)>('scomm_prims_sha256_final', isLeaf: true),
        sha256Free = lib.lookupFunction<Void Function(Pointer<Void>),
            void Function(Pointer<Void>)>('scomm_prims_sha256_free'),
        aesEncrypt = lib.lookupFunction<
            Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Pointer<Uint8>>,
                Pointer<Size>,
                Pointer<Pointer<Uint8>>,
                Pointer<Size>),
            int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Pointer<Uint8>>,
                Pointer<Size>,
                Pointer<Pointer<Uint8>>,
                Pointer<Size>)>('scomm_prims_aes256gcm_encrypt'),
        aesDecrypt = lib.lookupFunction<
            Int32 Function(
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Uint8>,
                Size,
                Pointer<Pointer<Uint8>>,
                Pointer<Size>),
            int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                Pointer<Pointer<Uint8>>,
                Pointer<Size>)>('scomm_prims_aes256gcm_decrypt'),
        argon2id = lib.lookupFunction<
            Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size, Uint32,
                Uint32, Uint32, Size, Pointer<Pointer<Uint8>>, Pointer<Size>),
            int Function(
                Pointer<Uint8>,
                int,
                Pointer<Uint8>,
                int,
                int,
                int,
                int,
                int,
                Pointer<Pointer<Uint8>>,
                Pointer<Size>)>('scomm_prims_argon2id'),
        random = lib.lookupFunction<
            Int32 Function(Size, Pointer<Pointer<Uint8>>, Pointer<Size>),
            int Function(int, Pointer<Pointer<Uint8>>,
                Pointer<Size>)>('scomm_prims_random', isLeaf: true),
        ed25519Public = lib.lookupFunction<
            Int32 Function(
                Pointer<Uint8>, Size, Pointer<Pointer<Uint8>>, Pointer<Size>),
            int Function(Pointer<Uint8>, int, Pointer<Pointer<Uint8>>,
                Pointer<Size>)>('scomm_prims_ed25519_public', isLeaf: true),
        ed25519Verify = lib.lookupFunction<
            Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size,
                Pointer<Uint8>, Size),
            int Function(Pointer<Uint8>, int, Pointer<Uint8>, int,
                Pointer<Uint8>, int)>('scomm_prims_ed25519_verify');

  final void Function(Pointer<Uint8>, int) free;
  final NativeFinalizer sha256Finalizer;
  final int Function(
      Pointer<Uint8>, int, Pointer<Pointer<Uint8>>, Pointer<Size>) sha256;
  final int Function(Pointer<Uint8>, int, Pointer<Uint8>, int,
      Pointer<Pointer<Uint8>>, Pointer<Size>) hmacSha256;
  final int Function(
      Pointer<Uint8>, int, Pointer<Pointer<Uint8>>, Pointer<Size>) sha512;
  final Pointer<Void> Function() sha256New;
  final int Function(Pointer<Void>, Pointer<Uint8>, int) sha256Update;
  final int Function(Pointer<Void>, Pointer<Uint8>) sha256Final;
  final void Function(Pointer<Void>) sha256Free;
  final int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
      Pointer<Pointer<Uint8>>,
      Pointer<Size>) aesEncrypt;
  final int Function(
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Pointer<Uint8>>,
      Pointer<Size>) aesDecrypt;
  final int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, int, int, int,
      int, Pointer<Pointer<Uint8>>, Pointer<Size>) argon2id;
  final int Function(int, Pointer<Pointer<Uint8>>, Pointer<Size>) random;
  final int Function(
          Pointer<Uint8>, int, Pointer<Pointer<Uint8>>, Pointer<Size>)
      ed25519Public;
  final int Function(
          Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int)
      ed25519Verify;
}

final _Prims _prims = _Prims(ScommOpenPgp.instance.library);

/// Streaming SHA-256 on one native OpenSSL context (R11). Feed chunks with
/// [add] and call [close] once; an abandoned stream is freed by a
/// [NativeFinalizer].
final class NativeSha256 implements Finalizable {
  NativeSha256() : _ctx = _open() {
    _prims.sha256Finalizer.attach(this, _ctx, detach: this);
  }

  static Pointer<Void> _open() {
    final ctx = _prims.sha256New();
    if (ctx == nullptr) {
      throw StateError('scomm_prims_sha256_new');
    }
    return ctx;
  }

  final Pointer<Void> _ctx;
  bool _closed = false;

  void add(List<int> chunk) {
    if (_closed) {
      throw StateError('NativeSha256 is closed');
    }
    if (chunk.isEmpty) return;
    using((arena) {
      final input = _bytes(arena, chunk);
      if (_prims.sha256Update(_ctx, input.$1, input.$2) != 0) {
        throw StateError('scomm_prims_sha256_update');
      }
    });
  }

  /// The 32-byte digest. The native context is released here.
  Uint8List close() {
    if (_closed) {
      throw StateError('NativeSha256 is closed');
    }
    _closed = true;
    try {
      return using((arena) {
        final out = arena<Uint8>(32);
        if (_prims.sha256Final(_ctx, out) != 0) {
          throw StateError('scomm_prims_sha256_final');
        }
        return Uint8List.fromList(out.asTypedList(32));
      });
    } finally {
      _prims.sha256Finalizer.detach(this);
      _prims.sha256Free(_ctx);
    }
  }
}

Uint8List nativeSha512(List<int> data) {
  return using((arena) {
    final input = _bytes(arena, data);
    final out = arena<Pointer<Uint8>>();
    final outLen = arena<Size>();
    final rc = _prims.sha512(input.$1, input.$2, out, outLen);
    if (rc != 0) {
      throw StateError('scomm_prims_sha512');
    }
    return _take(out.value, outLen.value);
  });
}

Uint8List nativeSha256(List<int> data) {
  return using((arena) {
    final input = _bytes(arena, data);
    final out = arena<Pointer<Uint8>>();
    final outLen = arena<Size>();
    final rc = _prims.sha256(input.$1, input.$2, out, outLen);
    if (rc != 0) {
      throw StateError('scomm_prims_sha256');
    }
    return _take(out.value, outLen.value);
  });
}

Uint8List nativeHmacSha256(List<int> key, List<int> data) {
  return using((arena) {
    final k = _bytes(arena, key);
    final d = _bytes(arena, data);
    final out = arena<Pointer<Uint8>>();
    final outLen = arena<Size>();
    final rc = _prims.hmacSha256(k.$1, k.$2, d.$1, d.$2, out, outLen);
    if (rc != 0) {
      throw StateError('scomm_prims_hmac_sha256');
    }
    return _take(out.value, outLen.value);
  });
}

Uint8List nativeRandom(int n) {
  return using((arena) {
    final out = arena<Pointer<Uint8>>();
    final outLen = arena<Size>();
    final rc = _prims.random(n, out, outLen);
    if (rc != 0) throw StateError('scomm_prims_random');
    return _take(out.value, outLen.value);
  });
}

({Uint8List ciphertext, Uint8List tag}) nativeAes256GcmEncrypt({
  required List<int> key,
  required List<int> nonce,
  required List<int> plaintext,
  List<int> aad = const [],
}) {
  return using((arena) {
    final k = _bytes(arena, key);
    final n = _bytes(arena, nonce);
    final a = _bytes(arena, aad);
    final p = _bytes(arena, plaintext);
    final ct = arena<Pointer<Uint8>>();
    final ctLen = arena<Size>();
    final tag = arena<Pointer<Uint8>>();
    final tagLen = arena<Size>();
    final rc = _prims.aesEncrypt(
      k.$1,
      k.$2,
      n.$1,
      n.$2,
      a.$1,
      a.$2,
      p.$1,
      p.$2,
      ct,
      ctLen,
      tag,
      tagLen,
    );
    if (rc != 0) throw StateError('scomm_prims_aes256gcm_encrypt');
    return (
      ciphertext: _take(ct.value, ctLen.value),
      tag: _take(tag.value, tagLen.value),
    );
  });
}

Uint8List nativeAes256GcmDecrypt({
  required List<int> key,
  required List<int> nonce,
  required List<int> ciphertext,
  required List<int> tag,
  List<int> aad = const [],
}) {
  return using((arena) {
    final k = _bytes(arena, key);
    final n = _bytes(arena, nonce);
    final a = _bytes(arena, aad);
    final c = _bytes(arena, ciphertext);
    final t = _bytes(arena, tag);
    final out = arena<Pointer<Uint8>>();
    final outLen = arena<Size>();
    final rc = _prims.aesDecrypt(
      k.$1,
      k.$2,
      n.$1,
      n.$2,
      a.$1,
      a.$2,
      c.$1,
      c.$2,
      t.$1,
      t.$2,
      out,
      outLen,
    );
    if (rc != 0) throw StateError('scomm_prims_aes256gcm_decrypt');
    return _take(out.value, outLen.value);
  });
}

Uint8List nativeArgon2id({
  required List<int> password,
  required List<int> salt,
  required int iterations,
  required int lanes,
  required int memKib,
  required int outLen,
}) {
  return using((arena) {
    final p = _bytes(arena, password);
    final s = _bytes(arena, salt);
    final out = arena<Pointer<Uint8>>();
    final got = arena<Size>();
    final rc = _prims.argon2id(
      p.$1,
      p.$2,
      s.$1,
      s.$2,
      iterations,
      lanes,
      memKib,
      outLen,
      out,
      got,
    );
    if (rc != 0) throw StateError('scomm_prims_argon2id');
    return _take(out.value, got.value);
  });
}

Uint8List nativeEd25519Public(List<int> seed) {
  return using((arena) {
    final s = _bytes(arena, seed);
    final out = arena<Pointer<Uint8>>();
    final outLen = arena<Size>();
    final rc = _prims.ed25519Public(s.$1, s.$2, out, outLen);
    if (rc != 0) throw StateError('scomm_prims_ed25519_public');
    return _take(out.value, outLen.value);
  });
}

bool nativeEd25519Verify(
  List<int> publicKey,
  List<int> message,
  List<int> signature,
) {
  return using((arena) {
    final p = _bytes(arena, publicKey);
    final m = _bytes(arena, message);
    final s = _bytes(arena, signature);
    final rc = _prims.ed25519Verify(p.$1, p.$2, m.$1, m.$2, s.$1, s.$2);
    if (rc < 0) throw StateError('scomm_prims_ed25519_verify');
    return rc == 1;
  });
}

(Pointer<Uint8>, int) _bytes(Allocator arena, List<int> bytes) {
  if (bytes.isEmpty) return (nullptr, 0);
  final ptr = arena<Uint8>(bytes.length);
  ptr.asTypedList(bytes.length).setAll(0, bytes);
  return (ptr, bytes.length);
}

Uint8List _take(Pointer<Uint8> ptr, int len) {
  final bytes = Uint8List.fromList(ptr.asTypedList(len));
  _prims.free(ptr, len);
  return bytes;
}
