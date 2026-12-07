# Key directory encoder fixtures

`server-encoder-v6.bin` and `server-encoder-v4.bin` are OpenPGP challenge
messages written by the key directory's encoder, so
`frozen_server_encoder_messages_decrypt_in_sequoia` runs without a pubkey
checkout or `node`.

| File | Recipient (public key) | Decrypt with | SHA-256 |
|---|---|---|---|
| `server-encoder-v6.bin` | `A-1-2.asc` | `A-1-1.asc` | `521552c2dae5a05e2fa4f741fb35b4f6967ba0393b99beaee6ae7bd8de44863a` |
| `server-encoder-v4.bin` | `A-2-2.asc` | `A-2-1.asc` | `94c5b0cfec3e29c6bfae13e9667d9390dd4b06f0f718fe6b4062dc3d00a720ed` |

Plaintext of both: the 32 ASCII bytes `0123456789abcdef0123456789abcdef`.

Produced on 2026-12-07 from `scomm-ai/pubkey` commit
`014b1c49104704438f205ffe225b74bd38eec25f` (clean checkout), Node v24.16.0:

```sh
cd <pubkey checkout>
node --import ./scripts/registerTsResolve.js scripts/openpgpChallengeCli.ts \
  <this dir>/A-1-2.asc 3031323334353637383961626364656630313233343536373839616263646566 \
  <this dir>/server-encoder-v6.bin
# same with A-2-2.asc -> server-encoder-v4.bin
```

The live tests `server_encoder_messages_decrypt_in_sequoia` and
`server_verifier_accepts_sign_pop` still exist. They are `#[ignore]`d and run
only on request, with `SCOMM_PUBKEY_DIR` set to a pubkey checkout:

```sh
SCOMM_PUBKEY_DIR=/path/to/pubkey cargo test -p scomm-openpgp-sequoia --test rfc9980_vectors -- --ignored
```
