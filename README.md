# zcash-crypto-fuzz

Differential fuzzing harnesses and edge-case test vectors for the cryptographic
primitives used by Zcash (Sapling and Orchard).

Zebra's node surface (P2P, blocks, transactions, RPC) is fuzzed continuously in
OSS-Fuzz since 2026. The libraries underneath it — `pasta_curves`, `jubjub`, `reddsa`,
`orchard`, `sapling-crypto`, `halo2` — have property tests and fixed test vectors, but
no fuzz targets. This project fills that gap, starting with the encodings and
signature checks that consensus depends on.

## Status: prototype (December 2026)

| Target | Property checked | Oracle |
|---|---|---|
| `point_decode` | Pallas, Vesta and Jubjub point decoding accept exactly the same encodings as the protocol spec, return the same coordinates, and only accept canonical encodings. Jubjub is checked both with ZIP 216 and in the pre-ZIP 216 compatibility mode. | Independent decoders written from the Zcash Protocol Specification on arkworks field arithmetic (`src/spec.rs`) |
| `field_decode` | `from_repr` / `from_bytes` of the Pallas/Vesta and Jubjub/BLS12-381 scalar fields reject exactly the values >= modulus | Big-integer comparison with the modulus |
| `redsig_batch` | RedJubjub and RedPallas batch verification returns the same result as verifying each signature alone, for valid, bit-flipped, raw-random, non-canonical-S and (Sapling) small-order-component signatures | `reddsa` single verification, plus a spec signer (`src/redsig.rs`) that builds signatures with torsion components |

First local run (8 minutes per target, 4 cores, no disagreements):

| Target | Executions | Coverage (edges) |
|---|---|---|
| `point_decode` | 0.86 M | 753 |
| `field_decode` | 21.9 M | 411 |
| `redsig_batch` | 0.16 M | 1412 |

Test vectors in `vectors/`:

- `point_decoding.json` — 77 encodings for Pallas, Vesta and Jubjub: around each
  modulus, both sign bits, generator multiples, all 8 Jubjub small-order points and
  their sign-flipped forms. Each has `valid`, `reason` (`non_canonical_coordinate`,
  `not_on_curve`, `non_canonical_sign`), coordinates, and for Jubjub
  `valid_pre_zip216` and `small_order`.
- `redsig_edge.json` — 36 RedJubjub/RedPallas signatures with non-canonical S or
  small-order components in R or the verification key, with the single-verification
  result. Batch verification agrees on every one.

Every vector is checked against both the implementation and the oracle before it is
written.

## Running

Stable Rust, no fuzzer:

```sh
cargo test --release              # edge cases + randomized runs
ZF_ITERS=200000 cargo test --release
cargo run --release --bin gen_vectors -- vectors
```

Coverage-guided fuzzing (nightly + cargo-fuzz):

```sh
cd fuzz
cargo +nightly fuzz run point_decode seeds/point_decode
cargo +nightly fuzz run field_decode seeds/field_decode
cargo +nightly fuzz run redsig_batch
```

## Layout

```
src/spec.rs      spec-derived decoders (arkworks), the independent oracle
src/checks.rs    point and field decoding checks
src/redsig.rs    batch-vs-single signature check and spec signer
src/edge.rs      hand-picked edge cases
src/bin/gen_vectors.rs
tests/smoke.rs   randomized runs on stable Rust
fuzz/            cargo-fuzz targets and seed corpora
vectors/         generated JSON test vectors
```

## Roadmap

1. Sinsemilla, Poseidon, `group_hash` / map-to-curve, note commitments and ZIP 32 key
   derivation, differentially against the Python reference in `zcash-test-vectors`.
2. Note encryption: `try_note_decryption` and compact decryption on arbitrary
   ciphertexts (no panics, compact and full agree).
3. halo2 verifier on mutated proofs (reject, no panic, bounded time).
4. ZIP 248 v7 transactions and post-quantum transparent signatures, once their code is
   public.
5. Upstream: negative vectors as a PR to `zcash/zcash-test-vectors`, fuzz targets
   offered to `librustzcash` / `orchard` and to OSS-Fuzz.

## Security

All testing runs locally against published crate versions. Any finding that could
affect consensus or funds is reported privately through the affected project's
`SECURITY.md` and is not published until fixed.

## License

MIT. See `LICENSE`.
