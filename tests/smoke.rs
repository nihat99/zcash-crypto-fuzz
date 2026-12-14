//! Randomized runs of every check on stable Rust (no fuzzer needed).
//! Iterations: ZF_ITERS env var, default 20_000 for decoders and 200 for batches.

use arbitrary::{Arbitrary, Unstructured};
use rand::{Rng, RngExt};
use zcash_crypto_fuzz::{checks, edge, redsig};

fn iters(default: usize) -> usize {
    std::env::var("ZF_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

#[test]
fn edge_cases_agree() {
    for (name, b) in edge::pallas() {
        checks::check_pallas_decode(&b).unwrap_or_else(|e| panic!("pallas {name}: {e}"));
        checks::check_field_decode(&b).unwrap_or_else(|e| panic!("field {name}: {e}"));
    }
    for (name, b) in edge::vesta() {
        checks::check_vesta_decode(&b).unwrap_or_else(|e| panic!("vesta {name}: {e}"));
    }
    for (name, b) in edge::jubjub() {
        checks::check_jubjub_decode(&b).unwrap_or_else(|e| panic!("jubjub {name}: {e}"));
        checks::check_field_decode(&b).unwrap_or_else(|e| panic!("field {name}: {e}"));
    }
}

#[test]
fn random_decodes_agree() {
    let mut rng = rand::rng();
    for _ in 0..iters(20_000) {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        // Bias the top byte so values near the moduli (~2^254, 2^255) are common.
        if rng.random_bool(0.5) {
            b[31] = (b[31] & 0x80) | 0x40 | (b[31] & 0x01);
        }
        checks::check_pallas_decode(&b).unwrap();
        checks::check_vesta_decode(&b).unwrap();
        checks::check_jubjub_decode(&b).unwrap();
        checks::check_field_decode(&b).unwrap();
    }
}

#[test]
fn random_batches_agree() {
    let mut rng = rand::rng();
    let mut buf = vec![0u8; 4096];
    for _ in 0..iters(200) {
        rng.fill_bytes(&mut buf);
        let mut u = Unstructured::new(&buf);
        if let Ok(input) = redsig::BatchInput::arbitrary(&mut u) {
            redsig::check_batch(&input).unwrap();
        }
    }
}

#[test]
fn torsion_signatures_agree() {
    // Every torsion point on vk and on R, for both Sapling signature types.
    for k in 0..8u8 {
        for kind in [redsig::Kind::SaplingSpendAuth, redsig::Kind::SaplingBinding] {
            for m in [
                redsig::Mutation::TorsionVk(k),
                redsig::Mutation::TorsionR(k),
            ] {
                let input = redsig::BatchInput {
                    rng_seed: [k; 32],
                    items: vec![
                        redsig::ItemSpec {
                            kind,
                            seed: [1; 32],
                            msg: b"ok".to_vec(),
                            mutation: redsig::Mutation::None,
                        },
                        redsig::ItemSpec {
                            kind,
                            seed: [k + 2; 32],
                            msg: b"torsion".to_vec(),
                            mutation: m.clone(),
                        },
                    ],
                };
                redsig::check_batch(&input).unwrap();
            }
        }
    }
}

#[test]
fn harness_detects_planted_disagreement() {
    // Sanity check of the oracle: the ZIP 216 encoding of (0, 1) with the sign bit set
    // must be accepted by the pre-ZIP 216 parser and rejected under ZIP 216. If the
    // oracle could not tell these apart, the differential check would be blind.
    let mut b = [0u8; 32];
    b[0] = 1;
    b[31] |= 0x80;
    use zcash_crypto_fuzz::spec::{decode_jubjub, Decoded};
    assert!(matches!(decode_jubjub(&b, true), Decoded::Invalid(_)));
    assert!(!matches!(decode_jubjub(&b, false), Decoded::Invalid(_)));
    let pre: Option<jubjub::AffinePoint> =
        jubjub::AffinePoint::from_bytes_pre_zip216_compatibility(b).into();
    let post: Option<jubjub::AffinePoint> = jubjub::AffinePoint::from_bytes(b).into();
    assert!(pre.is_some() && post.is_none());
}
