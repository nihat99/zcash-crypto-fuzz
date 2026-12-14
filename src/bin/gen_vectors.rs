//! Writes edge-case test vectors to `vectors/`. Every vector is checked against both
//! the implementation and the spec oracle first; the run aborts on any disagreement.
//!
//! Usage: cargo run --release --bin gen_vectors -- <output dir>

use serde::Serialize;
use zcash_crypto_fuzz::spec::{self, Decoded};
use zcash_crypto_fuzz::{checks, edge, redsig};

#[derive(Serialize)]
struct PointVector {
    curve: &'static str,
    name: String,
    encoding: String,
    valid: bool,
    /// Jubjub only: validity before ZIP 216 (Sapling before NU5).
    #[serde(skip_serializing_if = "Option::is_none")]
    valid_pre_zip216: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<spec::Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<bool>,
    /// Affine coordinates (x,y for Pallas/Vesta; u,v for Jubjub), little-endian hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    coordinates: Option<[String; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    small_order: Option<bool>,
}

fn vec_from(curve: &'static str, name: String, b: &[u8; 32], d: Decoded) -> PointVector {
    let (valid, reason, identity, coordinates) = match d {
        Decoded::Identity => (true, None, Some(true), None),
        Decoded::Point { x, y } => (true, None, None, Some([hex::encode(x), hex::encode(y)])),
        Decoded::Invalid(r) => (false, Some(r), None, None),
    };
    PointVector {
        curve,
        name,
        encoding: hex::encode(b),
        valid,
        valid_pre_zip216: None,
        reason,
        identity,
        coordinates,
        small_order: None,
    }
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| "vectors".into());
    std::fs::create_dir_all(&out).unwrap();

    let mut pts = Vec::new();
    for (name, b) in edge::pallas() {
        checks::check_pallas_decode(&b).expect("pallas disagreement");
        let d = spec::decode_short_weierstrass::<ark_pallas::Fq>(&b, ark_pallas::Fq::from(5u64));
        pts.push(vec_from("pallas", name, &b, d));
    }
    for (name, b) in edge::vesta() {
        checks::check_vesta_decode(&b).expect("vesta disagreement");
        let d = spec::decode_short_weierstrass::<ark_vesta::Fq>(&b, ark_vesta::Fq::from(5u64));
        pts.push(vec_from("vesta", name, &b, d));
    }
    for (name, b) in edge::jubjub() {
        checks::check_jubjub_decode(&b).expect("jubjub disagreement");
        let mut v = vec_from("jubjub", name, &b, spec::decode_jubjub(&b, true));
        v.valid_pre_zip216 = Some(!matches!(
            spec::decode_jubjub(&b, false),
            Decoded::Invalid(_)
        ));
        let p: Option<jubjub::AffinePoint> =
            jubjub::AffinePoint::from_bytes_pre_zip216_compatibility(b).into();
        v.small_order = p.map(|p| bool::from(jubjub::ExtendedPoint::from(p).is_small_order()));
        pts.push(v);
    }
    let n_pts = pts.len();
    std::fs::write(
        format!("{out}/point_decoding.json"),
        serde_json::to_string_pretty(&pts).unwrap() + "\n",
    )
    .unwrap();

    // RedJubjub with small-order components, and non-canonical S, for all four types.
    let mut sigs = Vec::new();
    let kinds = [
        redsig::Kind::SaplingSpendAuth,
        redsig::Kind::SaplingBinding,
        redsig::Kind::OrchardSpendAuth,
        redsig::Kind::OrchardBinding,
    ];
    for (ki, kind) in kinds.iter().enumerate() {
        let mut muts = vec![redsig::Mutation::None, redsig::Mutation::SNonCanonical];
        if ki < 2 {
            for k in 1..8 {
                muts.push(redsig::Mutation::TorsionVk(k));
                muts.push(redsig::Mutation::TorsionR(k));
            }
        }
        for (mi, m) in muts.into_iter().enumerate() {
            let input = redsig::BatchInput {
                rng_seed: [7; 32],
                items: vec![redsig::ItemSpec {
                    kind: *kind,
                    seed: [(ki * 16 + mi) as u8; 32],
                    msg: b"zcash-crypto-fuzz test vector".to_vec(),
                    mutation: m,
                }],
            };
            sigs.extend(redsig::check_batch(&input).expect("batch disagreement"));
        }
    }
    let n_sigs = sigs.len();
    std::fs::write(
        format!("{out}/redsig_edge.json"),
        serde_json::to_string_pretty(&sigs).unwrap() + "\n",
    )
    .unwrap();
    eprintln!("wrote {n_pts} point vectors and {n_sigs} signature vectors to {out}/");
}
