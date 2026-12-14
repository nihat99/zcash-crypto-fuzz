//! Hand-picked edge-case encodings: around each field modulus, sign-bit variants,
//! identity and small-order points. Used by the tests, the fuzz seed corpora and the
//! test-vector generator.

use ark_ff::PrimeField;
use group::GroupEncoding;
use num_bigint::BigUint;

fn le32(n: &BigUint) -> Option<[u8; 32]> {
    let b = n.to_bytes_le();
    if b.len() > 32 {
        return None;
    }
    let mut o = [0u8; 32];
    o[..b.len()].copy_from_slice(&b);
    Some(o)
}

fn with_sign(mut b: [u8; 32], sign: bool) -> [u8; 32] {
    if sign {
        b[31] |= 0x80;
    } else {
        b[31] &= 0x7f;
    }
    b
}

/// Encodings around the modulus of `F` and other boundary values, each with both
/// sign bits.
pub fn boundary<F: PrimeField>() -> Vec<(String, [u8; 32])> {
    let m: BigUint = F::MODULUS.into();
    let one = BigUint::from(1u8);
    let mut base: Vec<(String, BigUint)> = vec![
        ("zero".into(), BigUint::from(0u8)),
        ("one".into(), one.clone()),
        ("two".into(), BigUint::from(2u8)),
        ("modulus_minus_1".into(), &m - &one),
        ("modulus".into(), m.clone()),
        ("modulus_plus_1".into(), &m + &one),
        ("two_times_modulus_minus_1".into(), &m + &m - &one),
        ("all_ones_255_bits".into(), (&one << 255u32) - &one),
    ];
    base.push(("modulus_minus_1_half".into(), (&m - &one) >> 1u32));
    let mut out = Vec::new();
    for (name, n) in base {
        if let Some(b) = le32(&n) {
            if b[31] & 0x80 != 0 {
                continue;
            }
            out.push((format!("x={name},sign=0"), with_sign(b, false)));
            out.push((format!("x={name},sign=1"), with_sign(b, true)));
        }
    }
    out
}

/// Pallas and Vesta: boundary values plus the canonical encodings of small multiples
/// of the generator.
pub fn pallas() -> Vec<(String, [u8; 32])> {
    use pasta_curves::group::Group;
    let mut v = boundary::<ark_pallas::Fq>();
    let g = pasta_curves::pallas::Point::generator();
    let mut p = g;
    for k in 1..=4 {
        v.push((format!("generator_times_{k}"), p.to_bytes()));
        let mut neg = p.to_bytes();
        neg[31] ^= 0x80;
        v.push((format!("generator_times_{k}_sign_flipped"), neg));
        p += g;
    }
    v
}

pub fn vesta() -> Vec<(String, [u8; 32])> {
    use pasta_curves::group::Group;
    let mut v = boundary::<ark_vesta::Fq>();
    let g = pasta_curves::vesta::Point::generator();
    let mut p = g;
    for k in 1..=4 {
        v.push((format!("generator_times_{k}"), p.to_bytes()));
        p += g;
    }
    v
}

/// Jubjub: boundary values, the 8 small-order points and their sign-flipped forms
/// (including the two ZIP 216 encodings), and a few generator multiples.
pub fn jubjub() -> Vec<(String, [u8; 32])> {
    let mut v = boundary::<ark_ed_on_bls12_381::Fq>();
    for (k, t) in crate::redsig::jubjub_torsion().iter().enumerate() {
        let b = t.to_bytes();
        v.push((format!("torsion_{k}"), b));
        let mut f = b;
        f[31] ^= 0x80;
        v.push((format!("torsion_{k}_sign_flipped"), f));
    }
    let g = jubjub::ExtendedPoint::from(<jubjub::SubgroupPoint as group::Group>::generator());
    v.push(("subgroup_generator".into(), g.to_bytes()));
    v
}
