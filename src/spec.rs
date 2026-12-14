//! Spec-derived reference decoders, written from the Zcash Protocol Specification
//! (§5.4.9.6 Jubjub, §5.4.9.7 Pallas/Vesta) and ZIP 216, on top of arkworks field
//! arithmetic. They share no code with `pasta_curves` or `jubjub`, so they serve as an
//! independent oracle for differential testing.

use ark_ff::{BigInteger, Field, PrimeField, Zero};
use num_bigint::BigUint;

/// Why an encoding was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The coordinate (with the sign bit masked off) is not less than the field modulus.
    NonCanonicalCoordinate,
    /// No point on the curve has this coordinate.
    NotOnCurve,
    /// The other coordinate is zero but the sign bit is set (ZIP 216).
    NonCanonicalSign,
}

/// Result of decoding a 32-byte point encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded {
    /// The identity of a short Weierstrass curve (all-zero encoding).
    Identity,
    /// An affine point, coordinates as canonical little-endian bytes.
    Point { x: [u8; 32], y: [u8; 32] },
    /// The encoding is rejected.
    Invalid(Reason),
}

/// Parses a little-endian field element, rejecting values >= the modulus.
pub fn fe_from_le_canonical<F: PrimeField>(b: &[u8; 32]) -> Option<F> {
    let n = BigUint::from_bytes_le(b);
    let m: BigUint = F::MODULUS.into();
    if n >= m {
        return None;
    }
    Some(F::from_le_bytes_mod_order(b))
}

pub fn fe_to_le<F: PrimeField>(f: &F) -> [u8; 32] {
    let v = f.into_bigint().to_bytes_le();
    let mut out = [0u8; 32];
    out[..v.len()].copy_from_slice(&v);
    out
}

fn is_odd<F: PrimeField>(f: &F) -> bool {
    f.into_bigint().is_odd()
}

/// `abst_P` for the curves y^2 = x^3 + b (Pallas and Vesta, b = 5).
///
/// Encoding: x as 255-bit little-endian, bit 255 = parity of y. The all-zero string
/// encodes the identity.
pub fn decode_short_weierstrass<F: PrimeField>(bytes: &[u8; 32], b: F) -> Decoded {
    let sign = bytes[31] >> 7 == 1;
    let mut t = *bytes;
    t[31] &= 0x7f;
    let x = match fe_from_le_canonical::<F>(&t) {
        Some(x) => x,
        None => return Decoded::Invalid(Reason::NonCanonicalCoordinate),
    };
    if x.is_zero() && !sign {
        return Decoded::Identity;
    }
    let rhs = x * x * x + b;
    let y = match rhs.sqrt() {
        Some(y) => y,
        None => return Decoded::Invalid(Reason::NotOnCurve),
    };
    if y.is_zero() && sign {
        // Unreachable on prime-order curves (no 2-torsion), kept for completeness.
        return Decoded::Invalid(Reason::NonCanonicalSign);
    }
    let y = if is_odd(&y) == sign { y } else { -y };
    Decoded::Point {
        x: fe_to_le(&x),
        y: fe_to_le(&y),
    }
}

/// `abst_J` for Jubjub: -u^2 + v^2 = 1 + d*u^2*v^2 with d = -(10240/10241).
///
/// Encoding: v as 255-bit little-endian, bit 255 = parity of u. With `zip216` set,
/// the encodings with u = 0 and the sign bit set are rejected (ZIP 216); without it,
/// they are accepted as (0, v), reproducing the pre-NU5 behaviour.
///
/// Returns `Point { x: u, y: v }`.
pub fn decode_jubjub(bytes: &[u8; 32], zip216: bool) -> Decoded {
    use ark_ed_on_bls12_381::Fq;
    let sign = bytes[31] >> 7 == 1;
    let mut t = *bytes;
    t[31] &= 0x7f;
    let v = match fe_from_le_canonical::<Fq>(&t) {
        Some(v) => v,
        None => return Decoded::Invalid(Reason::NonCanonicalCoordinate),
    };
    let d = -(Fq::from(10240u64) / Fq::from(10241u64));
    let v2 = v.square();
    let den = Fq::ONE + d * v2; // never zero: -1/d is a non-square
    let u2 = (v2 - Fq::ONE) * den.inverse().expect("1 + d v^2 != 0");
    let u = match u2.sqrt() {
        Some(u) => u,
        None => return Decoded::Invalid(Reason::NotOnCurve),
    };
    if u.is_zero() && sign {
        if zip216 {
            return Decoded::Invalid(Reason::NonCanonicalSign);
        }
        return Decoded::Point {
            x: fe_to_le(&u),
            y: fe_to_le(&v),
        };
    }
    let u = if is_odd(&u) == sign { u } else { -u };
    Decoded::Point {
        x: fe_to_le(&u),
        y: fe_to_le(&v),
    }
}
