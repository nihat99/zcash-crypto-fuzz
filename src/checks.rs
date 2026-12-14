//! Differential checks: implementation under test vs the spec-derived oracle.
//! Each check returns `Err(description)` on any disagreement; fuzz targets panic on it.

use crate::spec::{self, Decoded};
use ff::PrimeField;
use group::GroupEncoding;
use pasta_curves::arithmetic::CurveAffine;
use pasta_curves::{pallas, vesta};

fn decoded_from_pasta<C: CurveAffine>(opt: Option<C>) -> Decoded
where
    C::Base: PrimeField<Repr = [u8; 32]>,
{
    match opt {
        None => Decoded::Invalid(spec::Reason::NotOnCurve), // reason unknown; only validity is compared
        Some(p) if bool::from(p.is_identity()) => Decoded::Identity,
        Some(p) => {
            let c = p.coordinates().unwrap();
            Decoded::Point {
                x: c.x().to_repr(),
                y: c.y().to_repr(),
            }
        }
    }
}

fn same(a: &Decoded, b: &Decoded) -> bool {
    match (a, b) {
        (Decoded::Invalid(_), Decoded::Invalid(_)) => true,
        _ => a == b,
    }
}

macro_rules! sw_check {
    ($fn_name:ident, $affine:ty, $ark_base:ty, $label:expr) => {
        /// Point decoding: implementation vs spec oracle, plus canonical round trip.
        pub fn $fn_name(bytes: &[u8; 32]) -> Result<(), String> {
            let imp: Option<$affine> = <$affine as GroupEncoding>::from_bytes(bytes).into();
            let got = decoded_from_pasta(imp);
            let want = spec::decode_short_weierstrass::<$ark_base>(bytes, <$ark_base>::from(5u64));
            if !same(&got, &want) {
                return Err(format!(
                    "{} decode mismatch for {}: impl={:?} spec={:?}",
                    $label,
                    hex::encode(bytes),
                    got,
                    want
                ));
            }
            if let Some(p) = imp {
                let re = p.to_bytes();
                if re.as_ref() != bytes {
                    return Err(format!(
                        "{} accepted non-canonical encoding {} (re-encodes to {})",
                        $label,
                        hex::encode(bytes),
                        hex::encode(re)
                    ));
                }
            }
            Ok(())
        }
    };
}

sw_check!(
    check_pallas_decode,
    pallas::Affine,
    ark_pallas::Fq,
    "pallas"
);
sw_check!(check_vesta_decode, vesta::Affine, ark_vesta::Fq, "vesta");

/// Jubjub decoding in both modes (ZIP 216 and pre-ZIP 216) vs the spec oracle.
pub fn check_jubjub_decode(bytes: &[u8; 32]) -> Result<(), String> {
    for zip216 in [true, false] {
        let imp: Option<jubjub::AffinePoint> = if zip216 {
            jubjub::AffinePoint::from_bytes(*bytes).into()
        } else {
            jubjub::AffinePoint::from_bytes_pre_zip216_compatibility(*bytes).into()
        };
        let got = match imp {
            None => Decoded::Invalid(spec::Reason::NotOnCurve),
            Some(p) => Decoded::Point {
                x: p.get_u().to_bytes(),
                y: p.get_v().to_bytes(),
            },
        };
        let want = spec::decode_jubjub(bytes, zip216);
        if !same(&got, &want) {
            return Err(format!(
                "jubjub (zip216={}) decode mismatch for {}: impl={:?} spec={:?}",
                zip216,
                hex::encode(bytes),
                got,
                want
            ));
        }
        if zip216 {
            if let Some(p) = imp {
                if &p.to_bytes() != bytes {
                    return Err(format!(
                        "jubjub (zip216) accepted non-canonical encoding {}",
                        hex::encode(bytes)
                    ));
                }
            }
        }
    }
    Ok(())
}

fn field_check<F: PrimeField<Repr = [u8; 32]>, A: ark_ff::PrimeField>(
    label: &str,
    bytes: &[u8; 32],
) -> Result<(), String> {
    let imp: Option<F> = F::from_repr(*bytes).into();
    let want = spec::fe_from_le_canonical::<A>(bytes);
    match (imp, want) {
        (None, None) => Ok(()),
        (Some(a), Some(b)) if a.to_repr() == spec::fe_to_le(&b) => Ok(()),
        (a, b) => Err(format!(
            "{} field decode mismatch for {}: impl_ok={} spec_ok={}",
            label,
            hex::encode(bytes),
            a.is_some(),
            b.is_some()
        )),
    }
}

/// Field element canonicity for the four fields used by Orchard and Sapling.
pub fn check_field_decode(bytes: &[u8; 32]) -> Result<(), String> {
    field_check::<pallas::Base, ark_pallas::Fq>("pallas::Base", bytes)?;
    field_check::<pallas::Scalar, ark_pallas::Fr>("pallas::Scalar", bytes)?;
    // jubjub::Fq is the BLS12-381 scalar field; jubjub::Fr is the Jubjub scalar field.
    let jq: Option<jubjub::Fq> = jubjub::Fq::from_bytes(bytes).into();
    let jq_want = spec::fe_from_le_canonical::<ark_ed_on_bls12_381::Fq>(bytes);
    if jq.is_some() != jq_want.is_some() {
        return Err(format!("jubjub::Fq mismatch for {}", hex::encode(bytes)));
    }
    let jr: Option<jubjub::Fr> = jubjub::Fr::from_bytes(bytes).into();
    let jr_want = spec::fe_from_le_canonical::<ark_ed_on_bls12_381::Fr>(bytes);
    if jr.is_some() != jr_want.is_some() {
        return Err(format!("jubjub::Fr mismatch for {}", hex::encode(bytes)));
    }
    Ok(())
}
