//! RedJubjub / RedPallas: batch verification must agree with single verification.
//!
//! This is a consensus property: a node that batch-verifies must accept exactly the
//! signatures that a node verifying one by one accepts. The harness builds batches of
//! valid signatures, mutated signatures, signatures with non-canonical S, and (Sapling
//! only) signatures whose R or verification key carry a small-order component.

use arbitrary::Arbitrary;
use ff::{Field, PrimeField};
use group::GroupEncoding;
use num_bigint::BigUint;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use reddsa::{batch, orchard, sapling, SigType, Signature, SigningKey, VerificationKey};

#[derive(Arbitrary, Debug, Clone, Copy)]
pub enum Kind {
    SaplingSpendAuth,
    SaplingBinding,
    OrchardSpendAuth,
    OrchardBinding,
}

#[derive(Arbitrary, Debug, Clone)]
pub enum Mutation {
    None,
    FlipSigBit(u16),
    FlipVkBit(u8),
    RawSig([u8; 32], [u8; 32]),
    RawVk([u8; 32]),
    /// Replace S by S + (group order), a non-canonical encoding of the same scalar.
    SNonCanonical,
    /// Sapling only: add a small-order point to the verification key, re-sign.
    TorsionVk(u8),
    /// Sapling only: add a small-order point to R, re-sign.
    TorsionR(u8),
}

#[derive(Arbitrary, Debug, Clone)]
pub struct ItemSpec {
    pub kind: Kind,
    pub seed: [u8; 32],
    pub msg: Vec<u8>,
    pub mutation: Mutation,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct BatchInput {
    pub rng_seed: [u8; 32],
    pub items: Vec<ItemSpec>,
}

fn h(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 64] {
    let mut st = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(personal)
        .to_state();
    for p in parts {
        st.update(p);
    }
    *st.finalize().as_array()
}

fn modulus_of<F: PrimeField>() -> BigUint {
    BigUint::parse_bytes(F::MODULUS.trim_start_matches("0x").as_bytes(), 16).unwrap()
}

fn s_plus_order<F: PrimeField>(s: &[u8; 32]) -> [u8; 32] {
    let v = BigUint::from_bytes_le(s) + modulus_of::<F>();
    let b = v.to_bytes_le();
    let mut out = [0u8; 32];
    if b.len() <= 32 {
        out[..b.len()].copy_from_slice(&b);
        out
    } else {
        *s // does not fit in 256 bits; keep the original
    }
}

/// The eight Jubjub torsion points, T_k = [k]T for a point T of order 8.
pub fn jubjub_torsion() -> Vec<jubjub::ExtendedPoint> {
    let inv8 = jubjub::Fr::from(8u64).invert().unwrap();
    let mut ctr = 0u64;
    loop {
        ctr += 1;
        let b: [u8; 32] = h(b"zcash-fuzz-tors!", &[&ctr.to_le_bytes()])[..32]
            .try_into()
            .unwrap();
        let p: Option<jubjub::AffinePoint> = jubjub::AffinePoint::from_bytes(b).into();
        let Some(p) = p else { continue };
        let p = jubjub::ExtendedPoint::from(p);
        let prime_part = p.mul_by_cofactor() * inv8;
        let t = p - prime_part;
        if bool::from((t.double().double()).is_identity()) {
            continue; // order < 8
        }
        let mut out = vec![jubjub::ExtendedPoint::identity()];
        for k in 1..8 {
            out.push(out[k - 1] + t);
        }
        return out;
    }
}

fn sapling_basepoint<T: SigType>() -> jubjub::ExtendedPoint {
    let mut one = [0u8; 32];
    one[0] = 1;
    let sk = SigningKey::<T>::from_bytes(&one).unwrap();
    let vk: [u8; 32] = VerificationKey::from(&sk).into();
    jubjub::ExtendedPoint::from(jubjub::AffinePoint::from_bytes(vk).unwrap())
}

/// Spec signer for RedJubjub (Zcash Protocol Spec §5.4.7), used to build signatures
/// with small-order components that the library signer never produces.
fn sapling_custom_sign<T: SigType>(
    seed: &[u8; 32],
    msg: &[u8],
    vk_torsion: Option<jubjub::ExtendedPoint>,
    r_torsion: Option<jubjub::ExtendedPoint>,
) -> ([u8; 32], [u8; 64]) {
    let b = sapling_basepoint::<T>();
    let a = jubjub::Fr::from_bytes_wide(&h(b"zcash-fuzz-sk!!!", &[seed]));
    let r = jubjub::Fr::from_bytes_wide(&h(b"zcash-fuzz-nonce", &[seed, msg]));
    let vk = b * a + vk_torsion.unwrap_or_default();
    let big_r = b * r + r_torsion.unwrap_or_default();
    let vk_bytes = vk.to_bytes();
    let r_bytes = big_r.to_bytes();
    let c = jubjub::Fr::from_bytes_wide(&h(b"Zcash_RedJubjubH", &[&r_bytes, &vk_bytes, msg]));
    let s = r + c * a;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(&s.to_bytes());
    (vk_bytes, sig)
}

fn library_sign<T: SigType>(seed: &[u8; 32], msg: &[u8]) -> ([u8; 32], [u8; 64]) {
    let sk = SigningKey::<T>::new(ChaCha20Rng::from_seed(*seed));
    let sig = sk.sign(
        ChaCha20Rng::from_seed(h(b"zcash-fuzz-signr", &[seed])[..32].try_into().unwrap()),
        msg,
    );
    (VerificationKey::from(&sk).into(), sig.into())
}

/// Builds (vk_bytes, sig_bytes) for one item.
fn build<T: SigType, F: PrimeField>(
    spec: &ItemSpec,
    torsion: Option<&[jubjub::ExtendedPoint]>,
) -> ([u8; 32], [u8; 64]) {
    let (mut vk, mut sig) = library_sign::<T>(&spec.seed, &spec.msg);
    match &spec.mutation {
        Mutation::None => {}
        Mutation::FlipSigBit(i) => sig[(*i as usize / 8) % 64] ^= 1 << (i % 8),
        Mutation::FlipVkBit(i) => vk[(*i as usize / 8) % 32] ^= 1 << (i % 8),
        Mutation::RawSig(r, s) => {
            sig[..32].copy_from_slice(r);
            sig[32..].copy_from_slice(s);
        }
        Mutation::RawVk(v) => vk = *v,
        Mutation::SNonCanonical => {
            let s: [u8; 32] = sig[32..].try_into().unwrap();
            sig[32..].copy_from_slice(&s_plus_order::<F>(&s));
        }
        Mutation::TorsionVk(k) | Mutation::TorsionR(k) => {
            if let Some(t) = torsion {
                let tp = t[(*k % 8) as usize];
                let (vt, rt) = match spec.mutation {
                    Mutation::TorsionVk(_) => (Some(tp), None),
                    _ => (None, Some(tp)),
                };
                (vk, sig) = sapling_custom_sign::<T>(&spec.seed, &spec.msg, vt, rt);
            }
        }
    }
    (vk, sig)
}

/// Outcome of one batch check, for reporting and test-vector generation.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ItemOutcome {
    pub protocol: &'static str,
    pub kind: String,
    pub vk: String,
    pub sig: String,
    pub msg: String,
    pub single_ok: bool,
}

/// Runs the batch-vs-single property on one input.
pub fn check_batch(input: &BatchInput) -> Result<Vec<ItemOutcome>, String> {
    let torsion = jubjub_torsion();
    let mut outcomes = Vec::new();
    let mut sap = batch::Verifier::<sapling::SpendAuth, sapling::Binding>::new();
    let mut orc = batch::Verifier::<orchard::SpendAuth, orchard::Binding>::new();
    let (mut sap_all, mut orc_all) = (true, true);

    for spec in input.items.iter().take(16) {
        let msg = &spec.msg[..spec.msg.len().min(128)];
        let spec = ItemSpec {
            msg: msg.to_vec(),
            ..spec.clone()
        };
        let (protocol, item_ok, vk, sig) = match spec.kind {
            Kind::SaplingSpendAuth => {
                let (vk, sig) = build::<sapling::SpendAuth, jubjub::Fr>(&spec, Some(&torsion));
                let it = batch::Item::from_spendauth(vk.into(), Signature::from(sig), &spec.msg);
                let ok = it.clone().verify_single().is_ok();
                sap.queue(it);
                sap_all &= ok;
                ("sapling", ok, vk, sig)
            }
            Kind::SaplingBinding => {
                let (vk, sig) = build::<sapling::Binding, jubjub::Fr>(&spec, Some(&torsion));
                let it = batch::Item::from_binding(vk.into(), Signature::from(sig), &spec.msg);
                let ok = it.clone().verify_single().is_ok();
                sap.queue(it);
                sap_all &= ok;
                ("sapling", ok, vk, sig)
            }
            Kind::OrchardSpendAuth => {
                let (vk, sig) =
                    build::<orchard::SpendAuth, pasta_curves::pallas::Scalar>(&spec, None);
                let it = batch::Item::from_spendauth(vk.into(), Signature::from(sig), &spec.msg);
                let ok = it.clone().verify_single().is_ok();
                orc.queue(it);
                orc_all &= ok;
                ("orchard", ok, vk, sig)
            }
            Kind::OrchardBinding => {
                let (vk, sig) =
                    build::<orchard::Binding, pasta_curves::pallas::Scalar>(&spec, None);
                let it = batch::Item::from_binding(vk.into(), Signature::from(sig), &spec.msg);
                let ok = it.clone().verify_single().is_ok();
                orc.queue(it);
                orc_all &= ok;
                ("orchard", ok, vk, sig)
            }
        };
        outcomes.push(ItemOutcome {
            protocol,
            kind: format!("{:?}/{:?}", spec.kind, spec.mutation),
            vk: hex::encode(vk),
            sig: hex::encode(sig),
            msg: hex::encode(&spec.msg),
            single_ok: item_ok,
        });
    }

    let sap_batch = sap.verify(ChaCha20Rng::from_seed(input.rng_seed)).is_ok();
    let orc_batch = orc.verify(ChaCha20Rng::from_seed(input.rng_seed)).is_ok();
    if sap_batch != sap_all {
        return Err(format!(
            "sapling batch={} but all singles={}: {:#?}",
            sap_batch, sap_all, outcomes
        ));
    }
    if orc_batch != orc_all {
        return Err(format!(
            "orchard batch={} but all singles={}: {:#?}",
            orc_batch, orc_all, outcomes
        ));
    }
    Ok(outcomes)
}

#[allow(dead_code)]
fn _assert_field<F: Field>() {}
