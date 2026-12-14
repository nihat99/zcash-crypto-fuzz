//! Pallas, Vesta and Jubjub point decoding vs the spec oracle.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zcash_crypto_fuzz::checks;

fuzz_target!(|b: [u8; 32]| {
    if let Err(e) = checks::check_pallas_decode(&b) { panic!("{e}") }
    if let Err(e) = checks::check_vesta_decode(&b) { panic!("{e}") }
    if let Err(e) = checks::check_jubjub_decode(&b) { panic!("{e}") }
});
