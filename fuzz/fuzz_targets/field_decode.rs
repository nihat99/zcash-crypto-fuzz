//! Canonicity of field element encodings (Pallas/Vesta, Jubjub/BLS12-381 scalar).
#![no_main]
use libfuzzer_sys::fuzz_target;
use zcash_crypto_fuzz::checks;

fuzz_target!(|b: [u8; 32]| {
    if let Err(e) = checks::check_field_decode(&b) { panic!("{e}") }
});
