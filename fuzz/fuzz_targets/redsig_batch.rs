//! RedJubjub / RedPallas: batch verification result == AND of single verifications.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zcash_crypto_fuzz::redsig::{check_batch, BatchInput};

fuzz_target!(|input: BatchInput| {
    if let Err(e) = check_batch(&input) { panic!("{e}") }
});
