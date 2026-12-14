//! Differential fuzzing harnesses and edge-case test vectors for Zcash cryptography.
//!
//! Every check compares a library used by Zcash nodes and wallets against an
//! independent oracle and returns `Err` on disagreement. The same checks run under
//! `cargo fuzz` (see `fuzz/`) and as ordinary randomized tests (`cargo test`).

pub mod checks;
pub mod edge;
pub mod redsig;
pub mod spec;
