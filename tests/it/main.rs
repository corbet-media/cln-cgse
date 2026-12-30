//! The crate's proofs, in one test binary.

#![forbid(unsafe_code)]

mod data;
#[cfg(feature = "net")]
mod delivery;
mod signing;
