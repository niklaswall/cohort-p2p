//! Cohort protocol core (spec `cohort-p2p.md`, Draft 0.9).
//!
//! Pure logic, no I/O: deterministic CBOR, cryptography, chain entries,
//! authorization and room state, the replicated file tree, blobs, and invites.

pub mod blob;
pub mod cbor;
pub mod chain;
pub mod crypto;
pub mod entry;
pub mod error;
pub mod invite;
pub mod peer;
pub mod session;
pub mod tree;
pub mod types;

pub use error::{Error, Result};
