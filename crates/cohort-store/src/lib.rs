//! Cohort client engine (milestone 1): encrypted on-disk store, passphrase
//! keystore, room operations, import/export, and search. No networking yet.

pub mod engine;
pub mod error;
pub mod files;
pub mod fsutil;
pub mod keystore;
pub mod net_api;
pub mod opened;
pub mod room;

pub use engine::Engine;
pub use error::{Error, Result};
pub use cohort_proto::types::Role;

#[cfg(test)]
mod tests;
