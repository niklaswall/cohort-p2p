use std::fmt;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("decode error: {0}")]
    Decode(String),
    #[error("crypto error: {0}")]
    Crypto(&'static str),
    #[error("invalid: {0}")]
    Invalid(String),
}

impl Error {
    pub fn decode(m: impl fmt::Display) -> Self {
        Error::Decode(m.to_string())
    }
    pub fn invalid(m: impl fmt::Display) -> Self {
        Error::Invalid(m.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
