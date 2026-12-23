//! Error type shared by every Heimdall module.

use std::path::Path;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("trust store is not initialized (run `heim setup`)")]
    NotInitialized,
    #[error("trust store is already initialized ({0})")]
    AlreadyInitialized(String),
    #[error("malformed signature file: {0}")]
    BadSignatureFile(String),
    #[error("invalid key material: {0}")]
    BadKey(String),
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("entropy source unavailable: {0}")]
    Entropy(String),
    #[error("trust store integrity check failed: {0}")]
    StoreIntegrity(String),
    #[error("anchor check failed: {0}")]
    Anchor(String),
    #[error("{0}")]
    Refused(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn io(path: &Path, source: std::io::Error) -> Self {
        Error::Io {
            path: path.display().to_string(),
            source,
        }
    }
}
