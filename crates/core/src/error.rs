use std::path::{Path, PathBuf};

/// Unified error type for the whole HORIZON workspace.
#[derive(Debug, thiserror::Error)]
pub enum HorizonError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("I/O error: {0}")]
    PlainIo(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("operation locked: {0}")]
    Locked(String),
    #[error("integrity error: {0}")]
    Integrity(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("filesystem error: {0}")]
    Filesystem(String),
    #[error("registry error: {0}")]
    Registry(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("authentication error: {0}")]
    Auth(String),
    #[error("license error: {0}")]
    License(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("process error: {0}")]
    Process(String),
    #[error("security violation: {0}")]
    Security(String),
    #[error("license required: {0}")]
    LicenseRequired(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, HorizonError>;

/// Adds the failing path to any `std::io::Error`.
pub trait IoContext<T> {
    fn ctx(self, path: impl AsRef<Path>) -> Result<T>;
}

impl<T> IoContext<T> for std::io::Result<T> {
    fn ctx(self, path: impl AsRef<Path>) -> Result<T> {
        self.map_err(|source| HorizonError::Io {
            path: path.as_ref().to_path_buf(),
            source,
        })
    }
}

impl HorizonError {
    pub fn other(msg: impl Into<String>) -> Self {
        HorizonError::Other(msg.into())
    }
    pub fn invalid(msg: impl Into<String>) -> Self {
        HorizonError::InvalidInput(msg.into())
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        HorizonError::NotFound(msg.into())
    }
    pub fn io(path: impl AsRef<Path>, source: std::io::Error) -> Self {
        HorizonError::Io {
            path: path.as_ref().to_path_buf(),
            source,
        }
    }
}

