//! Crate-wide error type.
//!
//! Library code returns `Result<T, WebSleuthError>`. `main` bridges into
//! `anyhow::Result` for ergonomic top-level reporting. Keeping the error
//! enum typed (rather than `anyhow::Error`) lets callers match on specific
//! failure modes — e.g. the scanner layer can distinguish an HTTP error from
//! a serialization error.

use thiserror::Error;

/// The single error type returned by WebSleuth's library code.
#[derive(Debug, Error)]
pub enum WebSleuthError {
    /// The user-supplied target could not be parsed as a URL.
    #[error("invalid target URL: {0}")]
    InvalidUrl(#[from] url::ParseError),

    /// A non-localhost target was supplied without explicit authorization.
    #[error(
        "target `{host}` is not localhost; pass --allow-external after \
         obtaining authorization to scan it"
    )]
    ExternalTargetNotAllowed { host: String },

    /// Any failure originating from the HTTP client.
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    /// Failure while building the HTTP client (invalid configuration).
    #[error("failed to build HTTP client: {0}")]
    HttpClientBuild(String),

    /// Configuration or CLI validation failure.
    #[error("configuration error: {0}")]
    Config(String),

    /// Filesystem or standard I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization failure.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, WebSleuthError>;
