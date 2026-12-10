use thiserror::Error;

#[derive(Error, Debug)]
pub enum CredentialsError {
    #[error("authentication error ({status}): {message}")]
    Authentication { status: u16, message: String },
    #[error("forbidden ({status}): {message}")]
    Forbidden { status: u16, message: String },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("decryption error: {0}")]
    Decryption(String),
    #[error("rate limit exceeded (retry_after={retry_after:?}): {message}")]
    RateLimit {
        retry_after: Option<u64>,
        message: String,
    },
    #[error("http error ({status}): {message}")]
    Http { status: u16, message: String },
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),
}
