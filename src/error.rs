/// Errors returned by sealing and opening values.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The payload uses a format version this crate does not recognize.
    #[error("unsupported version {0}")]
    UnsupportedVersion(u8),

    /// The payload is malformed or incompatible with the selected components.
    #[error("invalid payload format: {0}")]
    InvalidFormat(String),

    /// A cryptographic operation failed, including authentication or passphrase checks.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// The encoded sealed value could not be decoded.
    #[error("encoding error: {0}")]
    Encoding(String),
}
