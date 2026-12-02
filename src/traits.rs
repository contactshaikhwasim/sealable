use crate::Error;
use zeroize::Zeroizing;

/// Derives encryption keys from passphrases and salts.
///
/// Implementations must generate salts of `SALT_LEN` bytes and derive keys of
/// `KEY_LEN` bytes. Changing these constants or derivation behavior can make
/// previously sealed values unreadable.
pub trait KeyDerivation {
    const SALT_LEN: usize;
    const KEY_LEN: usize;

    /// Generates a fresh salt of [`Self::SALT_LEN`] bytes.
    fn generate_salt() -> Vec<u8>;
    /// Derives key material from a passphrase and salt.
    fn derive(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error>;
}

/// Authenticated encryption implementation used by [`crate::SealedBox`].
///
/// Implementations must generate nonces of `NONCE_LEN` bytes and authenticate
/// ciphertext during decryption. Nonces must be unique for a given key.
pub trait Cipher {
    const NONCE_LEN: usize;

    /// Generates a fresh nonce of [`Self::NONCE_LEN`] bytes.
    fn generate_nonce() -> Vec<u8>;
    /// Encrypts plaintext without associated data.
    fn encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error>;
    /// Authenticates and decrypts ciphertext without associated data.
    fn decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error>;

    /// Encrypt with associated data. Custom ciphers should override this to support non-empty AAD.
    fn encrypt_with_aad(
        key: &[u8],
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if aad.is_empty() {
            Self::encrypt(key, nonce, plaintext)
        } else {
            Err(Error::Crypto(
                "cipher does not support associated data".into(),
            ))
        }
    }

    /// Decrypt with associated data. Custom ciphers should override this to support non-empty AAD.
    fn decrypt_with_aad(
        key: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if aad.is_empty() {
            Self::decrypt(key, nonce, ciphertext)
        } else {
            Err(Error::Crypto(
                "cipher does not support associated data".into(),
            ))
        }
    }
}

/// Encodes the binary payload as a string and decodes it back.
///
/// A codec must round-trip every byte sequence produced by the selected
/// [`crate::SealedBox`] components.
pub trait Codec {
    /// Encodes binary payload bytes into a string.
    fn encode(data: &[u8]) -> Result<String, Error>;
    /// Decodes a string into its binary payload.
    fn decode(encoded: &str) -> Result<Vec<u8>, Error>;
}
