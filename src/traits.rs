use crate::Error;
use zeroize::Zeroizing;

pub trait KeyDerivation {
    const SALT_LEN: usize;
    const KEY_LEN: usize;

    fn generate_salt() -> Vec<u8>;
    fn derive(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error>;
}

pub trait Cipher {
    const NONCE_LEN: usize;

    fn generate_nonce() -> Vec<u8>;
    fn encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error>;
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

pub trait Codec {
    fn encode(data: &[u8]) -> Result<String, Error>;
    fn decode(encoded: &str) -> Result<Vec<u8>, Error>;
}
