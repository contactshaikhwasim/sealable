pub mod prelude {
    pub use super::{
        codec::Base64Url,
        crypto::{Aes256Gcm, Argon2id},
        SealedBox,
    };

    pub type DefaultSealedBox = SealedBox<Aes256Gcm, Argon2id, Base64Url>;
}

mod error;
pub use error::Error;

pub mod codec;
pub mod crypto;
pub mod traits;

use rand::RngCore;
use traits::{Cipher, Codec, KeyDerivation};
use zeroize::Zeroizing;

pub struct SealedBox<C, K, E> {
    _phantom: std::marker::PhantomData<(C, K, E)>,
}

impl<C: Cipher, K: KeyDerivation, E: Codec> SealedBox<C, K, E> {
    pub fn encrypt(passphrase: &str, plaintext: &[u8]) -> Result<String, Error> {
        let salt = K::generate_salt();
        let key = K::derive(passphrase, &salt)?;
        let nonce = C::generate_nonce();
        let ciphertext = C::encrypt(&key, &nonce, plaintext)?;

        let version: u8 = 1;
        let mut payload = Vec::with_capacity(1 + salt.len() + nonce.len() + ciphertext.len());
        payload.push(version);
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&ciphertext);

        E::encode(&payload)
    }

    /// Encrypt a plaintext so that it can be opened with any of the supplied passphrases.
    pub fn encrypt_for_recipients<S: AsRef<str>>(
        passphrases: &[S],
        plaintext: &[u8],
    ) -> Result<String, Error> {
        if passphrases.is_empty() {
            return Err(Error::InvalidFormat(
                "at least one recipient passphrase is required".into(),
            ));
        }

        let mut data_key = Zeroizing::new(vec![0u8; K::KEY_LEN]);
        rand::rngs::OsRng.fill_bytes(&mut data_key);

        let data_nonce = C::generate_nonce();
        let ciphertext = C::encrypt(&data_key, &data_nonce, plaintext)?;

        let mut payload = Vec::new();
        payload.push(2u8);
        payload.extend_from_slice(&(passphrases.len() as u32).to_le_bytes());

        for passphrase in passphrases {
            let salt = K::generate_salt();
            let recipient_key = K::derive(passphrase.as_ref(), &salt)?;
            let wrapping_nonce = C::generate_nonce();
            let wrapped_key = C::encrypt(&recipient_key, &wrapping_nonce, &data_key)?;

            let entry_len = salt.len() + wrapping_nonce.len() + wrapped_key.len();
            payload.extend_from_slice(&(entry_len as u32).to_le_bytes());
            payload.extend_from_slice(&salt);
            payload.extend_from_slice(&wrapping_nonce);
            payload.extend_from_slice(&wrapped_key);
        }

        payload.extend_from_slice(&data_nonce);
        payload.extend_from_slice(&ciphertext);

        E::encode(&payload)
    }

    /// Alias for [`SealedBox::encrypt_for_recipients`].
    pub fn encrypt_multi<S: AsRef<str>>(
        passphrases: &[S],
        plaintext: &[u8],
    ) -> Result<String, Error> {
        Self::encrypt_for_recipients(passphrases, plaintext)
    }

    /// Alias for [`SealedBox::encrypt_for_recipients`].
    pub fn encrypt_many<S: AsRef<str>>(
        passphrases: &[S],
        plaintext: &[u8],
    ) -> Result<String, Error> {
        Self::encrypt_for_recipients(passphrases, plaintext)
    }

    pub fn decrypt(passphrase: &str, sealed: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let payload = E::decode(sealed)?;

        if payload.is_empty() {
            return Err(Error::InvalidFormat("empty payload".into()));
        }
        let version = payload[0];
        if version != 1 && version != 2 {
            return Err(Error::UnsupportedVersion(version));
        }

        if version == 2 {
            return Self::decrypt_multi(passphrase, &payload);
        }

        let salt_len = K::SALT_LEN;
        let nonce_len = C::NONCE_LEN;
        let total_needed = 1 + salt_len + nonce_len;
        if payload.len() < total_needed {
            return Err(Error::InvalidFormat("payload too short".into()));
        }

        let salt = &payload[1..1 + salt_len];
        let nonce = &payload[1 + salt_len..total_needed];
        let ciphertext = &payload[total_needed..];

        let key = K::derive(passphrase, salt)?;
        let plaintext = C::decrypt(&key, nonce, ciphertext)?;
        Ok(Zeroizing::new(plaintext))
    }

    fn decrypt_multi(passphrase: &str, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if payload.len() < 1 + 4 {
            return Err(Error::InvalidFormat(
                "multi-recipient header too short".into(),
            ));
        }

        let recipient_count = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
        if recipient_count == 0 {
            return Err(Error::InvalidFormat("no recipient entries".into()));
        }

        let mut offset = 5usize;
        let mut data_key: Option<Zeroizing<Vec<u8>>> = None;

        for _ in 0..recipient_count {
            if payload.len() < offset + 4 {
                return Err(Error::InvalidFormat(
                    "recipient entry length missing".into(),
                ));
            }
            let entry_len =
                u32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;

            if entry_len < K::SALT_LEN + C::NONCE_LEN || payload.len() < offset + entry_len {
                return Err(Error::InvalidFormat("recipient entry is truncated".into()));
            }

            let entry = &payload[offset..offset + entry_len];
            offset += entry_len;

            let salt = &entry[..K::SALT_LEN];
            let nonce_end = K::SALT_LEN + C::NONCE_LEN;
            let nonce = &entry[K::SALT_LEN..nonce_end];
            let wrapped_key = &entry[nonce_end..];

            let recipient_key = K::derive(passphrase, salt)?;
            if let Ok(unwrapped) = C::decrypt(&recipient_key, nonce, wrapped_key) {
                if unwrapped.len() == K::KEY_LEN {
                    data_key = Some(Zeroizing::new(unwrapped));
                }
            }
        }

        let data_key = data_key
            .ok_or_else(|| Error::Crypto("passphrase did not match any recipient".into()))?;

        if payload.len() < offset + C::NONCE_LEN {
            return Err(Error::InvalidFormat("encrypted data is truncated".into()));
        }
        let data_nonce = &payload[offset..offset + C::NONCE_LEN];
        let ciphertext = &payload[offset + C::NONCE_LEN..];

        let plaintext = C::decrypt(&data_key, data_nonce, ciphertext)?;
        Ok(Zeroizing::new(plaintext))
    }
}

#[cfg(test)]
mod tests {
    use super::prelude::*;

    #[test]
    fn encrypts_for_multiple_recipients() {
        let sealed =
            DefaultSealedBox::encrypt_for_recipients(&["alice", "bob", "carol"], b"shared secret")
                .unwrap();

        for passphrase in ["alice", "bob", "carol"] {
            let plaintext = DefaultSealedBox::decrypt(passphrase, &sealed).unwrap();
            assert_eq!(&*plaintext, b"shared secret");
        }

        assert!(DefaultSealedBox::decrypt("mallory", &sealed).is_err());
    }

    #[test]
    fn rejects_empty_recipient_list() {
        let result = DefaultSealedBox::encrypt_for_recipients::<&str>(&[], b"secret");
        assert!(result.is_err());
    }

    #[test]
    fn legacy_format_still_decrypts() {
        let sealed = DefaultSealedBox::encrypt("password", b"legacy secret").unwrap();
        let plaintext = DefaultSealedBox::decrypt("password", &sealed).unwrap();
        assert_eq!(&*plaintext, b"legacy secret");
    }
}
