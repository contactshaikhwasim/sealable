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

    /// Encrypt a plaintext with associated data authenticated alongside it.
    pub fn encrypt_with_aad(
        passphrase: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<String, Error> {
        let salt = K::generate_salt();
        let key = K::derive(passphrase, &salt)?;
        let nonce = C::generate_nonce();
        let ciphertext = C::encrypt_with_aad(&key, &nonce, plaintext, aad)?;

        let mut payload = Vec::with_capacity(1 + salt.len() + nonce.len() + ciphertext.len());
        payload.push(3u8);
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
        Self::encrypt_for_recipients_version(passphrases, plaintext, &[], 2)
    }

    /// Encrypt a plaintext for multiple passphrases with authenticated associated data.
    pub fn encrypt_for_recipients_with_aad<S: AsRef<str>>(
        passphrases: &[S],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<String, Error> {
        Self::encrypt_for_recipients_version(passphrases, plaintext, aad, 4)
    }

    fn encrypt_for_recipients_version<S: AsRef<str>>(
        passphrases: &[S],
        plaintext: &[u8],
        aad: &[u8],
        version: u8,
    ) -> Result<String, Error> {
        if passphrases.is_empty() {
            return Err(Error::InvalidFormat(
                "at least one recipient passphrase is required".into(),
            ));
        }

        let mut data_key = Zeroizing::new(vec![0u8; K::KEY_LEN]);
        rand::rngs::OsRng.fill_bytes(&mut data_key);

        let data_nonce = C::generate_nonce();
        let ciphertext = C::encrypt_with_aad(&data_key, &data_nonce, plaintext, aad)?;

        let mut payload = Vec::new();
        payload.push(version);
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
        Self::decrypt_with_aad(passphrase, sealed, &[])
    }

    /// Decrypt a value using the same associated data supplied during encryption.
    pub fn decrypt_with_aad(
        passphrase: &str,
        sealed: &str,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let payload = E::decode(sealed)?;

        if payload.is_empty() {
            return Err(Error::InvalidFormat("empty payload".into()));
        }
        let version = payload[0];
        match version {
            1 | 2 if !aad.is_empty() => {
                return Err(Error::InvalidFormat(
                    "payload was not encrypted with associated data".into(),
                ));
            }
            2 => return Self::decrypt_multi(passphrase, &payload, aad),
            4 => return Self::decrypt_multi(passphrase, &payload, aad),
            1 | 3 => {}
            other => return Err(Error::UnsupportedVersion(other)),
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
        let plaintext = if version == 3 {
            C::decrypt_with_aad(&key, nonce, ciphertext, aad)?
        } else {
            C::decrypt(&key, nonce, ciphertext)?
        };
        Ok(Zeroizing::new(plaintext))
    }

    /// Re-seal a value with a new passphrase, preserving other recipients when present.
    pub fn rotate_passphrase(
        old_passphrase: &str,
        new_passphrase: &str,
        sealed: &str,
    ) -> Result<String, Error> {
        Self::rotate_passphrase_with_aad(old_passphrase, new_passphrase, sealed, &[])
    }

    /// Rotate a passphrase while preserving the associated data used to seal the value.
    pub fn rotate_passphrase_with_aad(
        old_passphrase: &str,
        new_passphrase: &str,
        sealed: &str,
        aad: &[u8],
    ) -> Result<String, Error> {
        let payload = E::decode(sealed)?;
        let version = *payload
            .first()
            .ok_or_else(|| Error::InvalidFormat("empty payload".into()))?;

        match version {
            1 | 3 => {
                let plaintext = Self::decrypt_with_aad(old_passphrase, sealed, aad)?;
                if version == 3 {
                    Self::encrypt_with_aad(new_passphrase, &plaintext, aad)
                } else {
                    Self::encrypt(new_passphrase, &plaintext)
                }
            }
            2 | 4 => {
                let _plaintext = Self::decrypt_with_aad(old_passphrase, sealed, aad)?;
                Self::rotate_multi_passphrase(old_passphrase, new_passphrase, &payload, version)
            }
            other => Err(Error::UnsupportedVersion(other)),
        }
    }

    fn rotate_multi_passphrase(
        old_passphrase: &str,
        new_passphrase: &str,
        payload: &[u8],
        version: u8,
    ) -> Result<String, Error> {
        if payload.len() < 5 {
            return Err(Error::InvalidFormat(
                "multi-recipient header too short".into(),
            ));
        }

        let recipient_count = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
        if recipient_count == 0 {
            return Err(Error::InvalidFormat("no recipient entries".into()));
        }

        let mut offset = 5usize;
        let mut replaced = false;
        let mut entries = Vec::with_capacity(recipient_count);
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
            let wrapping_nonce = &entry[K::SALT_LEN..nonce_end];
            let wrapped_key = &entry[nonce_end..];

            let recipient_key = K::derive(old_passphrase, salt)?;
            match C::decrypt(&recipient_key, wrapping_nonce, wrapped_key) {
                Ok(unwrapped) if unwrapped.len() == K::KEY_LEN => {
                    let data_key = Zeroizing::new(unwrapped);
                    let new_salt = K::generate_salt();
                    let new_recipient_key = K::derive(new_passphrase, &new_salt)?;
                    let new_nonce = C::generate_nonce();
                    let new_wrapped_key = C::encrypt(&new_recipient_key, &new_nonce, &data_key)?;

                    let new_entry_len = new_salt.len() + new_nonce.len() + new_wrapped_key.len();
                    let mut new_entry = Vec::with_capacity(4 + new_entry_len);
                    new_entry.extend_from_slice(&(new_entry_len as u32).to_le_bytes());
                    new_entry.extend_from_slice(&new_salt);
                    new_entry.extend_from_slice(&new_nonce);
                    new_entry.extend_from_slice(&new_wrapped_key);
                    entries.push(new_entry);
                    replaced = true;
                }
                _ => {
                    let mut preserved_entry = Vec::with_capacity(4 + entry_len);
                    preserved_entry.extend_from_slice(&(entry_len as u32).to_le_bytes());
                    preserved_entry.extend_from_slice(entry);
                    entries.push(preserved_entry);
                }
            }
        }

        if !replaced {
            return Err(Error::Crypto(
                "passphrase did not match any recipient".into(),
            ));
        }
        if payload.len() < offset + C::NONCE_LEN {
            return Err(Error::InvalidFormat("encrypted data is truncated".into()));
        }

        let mut rotated_payload = Vec::with_capacity(payload.len());
        rotated_payload.push(version);
        rotated_payload.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for entry in entries {
            rotated_payload.extend_from_slice(&entry);
        }
        rotated_payload.extend_from_slice(&payload[offset..]);
        E::encode(&rotated_payload)
    }

    fn decrypt_multi(
        passphrase: &str,
        payload: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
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

        let plaintext = if payload[0] == 4 {
            C::decrypt_with_aad(&data_key, data_nonce, ciphertext, aad)?
        } else {
            C::decrypt(&data_key, data_nonce, ciphertext)?
        };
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

    #[test]
    fn rotates_single_passphrase() {
        let sealed = DefaultSealedBox::encrypt("old password", b"rotate me").unwrap();
        let rotated =
            DefaultSealedBox::rotate_passphrase("old password", "new password", &sealed).unwrap();

        let plaintext = DefaultSealedBox::decrypt("new password", &rotated).unwrap();
        assert_eq!(&*plaintext, b"rotate me");
        assert!(DefaultSealedBox::decrypt("old password", &rotated).is_err());
    }

    #[test]
    fn rotation_rejects_an_incorrect_old_passphrase() {
        let sealed = DefaultSealedBox::encrypt("correct", b"secret").unwrap();
        assert!(DefaultSealedBox::rotate_passphrase("incorrect", "new", &sealed).is_err());
    }

    #[test]
    fn rotates_one_multi_recipient_passphrase_and_preserves_others() {
        let sealed =
            DefaultSealedBox::encrypt_for_recipients(&["alice", "bob"], b"shared secret").unwrap();
        let rotated = DefaultSealedBox::rotate_passphrase("alice", "alice-new", &sealed).unwrap();

        assert!(DefaultSealedBox::decrypt("alice", &rotated).is_err());
        assert_eq!(
            &*DefaultSealedBox::decrypt("alice-new", &rotated).unwrap(),
            b"shared secret"
        );
        assert_eq!(
            &*DefaultSealedBox::decrypt("bob", &rotated).unwrap(),
            b"shared secret"
        );
    }

    #[test]
    fn authenticates_associated_data_for_single_recipient() {
        let aad = b"account:42";
        let sealed = DefaultSealedBox::encrypt_with_aad("password", b"secret", aad).unwrap();

        assert_eq!(
            &*DefaultSealedBox::decrypt_with_aad("password", &sealed, aad).unwrap(),
            b"secret"
        );
        assert!(DefaultSealedBox::decrypt_with_aad("password", &sealed, b"account:43").is_err());
        assert!(DefaultSealedBox::decrypt("password", &sealed).is_err());

        let rotated =
            DefaultSealedBox::rotate_passphrase_with_aad("password", "new-password", &sealed, aad)
                .unwrap();
        assert_eq!(
            &*DefaultSealedBox::decrypt_with_aad("new-password", &rotated, aad).unwrap(),
            b"secret"
        );
        assert!(DefaultSealedBox::decrypt_with_aad("new-password", &rotated, b"").is_err());
    }

    #[test]
    fn authenticates_associated_data_for_multiple_recipients_and_rotation() {
        let aad = b"project:secrets";
        let sealed = DefaultSealedBox::encrypt_for_recipients_with_aad(
            &["alice", "bob"],
            b"shared secret",
            aad,
        )
        .unwrap();

        assert_eq!(
            &*DefaultSealedBox::decrypt_with_aad("bob", &sealed, aad).unwrap(),
            b"shared secret"
        );
        assert!(DefaultSealedBox::decrypt_with_aad("bob", &sealed, b"wrong context").is_err());

        let rotated =
            DefaultSealedBox::rotate_passphrase_with_aad("alice", "alice-new", &sealed, aad)
                .unwrap();
        assert_eq!(
            &*DefaultSealedBox::decrypt_with_aad("alice-new", &rotated, aad).unwrap(),
            b"shared secret"
        );
        assert_eq!(
            &*DefaultSealedBox::decrypt_with_aad("bob", &rotated, aad).unwrap(),
            b"shared secret"
        );
    }
}
