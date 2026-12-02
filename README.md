# sealable

**Password-to-sealed-string encryption for secrets — portable, versioned, pluggable.**

[![Crates.io](https://img.shields.io/crates/v/sealable.svg)](https://crates.io/crates/sealable)
[![Docs](https://docs.rs/sealable/badge.svg)](https://docs.rs/sealable)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE)

`sealable` turns any small secret (API key, database password, token) into a **single, URL-safe string** protected by a passphrase.
The sealed string is self-contained, versioned, and easy to store in config files, environment variables, or secret stores.

---

## Why use `sealable`?

Secrets often require manually managing salts, nonces, and encoding while wiring together low-level cryptography primitives.

`sealable` provides:

- A simple API for encrypting and decrypting passphrase-protected secrets.
- A versioned format for future-proof compatibility.
- Pluggable traits for KDF, cipher, and codec.
- Single-string, URL-safe output.

---

## Default implementation

The default stack is:

- `Argon2id` for key derivation
- `AES-256-GCM` for authenticated encryption
- `Base64Url` for URL-safe encoding

Convenience alias:

- `sealable::prelude::DefaultSealedBox`

Decryption returns `Zeroizing<Vec<u8>>`; use it as bytes or explicitly convert
it to text when the plaintext is known to be UTF-8.

---

## Features

- 🔐 Default secure stack: `Argon2id` + `AES-256-GCM` + `Base64Url`
- 🧩 Pluggable backends via `KeyDerivation`, `Cipher`, and `Codec`
- 📦 Self-contained sealed strings with version, salt, nonce, and ciphertext
- 🔄 Algorithm agility through versioned payloads
- 🛡️ Zeroizing buffers for derived keys and decrypted plaintext
- 🔗 URL-safe output without padding
- 📜 Minimal API: passphrase encryption, multi-recipient access, passphrase rotation, and authenticated associated data

---

## Installation

Add to `Cargo.toml`:

```toml
[dependencies]
sealable = "0.0.2"
```

---

## Basic usage

```rust
use sealable::prelude::*;

fn main() -> Result<(), sealable::Error> {
    let sealed = DefaultSealedBox::encrypt("my-passphrase", b"my secret message")?;
    println!("Sealed: {}", sealed);

    let decrypted = DefaultSealedBox::decrypt("my-passphrase", &sealed)?;
    assert_eq!(&*decrypted, b"my secret message");

    Ok(())
}
```

## Multiple recipients

Encrypt once, then allow any recipient passphrase to open the same secret:

```rust
use sealable::prelude::*;

let sealed = DefaultSealedBox::encrypt_for_recipients(
    &["alice-passphrase", "bob-passphrase"],
    b"shared secret",
)?;

let for_alice = DefaultSealedBox::decrypt("alice-passphrase", &sealed)?;
let for_bob = DefaultSealedBox::decrypt("bob-passphrase", &sealed)?;
assert_eq!(&*for_alice, b"shared secret");
assert_eq!(&*for_bob, b"shared secret");
```

The payload contains a separate passphrase-derived wrapped key for each recipient, while the
plaintext is encrypted once with a random data key.

---

## Additional authenticated data

Bind a sealed value to external context, such as a record ID or configuration key. AAD is
authenticated but is not encrypted or stored in the sealed string; provide the same bytes to
decrypt:

```rust
let aad = b"account:42";
let sealed = DefaultSealedBox::encrypt_with_aad("passphrase", b"secret", aad)?;
let plaintext = DefaultSealedBox::decrypt_with_aad("passphrase", &sealed, aad)?;
```

Use `encrypt_for_recipients_with_aad` and `decrypt_with_aad` for multi-recipient values.
Passphrase rotation with AAD is available through `rotate_passphrase_with_aad`. Custom ciphers
must implement the AAD cipher methods to support non-empty associated data.

---

## Passphrase rotation

Re-seal a value with a replacement passphrase. The original sealed value is unchanged, so store
the returned value in place of it after rotation succeeds:

```rust
let rotated = DefaultSealedBox::rotate_passphrase(
    "old-passphrase",
    "new-passphrase",
    &sealed,
)?;
```

For multi-recipient values, this replaces the matching passphrase and preserves other recipients.
If the old passphrase is incorrect, rotation fails without producing a replacement.
If the value was encrypted with AAD, use `rotate_passphrase_with_aad` and supply the original AAD.

---

## Customization

Create a custom `SealedBox` from types that implement the required traits:

```rust
use sealable::{SealedBox, traits::{KeyDerivation, Cipher, Codec}};
use sealable::crypto::{Aes256Gcm, Argon2id};
use sealable::codec::Base64Url;

type MySealedBox = SealedBox<Aes256Gcm, Argon2id, Base64Url>;

let sealed = MySealedBox::encrypt("password", b"data")?;
let decrypted = MySealedBox::decrypt("password", &sealed)?;
```

Replace any of the following components:

- `KeyDerivation` — passphrase → key
- `Cipher` — authenticated encryption
- `Codec` — string encoding and decoding

---

## Example: store a secret in config

```rust
use sealable::prelude::*;

let master_key = std::env::var("MASTER_KEY")?;
let sealed = DefaultSealedBox::encrypt(&master_key, b"supersecret123")?;

// Persist `sealed` to a config file or environment variable.

let sealed_from_config = /* read sealed string from storage */;
let decrypted = DefaultSealedBox::decrypt(&master_key, &sealed_from_config)?;
let password = String::from_utf8_lossy(&decrypted);
```

---

## Format and compatibility

New values use format version 1 for single-passphrase encryption, version 2 for
multi-recipient encryption, version 3 for single-passphrase encryption with AAD,
and version 4 for multi-recipient encryption with AAD. Decryption supports all
four versions and reports unknown versions as `UnsupportedVersion`.

Treat sealed strings as opaque values and store them intact. Keep the same
`SealedBox` component types when decrypting: custom key derivation, cipher, or
codec implementations may not be compatible with the defaults or with each
other. Changing component parameters, such as salt or nonce lengths, can make
previous values unreadable.

## Limitations and security

- ⚠️ Not intended for large data: encryption/decryption happens in memory.
- ⚠️ Passphrase strength matters: weak passphrases are vulnerable to offline attacks.
- ⚠️ No streaming support.
- Keep passphrases separate from sealed values. Use AAD to bind a value to
  external context such as a record ID.
- Decrypted bytes are returned in a zeroizing buffer, but this cannot ensure
  every copy held elsewhere in an application is erased.
- The crate does not provide passphrase storage, access control, backups, or
  key recovery.

---

## Error handling

Operations return `Result<_, sealable::Error>`. The error variants are:

- `UnsupportedVersion`
- `InvalidFormat` — malformed payload or incompatible component layout
- `Crypto` — cryptographic or authentication failure, including a wrong passphrase
- `Encoding` — the sealed string could not be decoded

Treat any decryption error as failure; only use plaintext after decryption succeeds.

---

## License

`sealable` is licensed under either:

- Apache License, Version 2.0
- MIT License
