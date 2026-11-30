use sealable::prelude::*;

fn main() -> Result<(), sealable::Error> {
    let sealed = DefaultSealedBox::encrypt("my-password", b"hello world")?;
    println!("Sealed: {}", sealed);
    let plaintext = DefaultSealedBox::decrypt("my-password", &sealed)?;
    println!("Decrypted: {}", String::from_utf8_lossy(&plaintext));

    let multi = DefaultSealedBox::encrypt_for_recipients(
        &["alice-passphrase", "bob-passphrase"],
        b"shared secret",
    )?;
    let for_bob = DefaultSealedBox::decrypt("bob-passphrase", &multi)?;
    println!("For Bob: {}", String::from_utf8_lossy(&for_bob));

    Ok(())
}
