use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"AGV2";
pub const FORMAT_VERSION: u8 = 2;
pub const KDF_ARGON2ID: u8 = 1;
pub const CIPHER_XCHACHA20_POLY1305: u8 = 1;

pub const DEFAULT_ARGON2_TIME: u32 = 3;
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 64 * 1024; // 64 MiB
pub const DEFAULT_ARGON2_THREADS: u32 = 4;

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// Fixed 60-byte binary header:
/// `[4B Magic "AGV2"][1B Version][1B KDF][1B Cipher][1B Reserved]`
/// `[4B Argon2 t_cost BE][4B Argon2 m_cost_kib BE][4B Argon2 p_cost BE]`
/// `[16B Salt][24B XChaCha20 Nonce]`
pub const HEADER_LEN: usize = 4 + 1 + 1 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("passphrase or keyfile must not be empty")]
    EmptyPassphrase,

    #[error("invalid vault file format")]
    InvalidFormat,

    #[error("decryption failed: invalid passphrase/keyfile or corrupted vault")]
    InvalidPassphrase,

    #[error("random number generation failed: {0}")]
    Rng(String),

    #[error("key derivation failed: {0}")]
    Kdf(String),

    #[error("encryption failed")]
    Encryption,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    version: u8,
    kdf: u8,
    cipher: u8,
    reserved: u8,
    argon2_time: u32,
    argon2_memory_kib: u32,
    argon2_threads: u32,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
}

impl Header {
    fn to_bytes(self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(MAGIC);
        buf[4] = self.version;
        buf[5] = self.kdf;
        buf[6] = self.cipher;
        buf[7] = self.reserved;
        buf[8..12].copy_from_slice(&self.argon2_time.to_be_bytes());
        buf[12..16].copy_from_slice(&self.argon2_memory_kib.to_be_bytes());
        buf[16..20].copy_from_slice(&self.argon2_threads.to_be_bytes());
        buf[20..36].copy_from_slice(&self.salt);
        buf[36..60].copy_from_slice(&self.nonce);
        buf
    }

    fn from_bytes(buf: &[u8]) -> Result<Self, CryptoError> {
        if buf.len() < HEADER_LEN || &buf[0..4] != MAGIC {
            return Err(CryptoError::InvalidFormat);
        }

        let version = buf[4];
        let kdf = buf[5];
        let cipher = buf[6];
        let reserved = buf[7];

        if version != FORMAT_VERSION
            || kdf != KDF_ARGON2ID
            || cipher != CIPHER_XCHACHA20_POLY1305
            || reserved != 0
        {
            return Err(CryptoError::InvalidFormat);
        }

        let argon2_time = u32::from_be_bytes(
            buf[8..12]
                .try_into()
                .map_err(|_| CryptoError::InvalidFormat)?,
        );
        let argon2_memory_kib = u32::from_be_bytes(
            buf[12..16]
                .try_into()
                .map_err(|_| CryptoError::InvalidFormat)?,
        );
        let argon2_threads = u32::from_be_bytes(
            buf[16..20]
                .try_into()
                .map_err(|_| CryptoError::InvalidFormat)?,
        );

        if argon2_time < 1 || argon2_memory_kib < 1024 || argon2_threads < 1 {
            return Err(CryptoError::InvalidFormat);
        }

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&buf[20..36]);

        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&buf[36..60]);

        Ok(Self {
            version,
            kdf,
            cipher,
            reserved,
            argon2_time,
            argon2_memory_kib,
            argon2_threads,
            salt,
            nonce,
        })
    }
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    t_cost: u32,
    m_cost_kib: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(key)
}

/// Encrypts plaintext using Argon2id + XChaCha20-Poly1305 with a fresh random
/// 16-byte salt and 24-byte nonce, binding the 60-byte binary header as AAD.
pub fn encrypt(plaintext: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::EmptyPassphrase);
    }

    let mut salt = [0u8; SALT_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| CryptoError::Rng(e.to_string()))?;

    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|e| CryptoError::Rng(e.to_string()))?;

    let hdr = Header {
        version: FORMAT_VERSION,
        kdf: KDF_ARGON2ID,
        cipher: CIPHER_XCHACHA20_POLY1305,
        reserved: 0,
        argon2_time: DEFAULT_ARGON2_TIME,
        argon2_memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
        argon2_threads: DEFAULT_ARGON2_THREADS,
        salt,
        nonce,
    };
    let header_bytes = hdr.to_bytes();

    let key = derive_key(
        passphrase,
        &hdr.salt,
        hdr.argon2_time,
        hdr.argon2_memory_kib,
        hdr.argon2_threads,
    )?;

    let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| CryptoError::Encryption)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&hdr.nonce),
            Payload {
                msg: plaintext,
                aad: &header_bytes,
            },
        )
        .map_err(|_| CryptoError::Encryption)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Verifies the AGV2 binary header, derives the key with Argon2id, and decrypts
/// the XChaCha20-Poly1305 ciphertext while authenticating the header as AAD.
pub fn decrypt(data: &[u8], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::EmptyPassphrase);
    }
    if data.len() < HEADER_LEN + TAG_LEN {
        return Err(CryptoError::InvalidFormat);
    }

    let header_bytes = &data[..HEADER_LEN];
    let hdr = Header::from_bytes(header_bytes)?;

    let key = derive_key(
        passphrase,
        &hdr.salt,
        hdr.argon2_time,
        hdr.argon2_memory_kib,
        hdr.argon2_threads,
    )?;

    let cipher =
        XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| CryptoError::InvalidPassphrase)?;
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&hdr.nonce),
            Payload {
                msg: &data[HEADER_LEN..],
                aad: header_bytes,
            },
        )
        .map_err(|_| CryptoError::InvalidPassphrase)?;

    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_round_trip() {
        let passphrase = b"super-secret-airgap-passphrase";
        let plaintext =
            br#"{"version":1,"projects":{"app":{"environments":{"prod":{"API_KEY":"xyz"}}}}}"#;

        let encrypted = encrypt(plaintext, passphrase).expect("encrypt should succeed");
        assert!(encrypted.starts_with(MAGIC));
        assert_eq!(encrypted.len(), HEADER_LEN + plaintext.len() + TAG_LEN);

        let decrypted = decrypt(&encrypted, passphrase).expect("decrypt should succeed");
        assert_eq!(&*decrypted, plaintext);
    }

    #[test]
    fn decrypt_wrong_passphrase_rejected() {
        let encrypted = encrypt(b"secret data", b"correct-passphrase").unwrap();
        let err = decrypt(&encrypted, b"wrong-passphrase").unwrap_err();
        assert!(matches!(err, CryptoError::InvalidPassphrase));
    }

    #[test]
    fn encrypt_produces_unique_salts_nonces_and_ciphertexts() {
        let enc1 = encrypt(b"same-plaintext", b"same-passphrase").unwrap();
        let enc2 = encrypt(b"same-plaintext", b"same-passphrase").unwrap();
        assert_ne!(enc1, enc2);
        // Salt (20..36) and nonce (36..60) must differ
        assert_ne!(enc1[20..60], enc2[20..60]);
    }

    #[test]
    fn decrypt_rejects_tampered_data() {
        let passphrase = b"passphrase";
        let mut encrypted = encrypt(b"important secrets", passphrase).unwrap();

        // Tamper ciphertext
        let last = encrypted.len() - 1;
        encrypted[last] ^= 0xff;
        assert!(matches!(
            decrypt(&encrypted, passphrase),
            Err(CryptoError::InvalidPassphrase)
        ));
        encrypted[last] ^= 0xff;

        // Tamper reserved byte in header (AAD + format check)
        let mut tampered_hdr = encrypted.clone();
        tampered_hdr[7] = 1;
        assert!(matches!(
            decrypt(&tampered_hdr, passphrase),
            Err(CryptoError::InvalidFormat)
        ));

        // Tamper nonce in header (AAD check -> InvalidPassphrase)
        let mut tampered_nonce = encrypted.clone();
        tampered_nonce[40] ^= 0x01;
        assert!(matches!(
            decrypt(&tampered_nonce, passphrase),
            Err(CryptoError::InvalidPassphrase)
        ));

        // Tamper magic bytes
        let mut bad_magic = encrypted;
        bad_magic[0] = b'X';
        assert!(matches!(
            decrypt(&bad_magic, passphrase),
            Err(CryptoError::InvalidFormat)
        ));
    }

    #[test]
    fn empty_passphrase_rejected() {
        assert!(matches!(
            encrypt(b"data", b""),
            Err(CryptoError::EmptyPassphrase)
        ));
        assert!(matches!(
            decrypt(&[0u8; HEADER_LEN + TAG_LEN], b""),
            Err(CryptoError::EmptyPassphrase)
        ));
    }
}
