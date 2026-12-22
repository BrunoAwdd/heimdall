//! Passphrase-protected private key file (format v2).
//!
//! ```text
//! heimdall-private-key v2
//! kdf: argon2id m=<KiB> t=<passes> p=<lanes>
//! salt: <base64, 16 bytes>
//! nonce: <base64, 24 bytes>
//! ciphertext: <base64, 32-byte seed + 16-byte tag>
//! ```
//!
//! The seed is sealed with XChaCha20-Poly1305 under a key derived with Argon2id.
//! Every line before `ciphertext:` is authenticated as associated data, so the
//! KDF parameters, salt and nonce cannot be altered without breaking decryption.
//! A wrong passphrase and a corrupted file are indistinguishable by design.
//!
//! The legacy (v1) format is a single line of base64 holding the plain seed.
//! It is recognized only so it can be migrated; it is never used to sign.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::crypto;
use crate::error::{Error, Result};

pub const MAGIC: &str = "heimdall-private-key v2";
const AAD_DOMAIN: &[u8] = b"HEIMDALL-PRIVATE-KEY-V2\0";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const SEED_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// Refuse files that would make the KDF allocate absurd memory or time.
const MAX_M_KIB: u32 = 1 << 20; // 1 GiB
const MAX_T: u32 = 16;
const MAX_P: u32 = 16;
pub const MIN_PASSPHRASE_CHARS: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// Used when the CLI creates or re-encrypts a key (64 MiB, 3 passes).
    pub const STRONG: KdfParams = KdfParams {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };
    /// Cheap parameters for the test suite only. Never used by the CLI.
    pub const FAST_UNSAFE: KdfParams = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
    };

    fn check(self) -> Result<Params> {
        if self.m_kib > MAX_M_KIB || self.t > MAX_T || self.p > MAX_P {
            return Err(bad("KDF parameters exceed the supported limits"));
        }
        Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|_| bad("invalid KDF parameters"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Encrypted,
    /// Plain base64 seed (pre-0.3 releases).
    Legacy,
    Unknown,
}

fn bad(msg: &str) -> Error {
    Error::BadKey(format!("private key file: {msg}"))
}

pub fn detect(text: &str) -> Format {
    if text.starts_with(MAGIC) {
        Format::Encrypted
    } else if let Some(line) = text.strip_suffix('\n')
        && !line.contains('\n')
        && crypto::b64_decode(line).is_ok_and(|b| b.len() == SEED_LEN)
    {
        Format::Legacy
    } else {
        Format::Unknown
    }
}

/// Decodes a legacy plain-seed file.
pub fn read_legacy(text: &str) -> Result<Zeroizing<[u8; SEED_LEN]>> {
    if detect(text) != Format::Legacy {
        return Err(bad("not a legacy plaintext key"));
    }
    let raw = Zeroizing::new(crypto::b64_decode(text.trim_end_matches('\n'))?);
    let seed: [u8; SEED_LEN] = raw
        .as_slice()
        .try_into()
        .map_err(|_| bad("seed must be 32 bytes"))?;
    Ok(Zeroizing::new(seed))
}

fn derive(passphrase: &[u8], salt: &[u8], params: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.check()?);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, key.as_mut_slice())
        .map_err(|_| bad("key derivation failed"))?;
    Ok(key)
}

fn header(params: KdfParams, salt: &[u8], nonce: &[u8]) -> String {
    format!(
        "{MAGIC}\nkdf: argon2id m={} t={} p={}\nsalt: {}\nnonce: {}\n",
        params.m_kib,
        params.t,
        params.p,
        crypto::b64_encode(salt),
        crypto::b64_encode(nonce)
    )
}

fn aad(header: &str) -> Vec<u8> {
    let mut v = AAD_DOMAIN.to_vec();
    v.extend_from_slice(header.as_bytes());
    v
}

pub fn encrypt(seed: &[u8; SEED_LEN], passphrase: &[u8], params: KdfParams) -> Result<String> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|e| Error::Entropy(e.to_string()))?;
    getrandom::fill(&mut nonce).map_err(|e| Error::Entropy(e.to_string()))?;
    let key = derive(passphrase, &salt, params)?;
    let head = header(params, &salt, &nonce);

    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let mut buf = Zeroizing::new(Vec::with_capacity(SEED_LEN + TAG_LEN));
    buf.extend_from_slice(seed);
    cipher
        .encrypt_in_place(&XNonce::from(nonce), &aad(&head), &mut *buf)
        .map_err(|_| bad("encryption failed"))?;
    Ok(format!("{head}ciphertext: {}\n", crypto::b64_encode(&buf)))
}

struct Parsed {
    params: KdfParams,
    salt: Vec<u8>,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
    header: String,
}

fn field<'a>(line: &'a str, key: &str) -> Result<&'a str> {
    line.strip_prefix(key)
        .and_then(|r| r.strip_prefix(": "))
        .filter(|v| !v.is_empty())
        .ok_or_else(|| bad("unexpected field layout"))
}

fn canonical_u32(text: &str) -> Result<u32> {
    let n: u32 = text.parse().map_err(|_| bad("invalid integer"))?;
    if n.to_string() != text {
        return Err(bad("non-canonical integer"));
    }
    Ok(n)
}

fn parse(text: &str) -> Result<Parsed> {
    if text.len() > 1024 || text.contains('\r') || text.contains('\0') {
        return Err(bad("unexpected size or control character"));
    }
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| bad("missing final newline"))?;
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() != 5 || lines[0] != MAGIC {
        return Err(bad("unsupported format or layout"));
    }
    let kdf = field(lines[1], "kdf")?
        .strip_prefix("argon2id ")
        .ok_or_else(|| bad("unsupported KDF"))?;
    let parts: Vec<&str> = kdf.split(' ').collect();
    let [m, t, p] = parts.as_slice() else {
        return Err(bad("unexpected KDF parameters"));
    };
    let params = KdfParams {
        m_kib: canonical_u32(m.strip_prefix("m=").ok_or_else(|| bad("missing m"))?)?,
        t: canonical_u32(t.strip_prefix("t=").ok_or_else(|| bad("missing t"))?)?,
        p: canonical_u32(p.strip_prefix("p=").ok_or_else(|| bad("missing p"))?)?,
    };
    let salt = crypto::b64_decode(field(lines[2], "salt")?)?;
    if salt.len() != SALT_LEN {
        return Err(bad("salt must be 16 bytes"));
    }
    let nonce: [u8; NONCE_LEN] = crypto::b64_decode(field(lines[3], "nonce")?)?
        .as_slice()
        .try_into()
        .map_err(|_| bad("nonce must be 24 bytes"))?;
    let ciphertext = crypto::b64_decode(field(lines[4], "ciphertext")?)?;
    if ciphertext.len() != SEED_LEN + TAG_LEN {
        return Err(bad("ciphertext has the wrong length"));
    }
    let header = format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], lines[3]);
    Ok(Parsed {
        params,
        salt,
        nonce,
        ciphertext,
        header,
    })
}

/// Decrypts a v2 key file. Any failure, including a wrong passphrase, yields
/// the same error.
pub fn decrypt(text: &str, passphrase: &[u8]) -> Result<Zeroizing<[u8; SEED_LEN]>> {
    let parsed = parse(text)?;
    let key = derive(passphrase, &parsed.salt, parsed.params)?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let mut buf = Zeroizing::new(parsed.ciphertext.clone());
    cipher
        .decrypt_in_place(&XNonce::from(parsed.nonce), &aad(&parsed.header), &mut *buf)
        .map_err(|_| {
            Error::BadKey("wrong passphrase, or the private key file is corrupted".into())
        })?;
    let seed: [u8; SEED_LEN] = buf
        .as_slice()
        .try_into()
        .map_err(|_| bad("seed must be 32 bytes"))?;
    Ok(Zeroizing::new(seed))
}
