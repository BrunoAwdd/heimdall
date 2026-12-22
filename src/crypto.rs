//! Thin wrappers over vetted primitives (Ed25519, SHA-256, OS CSPRNG).
//!
//! No cryptographic primitive is implemented here.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Domain-separation prefix prepended to every signed message.
pub const DOMAIN: &[u8] = b"HEIMDALL-SIGNATURE-V1\0";

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `sha256:<hex>` identifier derived from the raw public key bytes.
pub fn key_id(key: &VerifyingKey) -> String {
    format!("sha256:{}", sha256_hex(key.as_bytes()))
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Strict base64 decode: rejects anything that does not re-encode identically.
pub fn b64_decode(text: &str) -> Result<Vec<u8>> {
    let bytes = STANDARD
        .decode(text)
        .map_err(|e| Error::BadKey(format!("invalid base64: {e}")))?;
    if STANDARD.encode(&bytes) != text {
        return Err(Error::BadKey("non-canonical base64".into()));
    }
    Ok(bytes)
}

/// Generates a signing key from the operating system CSPRNG.
pub fn generate_signing_key() -> Result<SigningKey> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut_slice()).map_err(|e| Error::Entropy(e.to_string()))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn encode_private_key(key: &SigningKey) -> Zeroizing<String> {
    let seed = Zeroizing::new(key.to_bytes());
    Zeroizing::new(format!("{}\n", b64_encode(seed.as_slice())))
}

pub fn decode_private_key(text: &str) -> Result<SigningKey> {
    let raw = Zeroizing::new(b64_decode(text.trim_end_matches('\n'))?);
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        raw.as_slice()
            .try_into()
            .map_err(|_| Error::BadKey("private key must be 32 bytes".into()))?,
    );
    Ok(SigningKey::from_bytes(&seed))
}

pub fn encode_public_key(key: &VerifyingKey) -> String {
    format!("{}\n", b64_encode(key.as_bytes()))
}

pub fn decode_public_key(text: &str) -> Result<VerifyingKey> {
    let raw = b64_decode(text.trim_end_matches('\n'))?;
    let bytes: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| Error::BadKey("public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| Error::BadKey(e.to_string()))
}

pub fn sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    key.sign(message).to_bytes()
}

/// Strict verification (rejects small-order keys and malleable signatures).
pub fn verify(key: &VerifyingKey, message: &[u8], signature: &[u8; 64]) -> bool {
    let signature = Signature::from_bytes(signature);
    key.verify_strict(message, &signature).is_ok()
}
