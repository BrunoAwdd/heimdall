//! Signed manifest of the trust store.
//!
//! The manifest records the hash of `trust/public.key`, the hash of
//! `trust/revocations.json` (or that it is absent) and the exact set of files
//! in `trust/authorities/` with their hashes. It is signed by the authority
//! key, so changing any of those files without the key passphrase leaves a
//! store that no longer matches its manifest.
//!
//! What this does NOT do (see docs/THREAT-MODEL.md): an attacker who replaces
//! the whole authority (new keypair, new manifest) or restores an older, valid
//! manifest together with the older files is not detected by the manifest.
//! Nothing in user-writable storage can anchor against that; the optional
//! root-owned [`crate::anchor`] does.
//!
//! Text format (exactly one valid spelling, like `.sig` files):
//!
//! ```text
//! heimdall-store-manifest v1
//! sequence: 3
//! authority: sha256:<key id hex>
//! public-key: sha256:<hex of public.key bytes>
//! revocations: sha256:<hex>            (or `absent`)
//! authority-file: <name> sha256:<hex>  (zero or more, sorted by name)
//! signature: <base64, 64 bytes>
//! ```
//!
//! The signature covers `DOMAIN || every line before the signature line`.

use std::collections::BTreeMap;

use crate::crypto;
use crate::error::{Error, Result};

pub const MAGIC: &str = "heimdall-store-manifest v1";
/// Domain separation: a manifest signature can never be a document signature.
pub const DOMAIN: &[u8] = b"HEIMDALL-MANIFEST-V1\0";
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_AUTHORITY_FILES: usize = 1024;

/// What is on disk, read once. The same bytes are hashed for the comparison
/// and parsed for use, so there is no window between checking and using.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub public_key: Vec<u8>,
    pub revocations: Option<Vec<u8>>,
    pub authority_files: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub sequence: u64,
    /// Key id (`sha256:<hex>`) of the signing authority.
    pub authority: String,
    pub public_key: String,
    pub revocations: Option<String>,
    pub authority_files: BTreeMap<String, String>,
    pub signature: [u8; 64],
}

fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn is_valid_file_name(name: &str) -> bool {
    valid_file_name(name)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Snapshot {
    /// An unsigned manifest describing this snapshot.
    pub fn describe(&self, sequence: u64, authority: &str) -> Manifest {
        Manifest {
            sequence,
            authority: authority.to_owned(),
            public_key: crypto::sha256_hex(&self.public_key),
            revocations: self.revocations.as_deref().map(crypto::sha256_hex),
            authority_files: self
                .authority_files
                .iter()
                .map(|(n, b)| (n.clone(), crypto::sha256_hex(b)))
                .collect(),
            signature: [0u8; 64],
        }
    }

    /// Human-readable differences between this snapshot and `m`; empty when
    /// they agree.
    pub fn differences(&self, m: &Manifest) -> Vec<String> {
        let mut out = Vec::new();
        if crypto::sha256_hex(&self.public_key) != m.public_key {
            out.push("trust/public.key changed".to_owned());
        }
        match (&self.revocations, &m.revocations) {
            (None, None) => {}
            (Some(b), Some(h)) => {
                if crypto::sha256_hex(b) != *h {
                    out.push("trust/revocations.json changed".to_owned());
                }
            }
            (None, Some(_)) => out.push("trust/revocations.json was removed".to_owned()),
            (Some(_), None) => out.push("trust/revocations.json was added".to_owned()),
        }
        for (name, bytes) in &self.authority_files {
            match m.authority_files.get(name) {
                None => out.push(format!("trust/authorities/{name} was added")),
                Some(h) if *h != crypto::sha256_hex(bytes) => {
                    out.push(format!("trust/authorities/{name} changed"))
                }
                Some(_) => {}
            }
        }
        for name in m.authority_files.keys() {
            if !self.authority_files.contains_key(name) {
                out.push(format!("trust/authorities/{name} was removed"));
            }
        }
        out
    }
}

impl Manifest {
    /// The signed part: every line except `signature:`.
    pub fn body(&self) -> String {
        let mut s = format!(
            "{MAGIC}\nsequence: {}\nauthority: {}\npublic-key: sha256:{}\nrevocations: {}\n",
            self.sequence,
            self.authority,
            self.public_key,
            match &self.revocations {
                Some(h) => format!("sha256:{h}"),
                None => "absent".to_owned(),
            }
        );
        for (name, h) in &self.authority_files {
            s.push_str(&format!("authority-file: {name} sha256:{h}\n"));
        }
        s
    }

    pub fn signed_message(&self) -> Vec<u8> {
        let mut m = DOMAIN.to_vec();
        m.extend_from_slice(self.body().as_bytes());
        m
    }

    pub fn to_text(&self) -> String {
        format!(
            "{}signature: {}\n",
            self.body(),
            crypto::b64_encode(&self.signature)
        )
    }

    pub fn sign(mut self, key: &ed25519_dalek::SigningKey) -> Manifest {
        self.signature = crypto::sign(key, &self.signed_message());
        self
    }

    pub fn parse(text: &str) -> Result<Manifest> {
        let bad = |m: &str| Error::StoreIntegrity(format!("malformed manifest: {m}"));
        if text.len() > MAX_MANIFEST_BYTES {
            return Err(bad("too large"));
        }
        if text.contains('\r') || text.contains('\0') || !text.ends_with('\n') {
            return Err(bad("not canonical text"));
        }
        let mut lines = text[..text.len() - 1].split('\n');
        if lines.next() != Some(MAGIC) {
            return Err(bad("unknown format or version"));
        }
        let mut field = |key: &str| -> Result<String> {
            let line = lines.next().ok_or_else(|| bad("truncated"))?;
            line.strip_prefix(&format!("{key}: "))
                .map(str::to_owned)
                .ok_or_else(|| bad(&format!("expected `{key}:`")))
        };
        let sequence_text = field("sequence")?;
        let sequence: u64 = sequence_text
            .parse()
            .map_err(|_| bad("sequence is not a number"))?;
        let authority = field("authority")?;
        let public_key = field("public-key")?
            .strip_prefix("sha256:")
            .filter(|h| is_hex64(h))
            .map(str::to_owned)
            .ok_or_else(|| bad("public-key must be sha256:<hex>"))?;
        let revocations = match field("revocations")?.as_str() {
            "absent" => None,
            other => Some(
                other
                    .strip_prefix("sha256:")
                    .filter(|h| is_hex64(h))
                    .map(str::to_owned)
                    .ok_or_else(|| bad("revocations must be sha256:<hex> or absent"))?,
            ),
        };
        let mut authority_files = BTreeMap::new();
        let mut signature = None;
        for line in lines.by_ref() {
            if let Some(rest) = line.strip_prefix("authority-file: ") {
                if authority_files.len() >= MAX_AUTHORITY_FILES {
                    return Err(bad("too many authority files"));
                }
                let (name, hash) = rest
                    .split_once(" sha256:")
                    .ok_or_else(|| bad("authority-file line"))?;
                if !valid_file_name(name) || !is_hex64(hash) {
                    return Err(bad("authority-file entry"));
                }
                authority_files.insert(name.to_owned(), hash.to_owned());
            } else if let Some(b64) = line.strip_prefix("signature: ") {
                let raw = crypto::b64_decode(b64).map_err(|_| bad("signature encoding"))?;
                signature = Some(
                    <[u8; 64]>::try_from(raw.as_slice()).map_err(|_| bad("signature length"))?,
                );
                break;
            } else {
                return Err(bad("unexpected line"));
            }
        }
        if lines.next().is_some() {
            return Err(bad("data after the signature"));
        }
        let manifest = Manifest {
            sequence,
            authority,
            public_key,
            revocations,
            authority_files,
            signature: signature.ok_or_else(|| bad("missing signature"))?,
        };
        // Exactly one valid spelling: sorting, duplicates, leading zeros...
        if manifest.to_text() != text {
            return Err(bad("not in canonical form"));
        }
        Ok(manifest)
    }
}
