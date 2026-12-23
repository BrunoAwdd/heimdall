//! Detached signature format (`<document>.sig`) and signing workflow.
//!
//! The format is a strict, line-oriented, versioned text. The signed message is
//! `DOMAIN || header`, where `header` is the canonical rendering of every field
//! except the signature itself. The parser accepts exactly one spelling of each
//! field, so a given signature has exactly one valid byte representation.
//!
//! ```text
//! heimdall-signature v1
//! purpose: agent-instructions
//! scope: path:/abs/path/AGENTS.md
//! digest: sha256:<64 lowercase hex>
//! key-id: sha256:<64 lowercase hex>
//! issued-at: <unix seconds>
//! expires-at: none | <unix seconds>
//! signature: <base64 Ed25519 signature>
//! ```
//!
//! A signature that also covers files the document refers to (`sign
//! --cover-referenced`) uses version 2: the same fields plus one or more
//! `covers: <relative path> sha256:<hex>` lines (sorted, unique) between
//! `expires-at` and `signature`. Version 1 stays exactly as above; a verifier
//! that does not know version 2 rejects it, so nothing is silently ignored.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;

use crate::crypto;
use crate::error::{Error, Result};
use crate::trust_store::write_atomic;

pub const MAGIC: &str = "heimdall-signature v1";
pub const MAGIC_V2: &str = "heimdall-signature v2";
/// Enough for a whole skill with its resources.
pub const MAX_COVERS: usize = 512;
pub const PURPOSE: &str = "agent-instructions";
pub const MAX_SIG_BYTES: usize = 128 * 1024;
const SECONDS_PER_DAY: u64 = 86_400;

/// Where a signed document may be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Bound to the canonical absolute path of the document (default).
    /// Moving or cloning the document elsewhere requires a new signature.
    Path(String),
    /// Bound to the file name only. Portable across checkouts.
    Name(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    Path,
    Name,
}

/// Location a path scope binds to: the canonical parent directory plus the
/// file's own name. The final component is deliberately *not* resolved, so a
/// symlink under another name or in another repository cannot borrow the
/// authorization of the file it points to.
fn bound_path(doc: &Path) -> std::io::Result<PathBuf> {
    let name = doc.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name")
    })?;
    let parent = match doc.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok(parent.canonicalize()?.join(name))
}

/// Absolute on any supported system, so a signature made on one reads the same
/// on another (and is then a scope mismatch there, not a malformed file).
/// Accepts `/dir/file`, `C:\dir\file` and `\\server\share\file`, the latter
/// covering the `\\?\C:\...` form that `canonicalize` returns on Windows.
pub(crate) fn is_absolute_scope(path: &str) -> bool {
    match path.as_bytes() {
        [b'/', _, ..] => true,
        [b'\\', b'\\', _, ..] => true,
        [drive, b':', b'\\', ..] => drive.is_ascii_alphabetic(),
        _ => false,
    }
}

impl Scope {
    pub fn render(&self) -> String {
        match self {
            Scope::Path(p) => format!("path:{p}"),
            Scope::Name(n) => format!("name:{n}"),
        }
    }

    fn parse(value: &str) -> Result<Scope> {
        if let Some(path) = value.strip_prefix("path:") {
            if !is_absolute_scope(path) {
                return Err(bad("path scope must be an absolute path"));
            }
            Ok(Scope::Path(path.to_owned()))
        } else if let Some(name) = value.strip_prefix("name:") {
            if name.is_empty() || name.contains('/') {
                return Err(bad("name scope must be a bare file name"));
            }
            Ok(Scope::Name(name.to_owned()))
        } else {
            Err(bad("unknown scope kind"))
        }
    }

    /// Whether `doc` (an existing file) falls inside this scope.
    pub fn permits(&self, doc: &Path) -> bool {
        match self {
            Scope::Path(expected) => bound_path(doc)
                .ok()
                .and_then(|p| p.to_str().map(|s| s == expected))
                .unwrap_or(false),
            Scope::Name(expected) => doc
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n == expected)
                .unwrap_or(false),
        }
    }

    pub fn for_document(doc: &Path, kind: ScopeKind) -> Result<Scope> {
        match kind {
            ScopeKind::Path => {
                let canon = bound_path(doc).map_err(|e| Error::io(doc, e))?;
                let text = canon
                    .to_str()
                    .ok_or_else(|| Error::Refused("document path is not valid UTF-8".into()))?;
                if text.contains('\n') {
                    return Err(Error::Refused("document path contains a newline".into()));
                }
                Ok(Scope::Path(text.to_owned()))
            }
            ScopeKind::Name => {
                let name = doc
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| Error::Refused("document name is not valid UTF-8".into()))?;
                if name.contains('\n') {
                    return Err(Error::Refused("document name contains a newline".into()));
                }
                Ok(Scope::Name(name.to_owned()))
            }
        }
    }
}

/// A file next to the document whose content the signature also binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cover {
    /// Relative to the document's directory; normal components only.
    pub path: String,
    /// Lowercase hex SHA-256 of the file.
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigFile {
    pub scope: Scope,
    /// Lowercase hex SHA-256 of the full document content.
    pub digest: String,
    /// `sha256:<hex>` of the signer's public key.
    pub key_id: String,
    pub issued_at: u64,
    pub expires_at: Option<u64>,
    /// Empty for a version 1 signature.
    pub covers: Vec<Cover>,
    pub signature: [u8; 64],
}

fn bad(msg: &str) -> Error {
    Error::BadSignatureFile(msg.to_owned())
}

pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_hash(value: &str) -> Result<String> {
    let hex = value
        .strip_prefix("sha256:")
        .ok_or_else(|| bad("hash must be sha256:<hex>"))?;
    if !is_hex64(hex) {
        return Err(bad("hash must be 64 lowercase hex digits"));
    }
    Ok(hex.to_owned())
}

fn parse_u64(value: &str) -> Result<u64> {
    let n: u64 = value.parse().map_err(|_| bad("invalid integer"))?;
    if n.to_string() != value {
        return Err(bad("non-canonical integer"));
    }
    Ok(n)
}

impl SigFile {
    fn header(&self) -> String {
        let expires = self
            .expires_at
            .map_or_else(|| "none".to_owned(), |t| t.to_string());
        let magic = if self.covers.is_empty() {
            MAGIC
        } else {
            MAGIC_V2
        };
        let mut header = format!(
            "{magic}\npurpose: {PURPOSE}\nscope: {}\ndigest: sha256:{}\nkey-id: {}\nissued-at: {}\nexpires-at: {expires}\n",
            self.scope.render(),
            self.digest,
            self.key_id,
            self.issued_at,
        );
        for c in &self.covers {
            header.push_str(&format!("covers: {} sha256:{}\n", c.path, c.digest));
        }
        header
    }

    /// The exact bytes covered by the signature.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut msg = crypto::DOMAIN.to_vec();
        msg.extend_from_slice(self.header().as_bytes());
        msg
    }

    /// Identifies this authorization: these bytes, this scope, this moment.
    /// Taken from the signed part, so nobody without the key can give the same
    /// authorization another id.
    pub fn id(&self) -> String {
        crypto::sha256_hex(&self.signed_message())
    }

    pub fn to_text(&self) -> String {
        format!(
            "{}signature: {}\n",
            self.header(),
            crypto::b64_encode(&self.signature)
        )
    }

    pub fn parse(text: &str) -> Result<SigFile> {
        if text.len() > MAX_SIG_BYTES {
            return Err(bad("file too large"));
        }
        if text.contains('\r') || text.contains('\0') {
            return Err(bad("forbidden control character"));
        }
        let body = text
            .strip_suffix('\n')
            .ok_or_else(|| bad("missing final newline"))?;
        let lines: Vec<&str> = body.split('\n').collect();
        let v2 = match lines.first() {
            Some(&MAGIC) => false,
            Some(&MAGIC_V2) => true,
            _ => return Err(bad("unsupported format or version")),
        };
        let cover_count = if v2 {
            if lines.len() < 9 || lines.len() - 8 > MAX_COVERS {
                return Err(bad("unexpected number of lines"));
            }
            lines.len() - 8
        } else {
            if lines.len() != 8 {
                return Err(bad("unexpected number of lines"));
            }
            0
        };
        // The signature is always the last line.
        let sig_idx = 7 + cover_count;
        let field = |idx: usize, key: &str| -> Result<&str> {
            let value = lines[idx]
                .strip_prefix(key)
                .and_then(|r| r.strip_prefix(": "))
                .ok_or_else(|| Error::BadSignatureFile(format!("expected field `{key}`")))?;
            if value.is_empty() {
                return Err(Error::BadSignatureFile(format!("empty field `{key}`")));
            }
            Ok(value)
        };
        if field(1, "purpose")? != PURPOSE {
            return Err(bad("unsupported purpose"));
        }
        let scope = Scope::parse(field(2, "scope")?)?;
        let digest = parse_hash(field(3, "digest")?)?;
        let key_id = format!("sha256:{}", parse_hash(field(4, "key-id")?)?);
        let issued_at = parse_u64(field(5, "issued-at")?)?;
        let expires_at = match field(6, "expires-at")? {
            "none" => None,
            other => Some(parse_u64(other)?),
        };
        let mut covers = Vec::with_capacity(cover_count);
        for line in &lines[7..sig_idx] {
            let rest = line
                .strip_prefix("covers: ")
                .ok_or_else(|| bad("expected field `covers`"))?;
            let (path, hash) = rest
                .rsplit_once(" sha256:")
                .ok_or_else(|| bad("covers entry must be `<path> sha256:<hex>`"))?;
            if !crate::references::valid_relative_path(path) || !is_hex64(hash) {
                return Err(bad("invalid covers entry"));
            }
            if covers
                .last()
                .is_some_and(|prev: &Cover| prev.path.as_str() >= path)
            {
                return Err(bad("covers entries must be sorted and unique"));
            }
            covers.push(Cover {
                path: path.to_owned(),
                digest: hash.to_owned(),
            });
        }
        let raw = crypto::b64_decode(field(sig_idx, "signature")?)
            .map_err(|_| bad("signature is not canonical base64"))?;
        let signature: [u8; 64] = raw
            .as_slice()
            .try_into()
            .map_err(|_| bad("signature must be 64 bytes"))?;
        let sig = SigFile {
            scope,
            digest,
            key_id,
            issued_at,
            expires_at,
            covers,
            signature,
        };
        // One valid spelling: sorted, no duplicates.
        if sig.to_text() != text {
            return Err(bad("not in canonical form"));
        }
        Ok(sig)
    }

    /// Checks every covered file against the document's directory. Returns the
    /// path of the first file that is missing, outside the directory, or whose
    /// content changed.
    pub fn check_covers(&self, doc: &Path) -> std::result::Result<(), String> {
        if self.covers.is_empty() {
            return Ok(());
        }
        let dir = match doc.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let base = dir
            .canonicalize()
            .map_err(|_| "document directory is unreadable".to_owned())?;
        for c in &self.covers {
            let canonical = base
                .join(&c.path)
                .canonicalize()
                .map_err(|_| format!("{} is missing", c.path))?;
            if !canonical.starts_with(&base) {
                return Err(format!(
                    "{} resolves outside the document directory",
                    c.path
                ));
            }
            match crate::references::hash_file(&canonical) {
                Ok(Some((hex, _))) if hex == c.digest => {}
                Ok(_) | Err(_) => return Err(format!("{} changed", c.path)),
            }
        }
        Ok(())
    }
}

/// Path of the detached signature belonging to `doc` (`<doc>.sig`).
pub fn sig_path(doc: &Path) -> PathBuf {
    let mut name: OsString = doc.as_os_str().to_owned();
    name.push(".sig");
    PathBuf::from(name)
}

/// What the operator is about to authorize. Created before any key is touched
/// so the human can review exactly what will be signed.
#[derive(Debug, Clone)]
pub struct SignPlan {
    pub document: PathBuf,
    pub sig_path: PathBuf,
    pub scope: Scope,
    pub digest: String,
    pub issued_at: u64,
    pub expires_at: Option<u64>,
    pub covers: Vec<Cover>,
}

impl SignPlan {
    pub fn new(
        document: &Path,
        kind: ScopeKind,
        expires_in_days: Option<u64>,
        now: u64,
    ) -> Result<SignPlan> {
        let meta = std::fs::metadata(document).map_err(|e| Error::io(document, e))?;
        if !meta.is_file() {
            return Err(Error::Refused(format!(
                "{} is not a regular file",
                document.display()
            )));
        }
        let content = std::fs::read(document).map_err(|e| Error::io(document, e))?;
        let expires_at = match expires_in_days {
            None => None,
            Some(days) => Some(
                days.checked_mul(SECONDS_PER_DAY)
                    .and_then(|s| now.checked_add(s))
                    .ok_or_else(|| Error::Refused("expiry out of range".into()))?,
            ),
        };
        Ok(SignPlan {
            document: document.to_owned(),
            sig_path: sig_path(document),
            scope: Scope::for_document(document, kind)?,
            digest: crypto::sha256_hex(&content),
            issued_at: now,
            expires_at,
            covers: Vec::new(),
        })
    }

    /// Also binds these files (relative to the document's directory) into the
    /// signature. Digests are taken now, from what is on disk, and the list is
    /// sorted so the signature has one canonical spelling.
    pub fn with_covered_files(mut self, paths: &[String]) -> Result<SignPlan> {
        if paths.len() > MAX_COVERS {
            return Err(Error::Refused(format!(
                "at most {MAX_COVERS} referenced files can be covered"
            )));
        }
        let dir = match self.document.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let base = dir.canonicalize().map_err(|e| Error::io(dir, e))?;
        let mut covers = std::collections::BTreeMap::new();
        for rel in paths {
            if !crate::references::valid_relative_path(rel) {
                return Err(Error::Refused(format!("`{rel}` cannot be covered")));
            }
            let canonical = base
                .join(rel)
                .canonicalize()
                .map_err(|e| Error::io(&base.join(rel), e))?;
            if !canonical.starts_with(&base) {
                return Err(Error::Refused(format!(
                    "`{rel}` resolves outside the document directory"
                )));
            }
            match crate::references::hash_file(&canonical) {
                Ok(Some((hex, _))) => {
                    covers.insert(rel.clone(), hex);
                }
                _ => {
                    return Err(Error::Refused(format!(
                        "`{rel}` is not a regular file of at most {} bytes",
                        crate::references::MAX_REFERENCED_BYTES
                    )));
                }
            }
        }
        self.covers = covers
            .into_iter()
            .map(|(path, digest)| Cover { path, digest })
            .collect();
        Ok(self)
    }

    /// Signs exactly the digest captured in the plan, not whatever the file
    /// contains now: if it changed since review, verification reports TAMPERED.
    pub fn sign(&self, key: &SigningKey) -> SigFile {
        let mut sig = SigFile {
            scope: self.scope.clone(),
            digest: self.digest.clone(),
            key_id: crypto::key_id(&key.verifying_key()),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            covers: self.covers.clone(),
            signature: [0; 64],
        };
        sig.signature = crypto::sign(key, &sig.signed_message());
        sig
    }

    pub fn write(&self, sig: &SigFile) -> Result<()> {
        write_atomic(&self.sig_path, sig.to_text().as_bytes(), 0o644)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_scope_accepts_absolute_paths_of_every_platform() {
        for p in [
            "/home/a/AGENTS.md",
            r"C:\a\AGENTS.md",
            r"\\?\C:\a\AGENTS.md",
            r"\\server\share\AGENTS.md",
        ] {
            assert!(Scope::parse(&format!("path:{p}")).is_ok(), "{p}");
        }
        for p in [
            "",
            "/",
            "AGENTS.md",
            r"a\AGENTS.md",
            r"\a",
            "C:",
            "C:AGENTS.md",
        ] {
            assert!(Scope::parse(&format!("path:{p}")).is_err(), "{p}");
        }
    }
}
