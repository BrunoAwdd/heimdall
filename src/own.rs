//! Skills whose publisher signs nothing: the operator reads one and signs that
//! exact version with their own key.
//!
//! The signature is a native one on `SKILL.md` that also covers every other
//! file of the folder, so any build of heim verifies it and it binds the skill
//! to the place it was installed in. It says that the operator accepted these
//! bytes. It says nothing about who wrote them.

use std::path::Path;

use ed25519_dalek::SigningKey;

use crate::crypto;
use crate::error::{Error, Result};
use crate::fetch::RemoteFile;
use crate::references::{MAX_REFERENCED_BYTES, valid_relative_path};
use crate::signature::{Cover, MAX_COVERS, MAX_SIG_BYTES, Scope, SigFile, SignPlan, sig_path};
use crate::trust_store::shown_up_to;
use crate::verifier::{Report, TrustState, Verifier};

pub const DOCUMENT: &str = "SKILL.md";
pub const SIGNATURE: &str = "SKILL.md.sig";

/// What one signature binds: the digest of every file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    document: String,
    covers: Vec<Cover>,
}

impl Content {
    /// Refuses files that the signature format cannot hold, because leaving
    /// one out would leave it unsigned.
    pub fn of(files: &[RemoteFile]) -> Result<Content> {
        let mut document = None;
        let mut covers = Vec::new();
        for f in files {
            let digest = crypto::sha256_hex(&f.bytes);
            if f.path == DOCUMENT {
                document = Some(digest);
                continue;
            }
            if !valid_relative_path(&f.path) {
                return Err(Error::Refused(format!(
                    "heim cannot sign a file with this name: `{}`",
                    shown_up_to(&f.path, 80)
                )));
            }
            if f.bytes.len() as u64 > MAX_REFERENCED_BYTES {
                return Err(Error::Refused(format!(
                    "`{}` is larger than {} MiB, the most heim signs",
                    f.path,
                    MAX_REFERENCED_BYTES / 1024 / 1024
                )));
            }
            covers.push(Cover {
                path: f.path.clone(),
                digest,
            });
        }
        covers.sort_by(|a, b| a.path.cmp(&b.path));
        // Each file is one line: its path, its digest and the field name.
        let size: usize = covers.iter().map(|c| c.path.len() + 82).sum();
        if covers.len() > MAX_COVERS || size > MAX_SIG_BYTES - 8 * 1024 {
            return Err(Error::Refused(format!(
                "it has {} files; one signature covers at most {MAX_COVERS}, fewer when their names are long",
                files.len()
            )));
        }
        let document = document.ok_or_else(|| Error::Refused(format!("it has no {DOCUMENT}")))?;
        Ok(Content { document, covers })
    }

    fn signed(sig: SigFile) -> Content {
        Content {
            document: sig.digest,
            covers: sig.covers,
        }
    }

    /// Digest of `SKILL.md`, which is what `heim revoke` records.
    pub fn document(&self) -> &str {
        &self.document
    }

    /// Identifies the version as a whole.
    pub fn digest(&self) -> String {
        let mut text = format!("{DOCUMENT} {}\n", self.document);
        for c in &self.covers {
            text.push_str(&format!("{} {}\n", c.path, c.digest));
        }
        crypto::sha256_hex(text.as_bytes())
    }

    /// `SKILL.md.sig` for a copy that will live in `dir`, whose parent must
    /// exist.
    pub fn sign(
        &self,
        key: &SigningKey,
        dir: &Path,
        now: u64,
        expires_at: Option<u64>,
    ) -> Result<SigFile> {
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
            return Err(Error::Refused(format!("{} is not a folder", dir.display())));
        };
        let parent = parent.canonicalize().map_err(|e| Error::io(parent, e))?;
        let document = parent.join(name).join(DOCUMENT);
        let scope = document
            .to_str()
            .filter(|p| !p.contains(['\n', '\r', '\0']))
            .map(|p| Scope::Path(p.to_owned()))
            .ok_or_else(|| Error::Refused("the folder has a name heim cannot sign".into()))?;
        let plan = SignPlan {
            sig_path: sig_path(&document),
            document,
            scope,
            digest: self.document.clone(),
            issued_at: now,
            expires_at,
            covers: self.covers.clone(),
        };
        Ok(plan.sign(key))
    }
}

fn signature_in(dir: &Path) -> Option<SigFile> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(dir.join(SIGNATURE))
        .and_then(|f| f.take(MAX_SIG_BYTES as u64 + 1).read_to_string(&mut text))
        .ok()?;
    SigFile::parse(&text).ok()
}

/// Identifies the signature in `dir`, to revoke that one alone.
pub fn signature_id(dir: &Path) -> Option<String> {
    signature_in(dir).map(|s| s.id())
}

/// The version the signature in `dir` names. Only meaningful once
/// [`verify_folder`] accepted that signature.
pub fn version_in(dir: &Path) -> Option<String> {
    signature_in(dir).map(|s| Content::signed(s).digest())
}

fn relative(dir: &Path, path: &Path) -> Option<String> {
    let parts: Option<Vec<&str>> = path
        .strip_prefix(dir)
        .ok()?
        .iter()
        .map(|p| p.to_str())
        .collect();
    parts.map(|p| p.join("/"))
}

/// The state of the folder as a whole. Unlike `heim verify SKILL.md`, a file
/// that was added counts as tampering.
pub fn verify_folder(native: &Verifier, dir: &Path) -> Report {
    let mut report = native.verify(&dir.join(DOCUMENT));
    report.path = dir.to_string_lossy().into_owned();
    if !matches!(
        report.state,
        TrustState::Trusted | TrustState::Revoked | TrustState::Expired
    ) {
        return report;
    }
    let covers = signature_in(dir).map(|s| s.covers).unwrap_or_default();
    let stranger = walkdir::WalkDir::new(dir)
        .sort_by_file_name()
        .into_iter()
        .find_map(|entry| {
            let Ok(entry) = entry else {
                return Some("a file that cannot be read".to_owned());
            };
            if entry.file_type().is_dir() {
                return None;
            }
            let name = relative(dir, entry.path());
            let known = entry.file_type().is_file()
                && name.as_deref().is_some_and(|n| {
                    n == DOCUMENT || n == SIGNATURE || covers.iter().any(|c| c.path == n)
                });
            let shown = name.unwrap_or_else(|| entry.path().to_string_lossy().into_owned());
            (!known).then(|| shown_up_to(&shown, 80))
        });
    if let Some(name) = stranger {
        report.state = TrustState::Tampered;
        report.detail = format!("`{name}` is not part of what you signed");
    }
    report
}

/// The state of one file in the folder `dir`, both as real paths.
pub fn verify_file(native: &Verifier, dir: &Path, file: &Path) -> Report {
    let mut report = native.verify(&dir.join(DOCUMENT));
    let name = relative(dir, file).unwrap_or_default();
    let covered = signature_in(dir).is_some_and(|s| s.covers.iter().any(|c| c.path == name));
    if name != DOCUMENT && !covered {
        return Report::new(
            file,
            TrustState::Unsigned,
            "it is in an installed skill, but not part of what you signed",
        );
    }
    report.path = file.to_string_lossy().into_owned();
    if name != DOCUMENT {
        report.detail = format!(
            "{} (covered by the signature of {})",
            report.detail,
            dir.join(DOCUMENT).display()
        );
    }
    report
}
