//! Verification of content signed in formats other than Heimdall's own.
//!
//! The formats are opt-in twice: they are compiled in only with the `oms` or
//! `sigstore` feature, and used only when the operator asks with `--format`.
//! Whatever the format, the question is the same one native signatures answer,
//! so the outcome is decided by the same [`crate::verifier::classify`]: a
//! cryptographically valid signature from somebody the operator did not
//! configure as a publisher is UNKNOWN_SIGNER.

use std::path::{Path, PathBuf};

use crate::audit::{AuditReport, discover};
use crate::error::{Error, Result};
use crate::publisher::External;
use crate::signature::sig_path;
use crate::verifier::{Report, TrustState, Verifier};

/// Signature files looked for in a signed folder when none is named.
pub const OMS_FOLDER_SIGNATURES: [&str; 3] = ["skill.oms.sig", "plugin.oms.sig", "model.sig"];
/// Files at the top of a signed folder that may be there without being signed,
/// provided the signer declared them ignored. The specification also excludes
/// `.github`; it can hold agent instructions, so here it must be signed.
pub const MAY_BE_UNSIGNED: [&str; 3] = [".git", ".gitattributes", ".gitignore"];
const OMS_FILE_SUFFIXES: &[&str] = &[".oms.sig"];
const SIGSTORE_SUFFIXES: &[&str] = &[".sigstore.json", ".sigstore"];
#[cfg(feature = "oms")]
const MAX_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// OpenSSF Model Signing: a folder (or one file) and its manifest.
    Oms,
    /// A Sigstore bundle over one file.
    Sigstore,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Oms => "oms",
            Format::Sigstore => "sigstore",
        }
    }

    /// Fails with what to do when this binary was built without the format.
    pub fn require(self) -> Result<()> {
        let built = match self {
            Format::Oms => cfg!(feature = "oms"),
            Format::Sigstore => cfg!(feature = "sigstore"),
        };
        if built {
            return Ok(());
        }
        Err(Error::Refused(format!(
            "this build of heim cannot verify the `{0}` format; it needs a build with `--features {0}`",
            self.as_str()
        )))
    }
}

/// The signature file for `path` when the caller names none.
enum Located {
    Found(PathBuf),
    Missing(String),
    Ambiguous(String),
}

fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

fn locate(path: &Path, is_dir: bool, format: Format) -> Located {
    let candidates: Vec<PathBuf> = if is_dir {
        OMS_FOLDER_SIGNATURES.iter().map(|n| path.join(n)).collect()
    } else {
        let suffixes = match format {
            Format::Oms => OMS_FILE_SUFFIXES,
            Format::Sigstore => SIGSTORE_SUFFIXES,
        };
        let with = |suffix: &&str| {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            PathBuf::from(name)
        };
        suffixes.iter().map(with).collect()
    };
    let names = |paths: &[PathBuf]| {
        let of = |p: &PathBuf| p.file_name().map(|n| n.to_string_lossy().into_owned());
        paths.iter().filter_map(of).collect::<Vec<_>>().join(", ")
    };
    let found: Vec<PathBuf> = candidates.iter().filter(|p| exists(p)).cloned().collect();
    match found.as_slice() {
        [one] => Located::Found(one.clone()),
        [] => {
            let parent = path.parent().filter(|_| !is_dir && format == Format::Oms);
            Located::Missing(match parent.filter(|p| folder_is_signed(p)) {
                Some(dir) => format!(
                    "the signature covers the whole folder: verify {} instead",
                    dir.display()
                ),
                None => format!(
                    "no {} signature found ({})",
                    format.as_str(),
                    names(&candidates)
                ),
            })
        }
        many => Located::Ambiguous(format!(
            "more than one signature file ({}): choose one with --signature",
            names(many)
        )),
    }
}

fn folder_is_signed(dir: &Path) -> bool {
    OMS_FOLDER_SIGNATURES.iter().any(|n| exists(&dir.join(n)))
}

/// Verifies content against the publishers of a trust store that passed its
/// own checks.
pub struct ExternalVerifier {
    trust: External,
    now: u64,
}

impl ExternalVerifier {
    pub fn new(trust: External, now: u64) -> ExternalVerifier {
        ExternalVerifier { trust, now }
    }

    /// Never fails: every problem is a state other than TRUSTED.
    pub fn verify(&self, path: &Path, format: Format, signature: Option<&Path>) -> Report {
        let mut report = Report::new(path, TrustState::Error, "");
        report.format = Some(format.as_str());
        let (state, detail) = self
            .check(path, format, signature, &mut report)
            .unwrap_or_else(|why| (TrustState::Error, why));
        report.state = state;
        report.detail = detail;
        report
    }

    fn check(
        &self,
        path: &Path,
        format: Format,
        signature: Option<&Path>,
        report: &mut Report,
    ) -> std::result::Result<(TrustState, String), String> {
        format.require().map_err(|e| e.to_string())?;
        let real = path
            .canonicalize()
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let is_dir = real.is_dir();
        if !is_dir && !real.is_file() {
            return Err("not a regular file or a folder".into());
        }
        if is_dir && format == Format::Sigstore {
            return Err(
                "a Sigstore bundle covers one file; for a signed folder use --format oms".into(),
            );
        }
        let signature = match signature {
            Some(s) => s.to_owned(),
            None => match locate(&real, is_dir, format) {
                Located::Found(p) => p,
                Located::Missing(why) => return Ok((TrustState::Unsigned, why)),
                Located::Ambiguous(why) => return Err(why),
            },
        };
        self.dispatch(&real, is_dir, format, &signature, report)
    }

    #[cfg(not(feature = "oms"))]
    fn dispatch(
        &self,
        _: &Path,
        _: bool,
        format: Format,
        _: &Path,
        _: &mut Report,
    ) -> std::result::Result<(TrustState, String), String> {
        let _ = (&self.trust, self.now);
        Err(format!("the `{}` format is not available", format.as_str()))
    }

    /// Audits `root`: every folder with an OMS signature is verified as a
    /// whole, and every instruction document outside them must verify by
    /// itself, natively (when `native` is given) or with a Sigstore bundle.
    /// A document nothing vouches for is UNSIGNED, so asking for more formats
    /// never hides one. Folders in `installed` (`heim add`) are verified as a
    /// whole whatever the formats.
    pub fn audit(
        &self,
        root: &Path,
        native: Option<&Verifier>,
        formats: &[Format],
        installed: &[PathBuf],
    ) -> Result<AuditReport> {
        for f in formats {
            f.require()?;
        }
        let mut folders = signed_folders(root)?;
        if !formats.contains(&Format::Oms) {
            folders.retain(|d| d.canonicalize().is_ok_and(|real| installed.contains(&real)));
        }
        let mut results: Vec<Report> = folders
            .iter()
            .map(|d| self.verify(d, Format::Oms, None))
            .collect();
        for doc in discover(root)? {
            // The folder's report covers it. A document that is not part of
            // the signed manifest makes that report TAMPERED.
            if folders.iter().any(|d| doc.starts_with(d)) {
                continue;
            }
            let bundled = || {
                formats.contains(&Format::Sigstore)
                    && !matches!(locate(&doc, false, Format::Sigstore), Located::Missing(_))
            };
            results.push(match native {
                Some(v) if exists(&sig_path(&doc)) => v.verify(&doc),
                _ if bundled() => self.verify(&doc, Format::Sigstore, None),
                Some(v) => v.verify(&doc),
                None => Report::new(
                    &doc,
                    TrustState::Unsigned,
                    "no signature found in the formats asked for",
                ),
            });
        }
        results.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(AuditReport {
            root: root.to_string_lossy().into_owned(),
            results,
        })
    }
}

/// Folders under `root` holding an OMS signature. Like [`discover`], skips
/// `.git` and does not follow symlinks.
fn signed_folders(root: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| !(e.file_type().is_dir() && e.file_name() == ".git"));
    for entry in walker {
        let entry = entry.map_err(|e| Error::Refused(format!("{}: {e}", root.display())))?;
        if entry.file_type().is_dir() && folder_is_signed(entry.path()) {
            found.push(entry.into_path());
        }
    }
    Ok(found)
}

#[cfg(feature = "oms")]
mod decide {
    use std::fs;
    use std::io::Read;
    use std::path::Path;

    use super::{ExternalVerifier, Format, MAX_BUNDLE_BYTES};
    use crate::oms;
    use crate::publisher::Publisher;
    use crate::trust_store::shown_up_to;
    use crate::verifier::{Checks, Report, TrustState, classify, state_detail};

    /// What the cryptography established about a signature. It still
    /// authorizes nothing.
    pub(crate) struct Evidence<'a> {
        /// Configured publishers the signer matches; empty for a stranger.
        pub publishers: Vec<&'a Publisher>,
        /// Who the signature says signed.
        pub signer: String,
        /// `sha256:<SPKI hash>` of the signing key, then of its issuers.
        pub key_ids: Vec<String>,
        pub signature_valid: bool,
        /// Why the certificate is outside its validity, if it is.
        pub expired: Option<String>,
    }

    /// What the signature covers, compared with what is on disk.
    pub(crate) struct Content {
        /// Hex digest that identifies the content.
        pub digest: String,
        pub signed_name: Option<String>,
        /// Hex SHA-256 of every covered file, to look up in the revocations.
        pub files: Vec<String>,
        pub mismatch: Option<String>,
        pub note: Option<String>,
    }

    impl ExternalVerifier {
        pub(super) fn dispatch(
            &self,
            path: &Path,
            is_dir: bool,
            format: Format,
            signature: &Path,
            report: &mut Report,
        ) -> Result<(TrustState, String), String> {
            let text = match read_bundle(signature) {
                Ok(t) => t,
                Err(None) => return Ok((TrustState::Unsigned, "no signature file found".into())),
                Err(Some(why)) => return Err(why),
            };
            match format {
                Format::Oms => {
                    let bundle = oms::Bundle::parse(&text)?;
                    let evidence = self.oms_evidence(&bundle, &text)?;
                    if let Some(verdict) = self.stranger_or_forged(&evidence, report) {
                        return Ok(verdict);
                    }
                    // Only now is the payload somebody's statement.
                    let statement = oms::Statement::parse(&bundle.payload)?;
                    let nested = |dir: &Path, sig: &Path| {
                        let r = self.verify(dir, Format::Oms, Some(sig));
                        r.state == TrustState::Trusted
                    };
                    let content = statement.compare(path, is_dir, signature, &nested)?;
                    Ok(self.verdict(path, &evidence, content, report))
                }
                Format::Sigstore => self.check_sigstore(path, &text, report),
            }
        }

        fn oms_evidence(
            &self,
            bundle: &oms::Bundle,
            #[cfg_attr(not(feature = "sigstore"), allow(unused_variables))] text: &str,
        ) -> Result<Evidence<'_>, String> {
            match &bundle.material {
                oms::Material::Key { hint } => {
                    oms::key_evidence(bundle, hint, &self.trust.publishers)
                }
                oms::Material::Chain(chain) => {
                    oms::chain_evidence(bundle, chain, &self.trust.publishers, self.now)
                }
                #[cfg(feature = "sigstore")]
                oms::Material::Sigstore => {
                    let digest = oms::Statement::parse(&bundle.payload)?.digest;
                    crate::sigstore::evidence_for_digest(text, &digest, &self.trust, self.now)
                }
                #[cfg(not(feature = "sigstore"))]
                oms::Material::Sigstore => {
                    Format::Sigstore.require().map_err(|e| e.to_string())?;
                    Err("not available".into())
                }
            }
        }

        #[cfg(feature = "sigstore")]
        fn check_sigstore(
            &self,
            path: &Path,
            text: &str,
            report: &mut Report,
        ) -> Result<(TrustState, String), String> {
            let bytes = fs::read(path).map_err(|e| format!("cannot read the file: {e}"))?;
            let digest = crate::crypto::sha256_hex(&bytes);
            report.digest = Some(digest.clone());
            let evidence = crate::sigstore::evidence_for_file(text, &bytes, &self.trust, self.now)?;
            if let Some(verdict) = self.stranger_or_forged(&evidence, report) {
                return Ok(verdict);
            }
            let content = Content {
                files: vec![digest.clone()],
                digest,
                signed_name: None,
                mismatch: None,
                note: None,
            };
            Ok(self.verdict(path, &evidence, content, report))
        }

        #[cfg(not(feature = "sigstore"))]
        fn check_sigstore(
            &self,
            _: &Path,
            _: &str,
            _: &mut Report,
        ) -> Result<(TrustState, String), String> {
            Err("not available".into())
        }

        /// Ends early, before believing anything in the payload, when the
        /// signer is not configured or the signature is not theirs.
        fn stranger_or_forged(
            &self,
            evidence: &Evidence<'_>,
            report: &mut Report,
        ) -> Option<(TrustState, String)> {
            let signer = shown_up_to(&evidence.signer, 160);
            report.key_id = evidence.key_ids.first().cloned();
            report.signer = Some(signer.clone());
            let Some(first) = evidence.publishers.first() else {
                return Some((
                    TrustState::UnknownSigner,
                    format!("signed by `{signer}`, which is not a configured publisher"),
                ));
            };
            report.publisher = Some(first.name.clone());
            (!evidence.signature_valid).then(|| {
                (
                    TrustState::Tampered,
                    format!(
                        "the content or the signature changed after publisher `{}` signed",
                        first.name
                    ),
                )
            })
        }

        fn verdict(
            &self,
            path: &Path,
            evidence: &Evidence<'_>,
            content: Content,
            report: &mut Report,
        ) -> (TrustState, String) {
            let revocations = &self.trust.revocations;
            let name = content.signed_name.as_deref();
            let scope = evidence
                .publishers
                .iter()
                .find_map(|p| p.permits(path, name, &content.digest).map(|s| (*p, s)));
            if let Some((publisher, scope)) = scope {
                report.publisher = Some(publisher.name.clone());
                report.scope = Some(scope.render());
            }
            let state = classify(&Checks {
                signer_known: !evidence.publishers.is_empty(),
                signature_valid: evidence.signature_valid,
                digest_matches: content.mismatch.is_none(),
                key_revoked: evidence.key_ids.iter().any(|k| revocations.key_revoked(k)),
                document_revoked: revocations.digest_revoked(&content.digest)
                    || content.files.iter().any(|d| revocations.digest_revoked(d)),
                expired: evidence.expired.is_some(),
                scope_permits: scope.is_some(),
            });
            report.digest = Some(content.digest);
            let publisher = report.publisher.as_deref().unwrap_or("?");
            let detail = match state {
                TrustState::Trusted => format!(
                    "valid signature from publisher `{publisher}`{}",
                    content.note.map(|n| format!("; {n}")).unwrap_or_default()
                ),
                TrustState::Tampered => content.mismatch.unwrap_or_default(),
                TrustState::Expired => evidence.expired.clone().unwrap_or_default(),
                TrustState::ScopeMismatch => format!(
                    "publisher `{publisher}` is not authorized for this name, place or version{}",
                    name.map(|n| format!(" (signed as `{}`)", shown_up_to(n, 40)))
                        .unwrap_or_default()
                ),
                other => state_detail(other).to_owned(),
            };
            (state, detail)
        }
    }

    /// `Err(None)` when there is no such file.
    fn read_bundle(path: &Path) -> Result<String, Option<String>> {
        let failed = |e: std::io::Error| {
            (e.kind() != std::io::ErrorKind::NotFound)
                .then(|| format!("cannot read the signature: {e}"))
        };
        let file = fs::File::open(path).map_err(failed)?;
        let mut bytes = Vec::new();
        file.take(MAX_BUNDLE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(failed)?;
        if bytes.len() as u64 > MAX_BUNDLE_BYTES {
            return Err(Some("the signature file is too large".into()));
        }
        String::from_utf8(bytes).map_err(|_| Some("the signature file is not valid UTF-8".into()))
    }
}

#[cfg(feature = "oms")]
pub(crate) use decide::{Content, Evidence};
