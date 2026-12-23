//! Deterministic, LLM-independent trust classification (RFC §7).
//!
//! `TRUSTED` is returned only at the very end of a chain of checks, each of
//! which defaults to a non-trusted state on any doubt.

use std::collections::HashMap;
use std::path::Path;

use ed25519_dalek::VerifyingKey;
use serde::Serialize;

use crate::crypto;
use crate::error::Result;
use crate::signature::{MAX_SIG_BYTES, SigFile, sig_path};
use crate::trust_store::{Revocations, TrustStore};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustState {
    Trusted,
    Unsigned,
    Tampered,
    UnknownSigner,
    Revoked,
    Expired,
    ScopeMismatch,
    Error,
}

impl TrustState {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustState::Trusted => "TRUSTED",
            TrustState::Unsigned => "UNSIGNED",
            TrustState::Tampered => "TAMPERED",
            TrustState::UnknownSigner => "UNKNOWN_SIGNER",
            TrustState::Revoked => "REVOKED",
            TrustState::Expired => "EXPIRED",
            TrustState::ScopeMismatch => "SCOPE_MISMATCH",
            TrustState::Error => "ERROR",
        }
    }

    /// Process exit code (RFC §10.1).
    pub fn exit_code(self) -> u8 {
        match self {
            TrustState::Trusted => 0,
            TrustState::Error => 1,
            TrustState::Unsigned => 10,
            TrustState::Tampered => 11,
            TrustState::UnknownSigner => 12,
            TrustState::Revoked => 13,
            TrustState::Expired => 14,
            TrustState::ScopeMismatch => 15,
        }
    }

    pub fn is_trusted(self) -> bool {
        self == TrustState::Trusted
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub path: String,
    pub state: TrustState,
    pub detail: String,
    pub digest: Option<String>,
    pub key_id: Option<String>,
    pub scope: Option<String>,
    pub expires_at: Option<u64>,
    /// Only for formats other than the native one: `oms` or `sigstore`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<&'static str>,
    /// The configured publisher that vouches for the content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Who the signature says signed: a certificate subject or an identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

impl Report {
    pub fn new(path: &Path, state: TrustState, detail: impl Into<String>) -> Report {
        Report {
            path: path.to_string_lossy().into_owned(),
            state,
            detail: detail.into(),
            digest: None,
            key_id: None,
            scope: None,
            expires_at: None,
            format: None,
            publisher: None,
            signer: None,
        }
    }
}

/// Outcome of every independent check on one document. Pure data: the
/// filesystem and clock are consulted before, never inside, `classify`.
#[derive(Debug, Clone, Copy)]
pub struct Checks {
    pub signer_known: bool,
    pub signature_valid: bool,
    pub digest_matches: bool,
    pub key_revoked: bool,
    pub document_revoked: bool,
    pub expired: bool,
    pub scope_permits: bool,
}

/// The decision procedure. `Trusted` is reachable only through the final arm,
/// i.e. only when every check passed.
pub fn classify(c: &Checks) -> TrustState {
    if !c.signer_known {
        TrustState::UnknownSigner
    } else if !c.signature_valid || !c.digest_matches {
        TrustState::Tampered
    } else if c.key_revoked || c.document_revoked {
        TrustState::Revoked
    } else if c.expired {
        TrustState::Expired
    } else if !c.scope_permits {
        TrustState::ScopeMismatch
    } else {
        TrustState::Trusted
    }
}

pub(crate) fn state_detail(state: TrustState) -> &'static str {
    match state {
        TrustState::Trusted => "valid signature from a recognized authority",
        TrustState::UnknownSigner => "signer is not a recognized authority",
        TrustState::Tampered => "signature or content does not match what was signed",
        TrustState::Revoked => "authorization or signing authority has been revoked",
        TrustState::Expired => "authorization has expired",
        TrustState::ScopeMismatch => "document is outside the authorized scope",
        TrustState::Unsigned => "no detached signature (.sig) found",
        TrustState::Error => "verification could not be completed",
    }
}

pub struct Verifier {
    authorities: HashMap<String, VerifyingKey>,
    revocations: Revocations,
    now: u64,
}

impl Verifier {
    pub fn new(
        authorities: HashMap<String, VerifyingKey>,
        revocations: Revocations,
        now: u64,
    ) -> Verifier {
        Verifier {
            authorities,
            revocations,
            now,
        }
    }

    /// Fails (and the caller must treat every document as non-trusted) if the
    /// trust store cannot be read in full or does not match its signed manifest.
    pub fn from_store(store: &TrustStore, now: u64) -> Result<Verifier> {
        let (authorities, revocations) = store.load_verified()?;
        Ok(Verifier::new(authorities, revocations, now))
    }

    pub fn verify(&self, doc: &Path) -> Report {
        use TrustState::*;

        let meta = match std::fs::metadata(doc) {
            Ok(m) => m,
            Err(e) => return Report::new(doc, Error, format!("cannot read document: {e}")),
        };
        if !meta.is_file() {
            return Report::new(doc, Error, "not a regular file");
        }
        let content = match std::fs::read(doc) {
            Ok(c) => c,
            Err(e) => return Report::new(doc, Error, format!("cannot read document: {e}")),
        };

        let sig_file = sig_path(doc);
        let sig_text = match std::fs::File::open(&sig_file) {
            Ok(f) => {
                use std::io::Read;
                let mut buf = Vec::new();
                // One byte past the limit is enough to detect oversize input.
                if let Err(e) = f.take(MAX_SIG_BYTES as u64 + 1).read_to_end(&mut buf) {
                    return Report::new(doc, Error, format!("cannot read signature: {e}"));
                }
                match String::from_utf8(buf) {
                    Ok(t) => t,
                    Err(_) => return Report::new(doc, Error, "signature file is not valid UTF-8"),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Report::new(doc, Unsigned, "no detached signature (.sig) found");
            }
            Err(e) => return Report::new(doc, Error, format!("cannot read signature: {e}")),
        };
        let sig = match SigFile::parse(&sig_text) {
            Ok(s) => s,
            Err(e) => return Report::new(doc, Error, e.to_string()),
        };

        let digest = crypto::sha256_hex(&content);
        let mut report = Report::new(doc, TrustState::Error, "");
        report.digest = Some(digest.clone());
        report.key_id = Some(sig.key_id.clone());
        report.scope = Some(sig.scope.render());
        report.expires_at = sig.expires_at;

        let key = self.authorities.get(&sig.key_id);
        let signature_valid =
            key.is_some_and(|k| crypto::verify(k, &sig.signed_message(), &sig.signature));
        // Files the signature also covers count as part of the signed content.
        // Only a genuine list is worth reading that many files for.
        let covers_problem = match signature_valid {
            true => sig.check_covers(doc).err(),
            false => None,
        };
        let checks = Checks {
            signer_known: key.is_some(),
            signature_valid,
            digest_matches: sig.digest == digest && covers_problem.is_none(),
            key_revoked: self.revocations.key_revoked(&sig.key_id),
            // What was authorized, or this one authorization of it.
            document_revoked: self.revocations.digest_revoked(&digest)
                || self.revocations.digest_revoked(&sig.id()),
            expired: sig.expires_at.is_some_and(|expires| self.now >= expires),
            scope_permits: sig.scope.permits(doc),
        };
        let state = classify(&checks);
        report.state = state;
        report.detail = match (&covers_problem, state) {
            (Some(why), TrustState::Tampered) if sig.digest == digest => {
                format!("a file covered by the signature does not match: {why}")
            }
            _ => state_detail(state).to_owned(),
        };
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_pass() -> Checks {
        Checks {
            signer_known: true,
            signature_valid: true,
            digest_matches: true,
            key_revoked: false,
            document_revoked: false,
            expired: false,
            scope_permits: true,
        }
    }

    /// Exhaustive over all 2^7 combinations: TRUSTED iff every check passes.
    #[test]
    fn trusted_if_and_only_if_every_check_passes() {
        for bits in 0u32..128 {
            let b = |i: u32| bits & (1 << i) != 0;
            let c = Checks {
                signer_known: b(0),
                signature_valid: b(1),
                digest_matches: b(2),
                key_revoked: b(3),
                document_revoked: b(4),
                expired: b(5),
                scope_permits: b(6),
            };
            let everything_ok = c.signer_known
                && c.signature_valid
                && c.digest_matches
                && !c.key_revoked
                && !c.document_revoked
                && !c.expired
                && c.scope_permits;
            assert_eq!(classify(&c) == TrustState::Trusted, everything_ok, "{c:?}");
            // And the first row of the table in docs/SPEC.md that applies.
            let table = [
                (!c.signer_known, TrustState::UnknownSigner),
                (!c.signature_valid, TrustState::Tampered),
                (!c.digest_matches, TrustState::Tampered),
                (c.key_revoked, TrustState::Revoked),
                (c.document_revoked, TrustState::Revoked),
                (c.expired, TrustState::Expired),
                (!c.scope_permits, TrustState::ScopeMismatch),
                (true, TrustState::Trusted),
            ];
            let row = table.iter().find(|(applies, _)| *applies).unwrap();
            assert_eq!(classify(&c), row.1, "{c:?}");
        }
        assert_eq!(classify(&all_pass()), TrustState::Trusted);
    }
}
