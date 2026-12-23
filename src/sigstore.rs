//! Offline verification of Sigstore bundles.
//!
//! All of the evidence is checked by the `sigstore-verify` crate against the
//! trusted root the operator imported: certificate chain, certificate
//! transparency timestamp, authenticated signing time, transparency log
//! inclusion and checkpoint, and the signature itself. Nothing is skipped and
//! nothing is fetched. What Heimdall adds is authorization: the identity and
//! its issuer must be a configured publisher, and the root must be recent
//! enough for the limit the operator set.

use sigstore_verify::crypto::{CertificateInfo, parse_certificate_info};
use sigstore_verify::trust_root::TrustedRoot;
use sigstore_verify::types::{Artifact, Bundle, Sha256Hash, SignatureContent};
use sigstore_verify::{CertificateError, Error, VerificationPolicy, Verifier};

use crate::crypto;
use crate::external::Evidence;
use crate::publisher::{External, Method, Publisher, SigstoreRoot};
use crate::trust_store::shown_up_to;

type Checked<T> = Result<T, String>;

/// What the prompt shows about a trusted root before it is imported.
#[derive(Debug)]
pub struct RootInfo {
    pub certificate_authorities: usize,
    pub transparency_logs: usize,
}

/// Parses a `trusted_root.json` completely, so a broken one is never stored.
pub fn describe_root(json: &str) -> Checked<RootInfo> {
    let root = TrustedRoot::from_json(json).map_err(|e| format!("not a trusted root: {e}"))?;
    Verifier::new(&root).map_err(|e| format!("unusable trusted root: {e}"))?;
    if root.certificate_authorities.is_empty() || root.tlogs.is_empty() || root.ctlogs.is_empty() {
        return Err(
            "the trusted root lacks a certificate authority, a transparency log or a certificate log"
                .into(),
        );
    }
    Ok(RootInfo {
        certificate_authorities: root.certificate_authorities.len(),
        transparency_logs: root.tlogs.len(),
    })
}

fn verifier(root: Option<&SigstoreRoot>, now: u64) -> Checked<Verifier> {
    let root = root.ok_or(
        "no Sigstore trusted root is configured; import one with `heim publisher sigstore-root`",
    )?;
    root.check_fresh(now)?;
    let parsed = TrustedRoot::from_json(&root.trusted_root)
        .map_err(|e| format!("the configured Sigstore trusted root is unusable: {e}"))?;
    Verifier::new(&parsed)
        .map_err(|e| format!("the configured Sigstore trusted root is unusable: {e}"))
}

/// Evidence for a plain signature over `bytes` (`cosign sign-blob`,
/// `sigstore sign`). An attestation says something *about* a file, not that
/// its signer vouches for following it, so it is refused.
pub(crate) fn evidence_for_file<'a>(
    text: &str,
    bytes: &[u8],
    trust: &'a External,
    now: u64,
) -> Checked<Evidence<'a>> {
    let bundle = parse(text)?;
    if !matches!(bundle.content, SignatureContent::MessageSignature(_)) {
        return Err(
            "unsupported: the bundle is an attestation, not a signature over the file".into(),
        );
    }
    evidence(&bundle, bytes.into(), trust, now)
}

/// Evidence for a statement whose subject has the SHA-256 `digest`.
pub(crate) fn evidence_for_digest<'a>(
    text: &str,
    digest: &str,
    trust: &'a External,
    now: u64,
) -> Checked<Evidence<'a>> {
    let digest = Sha256Hash::from_hex(digest).map_err(|e| e.to_string())?;
    evidence(&parse(text)?, digest.into(), trust, now)
}

fn parse(text: &str) -> Checked<Bundle> {
    Bundle::from_json(text).map_err(|e| format!("malformed or unsupported Sigstore bundle: {e}"))
}

fn evidence<'a>(
    bundle: &Bundle,
    artifact: Artifact<'_>,
    trust: &'a External,
    now: u64,
) -> Checked<Evidence<'a>> {
    let verifier = verifier(trust.sigstore_root.as_ref(), now)?;
    let certificate = bundle
        .signing_certificate()
        .ok_or("unsupported: the Sigstore bundle has no signing certificate")?;
    let claims = parse_certificate_info(certificate)
        .map_err(|e| format!("malformed signing certificate: {e}"))?;
    let (Some(identity), Some(issuer)) = (&claims.identity, &claims.issuer) else {
        return Err("the signing certificate has no identity or no issuer".into());
    };
    let identity = identity.as_str();
    let signer = format!("{identity} ({issuer})");
    let publishers: Vec<&Publisher> = trust
        .publishers
        .iter()
        .filter(|p| {
            matches!(&p.method, Method::Sigstore { identity: i, issuer: s }
                if i == identity && s == issuer)
        })
        .collect();
    let mut evidence = Evidence {
        key_ids: vec![signing_key_id(&claims)],
        publishers,
        signer,
        signature_valid: false,
        expired: None,
    };
    if evidence.publishers.is_empty() {
        return Ok(evidence);
    }
    // The claims above only chose the policy; the library checks them again
    // together with everything that makes them believable.
    let policy = VerificationPolicy::new(identity, issuer.as_str());
    match verifier.verify(artifact, bundle, &policy) {
        Ok(r) => {
            evidence.signature_valid = true;
            let complete = r.certificate_verified()
                && r.sct_verified()
                && r.tlog_verified()
                && r.identity_policy_checked()
                && !r.verified_timestamps().is_empty()
                && !bundle.verification_material.tlog_entries.is_empty();
            if !complete {
                return Err("the Sigstore evidence is incomplete".into());
            }
        }
        Err(Error::SignatureInvalid { .. } | Error::ArtifactMismatch { .. }) => {}
        // The certificate claims a configured identity but does not come from
        // the configured authority: a stranger.
        Err(Error::Certificate(
            CertificateError::ChainInvalid(_) | CertificateError::NoValidAuthority { .. },
        )) => {
            evidence.signer =
                format!("a certificate of another authority claiming to be {identity}");
            evidence.publishers.clear();
        }
        Err(e) => {
            return Err(format!(
                "the Sigstore evidence does not verify: {}",
                shown_up_to(&e.to_string(), 200)
            ));
        }
    }
    Ok(evidence)
}

/// A Sigstore key signs once, so revoking this id revokes that one signature.
fn signing_key_id(claims: &CertificateInfo) -> String {
    format!(
        "sha256:{}",
        crypto::sha256_hex(claims.public_key.as_bytes())
    )
}
