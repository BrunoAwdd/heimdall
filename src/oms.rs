//! OpenSSF Model Signing (OMS) v1.0 bundles.
//!
//! An OMS bundle is a detached Sigstore-style JSON file: a DSSE envelope around
//! an in-toto statement that lists every file of a folder with its hash. This
//! module supports a deliberate subset and rejects the rest by name, never by
//! ignoring it:
//!
//! - bundle media type v0.3, one DSSE signature, predicate `signature/v1.0`;
//! - `files` serialization, SHA-256, symlinks not followed;
//! - ECDSA P-256, P-384 or P-521, from a configured key or from a certificate
//!   issued under a configured CA. Bundles signed with a Sigstore identity go
//!   through [`crate::sigstore`].
//!
//! Path building and every signature check are done by `rustls-webpki` with
//! `aws-lc-rs`. The rules that library leaves to its caller (key usage, the
//! validity of the trust anchor itself) are checked here.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{
    CertificateDer, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer, UnixTime,
};
use serde::Deserialize;
use serde::de::IgnoredAny;
use sha2::{Digest, Sha256};
use webpki::{EndEntityCert, RawPublicKeyEntity, aws_lc_rs as alg};
use x509_cert::Certificate;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
use x509_cert::spki::SubjectPublicKeyInfoRef;

use crate::crypto;
use crate::external::{Content, Evidence, OMS_FOLDER_SIGNATURES};
use crate::publisher::{Method, Publisher};
use crate::signature::is_hex64;
use crate::trust_store::shown_up_to;

const MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const PREDICATE_TYPE: &str = "https://model_signing/signature/v1.0";
/// Files at the top of a signed folder that may be there without being signed,
/// provided the signer declared them ignored. The specification also excludes
/// `.github`; it can hold agent instructions, so here it must be signed.
const MAY_BE_UNSIGNED: [&str; 3] = [".git", ".gitattributes", ".gitignore"];
const MAX_CHAIN: usize = 8;

const CODE_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

type Checked<T> = Result<T, String>;

// ---- the bundle ----

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBundle {
    media_type: String,
    verification_material: RawMaterial,
    dsse_envelope: RawEnvelope,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawMaterial {
    public_key: Option<RawKeyId>,
    x509_certificate_chain: Option<RawChain>,
    certificate: Option<IgnoredAny>,
    // Not needed for a key or a private CA, and not relied on there.
    #[serde(rename = "tlogEntries")]
    _tlog_entries: Option<IgnoredAny>,
    #[serde(rename = "timestampVerificationData")]
    _timestamps: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawKeyId {
    hint: Option<String>,
    #[serde(rename = "rawBytes")]
    _raw_bytes: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChain {
    certificates: Vec<RawCertificate>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCertificate {
    raw_bytes: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEnvelope {
    payload: String,
    payload_type: String,
    signatures: Vec<RawSignature>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignature {
    sig: String,
    // Optional in DSSE and never used to choose a key.
    #[serde(rename = "keyid")]
    _keyid: Option<String>,
}

pub enum Material {
    Key {
        hint: String,
    },
    /// DER certificates, the signer's first.
    Chain(Vec<Vec<u8>>),
    /// A Sigstore certificate with its log entry.
    Sigstore,
}

/// A well-formed bundle. Nothing in it is authenticated yet.
pub struct Bundle {
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
    pub material: Material,
}

fn base64(what: &str, text: &str) -> Checked<Vec<u8>> {
    crypto::b64_decode(text).map_err(|_| format!("malformed OMS bundle: {what} is not base64"))
}

impl Bundle {
    pub fn parse(text: &str) -> Checked<Bundle> {
        let raw: RawBundle =
            serde_json::from_str(text).map_err(|e| format!("malformed OMS bundle: {e}"))?;
        if raw.media_type != MEDIA_TYPE {
            return Err(format!(
                "unsupported bundle type `{}` (expected {MEDIA_TYPE})",
                shown_up_to(&raw.media_type, 80)
            ));
        }
        if raw.dsse_envelope.payload_type != PAYLOAD_TYPE {
            return Err(format!(
                "unsupported payload type `{}`",
                shown_up_to(&raw.dsse_envelope.payload_type, 80)
            ));
        }
        let [signature] = raw.dsse_envelope.signatures.as_slice() else {
            return Err("an OMS bundle must have exactly one signature".into());
        };
        let m = raw.verification_material;
        let material = match (m.public_key, m.x509_certificate_chain, m.certificate) {
            (Some(key), None, None) => match key.hint.filter(|h| !h.is_empty()) {
                Some(hint) => Material::Key { hint },
                None => {
                    return Err(
                        "unsupported: the bundle does not say which key signed it (no key hint)"
                            .into(),
                    );
                }
            },
            (None, Some(chain), None) => {
                if chain.certificates.is_empty() || chain.certificates.len() > MAX_CHAIN {
                    return Err(format!(
                        "malformed OMS bundle: expected 1 to {MAX_CHAIN} certificates"
                    ));
                }
                let der = chain.certificates.iter();
                Material::Chain(
                    der.map(|c| base64("a certificate", &c.raw_bytes))
                        .collect::<Checked<_>>()?,
                )
            }
            (None, None, Some(_)) => Material::Sigstore,
            _ => return Err("malformed OMS bundle: expected exactly one kind of signer".into()),
        };
        Ok(Bundle {
            payload: base64("the payload", &raw.dsse_envelope.payload)?,
            signature: base64("the signature", &signature.sig)?,
            material,
        })
    }

    /// DSSE pre-authentication encoding: the bytes that were signed.
    fn signed_message(&self) -> Vec<u8> {
        let mut m = format!(
            "DSSEv1 {} {PAYLOAD_TYPE} {} ",
            PAYLOAD_TYPE.len(),
            self.payload.len()
        )
        .into_bytes();
        m.extend_from_slice(&self.payload);
        m
    }
}

// ---- who signed ----

/// `sha256:<hash of the DER public key>`: what `heim revoke --key` takes.
fn key_id(spki: &[u8]) -> String {
    format!("sha256:{}", crypto::sha256_hex(spki))
}

/// The one algorithm OMS pairs with this key.
fn algorithm_for(spki: &[u8]) -> Checked<&'static dyn SignatureVerificationAlgorithm> {
    let info = SubjectPublicKeyInfoRef::from_der(spki).map_err(|_| "not a public key")?;
    let curve = (info.algorithm.oid == EC_PUBLIC_KEY)
        .then(|| info.algorithm.parameters_oid().ok())
        .flatten();
    match curve {
        Some(P256) => Ok(alg::ECDSA_P256_SHA256),
        Some(P384) => Ok(alg::ECDSA_P384_SHA384),
        Some(P521) => Ok(alg::ECDSA_P521_SHA512),
        _ => Err("unsupported key type: OMS uses ECDSA P-256, P-384 or P-521".into()),
    }
}

/// The DER public key in a PEM file with exactly one, of a supported type.
fn read_public_key(pem: &str) -> Checked<Vec<u8>> {
    let keys: Vec<SubjectPublicKeyInfoDer<'_>> =
        SubjectPublicKeyInfoDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| format!("not a PEM public key: {e}"))?;
    let [key] = keys.as_slice() else {
        return Err("expected exactly one PEM public key".into());
    };
    algorithm_for(key)?;
    Ok(key.to_vec())
}

/// Producers disagree on what the hint hashes: the reference implementation
/// uses the PEM text, others the DER key.
fn hint_matches(hint: &str, spki: &[u8]) -> bool {
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    let encoded = crypto::b64_encode(spki);
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    hint == crypto::sha256_hex(pem.as_bytes()) || hint == crypto::sha256_hex(spki)
}

pub(crate) fn key_evidence<'a>(
    bundle: &Bundle,
    hint: &str,
    publishers: &'a [Publisher],
) -> Checked<Evidence<'a>> {
    let mut found: Vec<&Publisher> = Vec::new();
    let mut key = Vec::new();
    for p in publishers {
        let Method::Key { public_key } = &p.method else {
            continue;
        };
        let spki =
            read_public_key(public_key).map_err(|e| format!("publisher `{}`: {e}", p.name))?;
        if hint_matches(hint, &spki) {
            found.push(p);
            key = spki;
        }
    }
    let signature_valid = !found.is_empty() && {
        let spki = SubjectPublicKeyInfoDer::from(key.as_slice());
        let entity = RawPublicKeyEntity::try_from(&spki).map_err(|e| e.to_string())?;
        entity
            .verify_signature(
                algorithm_for(&key)?,
                &bundle.signed_message(),
                &bundle.signature,
            )
            .is_ok()
    };
    Ok(Evidence {
        signer: format!("key {hint}"),
        key_ids: if found.is_empty() {
            Vec::new()
        } else {
            vec![key_id(&key)]
        },
        publishers: found,
        signature_valid,
        expired: None,
    })
}

fn at(seconds: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(seconds))
}

fn parse_certificate(der: &[u8]) -> Checked<Certificate> {
    Certificate::from_der(der).map_err(|e| format!("malformed certificate: {e}"))
}

fn spki_der(cert: &Certificate) -> Checked<Vec<u8>> {
    let info = &cert.tbs_certificate.subject_public_key_info;
    info.to_der()
        .map_err(|e| format!("malformed certificate: {e}"))
}

fn validity(cert: &Certificate) -> (u64, u64) {
    let v = &cert.tbs_certificate.validity;
    (
        v.not_before.to_unix_duration().as_secs(),
        v.not_after.to_unix_duration().as_secs(),
    )
}

/// One extension, or an error if it is there and malformed.
fn extension<'a, T>(cert: &'a Certificate) -> Checked<Option<T>>
where
    T: Decode<'a> + x509_cert::der::oid::AssociatedOid,
{
    cert.tbs_certificate
        .get::<T>()
        .map(|found| found.map(|(_, value)| value))
        .map_err(|e| format!("malformed certificate extension: {e}"))
}

/// A signing certificate must say it is one: digital signatures when it lists
/// key usages, code signing when it lists extended usages, and at least one of
/// the two lists.
fn check_may_sign(leaf: &Certificate) -> Checked<()> {
    let usage: Option<KeyUsage> = extension(leaf)?;
    let extended: Option<ExtendedKeyUsage> = extension(leaf)?;
    let ok = usage.as_ref().is_none_or(KeyUsage::digital_signature)
        && extended
            .as_ref()
            .is_none_or(|e| e.0.contains(&CODE_SIGNING))
        && (usage.is_some() || extended.is_some());
    ok.then_some(())
        .ok_or_else(|| "the certificate is not meant for signing content".into())
}

fn check_may_issue(ca: &Certificate) -> Checked<()> {
    let usage: Option<KeyUsage> = extension(ca)?;
    usage
        .is_none_or(|u| u.key_cert_sign())
        .then_some(())
        .ok_or_else(|| "a CA certificate in the chain may not issue certificates".into())
}

/// A CA certificate the operator configures: what the prompt shows.
#[derive(Debug)]
pub struct CaInfo {
    pub subject: String,
    pub key_id: String,
    pub not_after: u64,
}

/// The DER of a PEM file with exactly one certificate, which must be a CA.
fn read_ca(pem: &str) -> Checked<(CertificateDer<'static>, Certificate)> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("not a PEM certificate: {e}"))?;
    let Ok([der]) = <[CertificateDer<'static>; 1]>::try_from(certs) else {
        return Err("expected exactly one PEM certificate, the CA to trust".into());
    };
    let cert = parse_certificate(&der)?;
    let constraints: Option<BasicConstraints> = extension(&cert)?;
    if !constraints.is_some_and(|b| b.ca) {
        return Err("the certificate is not a CA certificate".into());
    }
    check_may_issue(&cert)?;
    webpki::anchor_from_trusted_cert(&der).map_err(|e| format!("unusable CA certificate: {e}"))?;
    Ok((der, cert))
}

pub fn describe_ca(pem: &str) -> Checked<CaInfo> {
    let (_, cert) = read_ca(pem)?;
    Ok(CaInfo {
        subject: cert.tbs_certificate.subject.to_string(),
        key_id: key_id(&spki_der(&cert)?),
        not_after: validity(&cert).1,
    })
}

/// The key id of the key or CA a publisher is recognized by. A Sigstore
/// identity has none: its keys last minutes.
pub fn publisher_key_id(method: &Method) -> Checked<Option<String>> {
    match method {
        Method::Key { public_key } => Ok(Some(key_id(&read_public_key(public_key)?))),
        Method::Certificate { ca } => Ok(Some(describe_ca(ca)?.key_id)),
        Method::Sigstore { .. } => Ok(None),
    }
}

enum Issuance {
    /// Key ids of the CAs from the signer's issuer up to the anchor.
    Issued(Vec<String>),
    /// The certificates say nothing about this CA.
    NotIssued,
    /// Issued, but not valid at the time asked about.
    OutsideValidity,
}

/// Whether `chain` leads from its first certificate to the CA at `time`.
fn build_path(
    chain: &[CertificateDer<'_>],
    ca: &(CertificateDer<'static>, Certificate),
    time: u64,
) -> Checked<Issuance> {
    use webpki::Error as E;
    let anchor = webpki::anchor_from_trusted_cert(&ca.0).map_err(|e| e.to_string())?;
    let leaf = EndEntityCert::try_from(&chain[0]).map_err(|e| format!("bad certificate: {e}"))?;
    let usage = webpki::KeyUsage::required_if_present(CODE_SIGNING.as_bytes());
    let anchors = [anchor];
    let path = match leaf.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &chain[1..],
        at(time),
        usage,
        None,
        None,
    ) {
        Ok(path) => path,
        Err(E::CertExpired { .. } | E::CertNotValidYet { .. }) => {
            return Ok(Issuance::OutsideValidity);
        }
        Err(
            E::UnknownIssuer
            | E::InvalidSignatureForPublicKey
            | E::SignatureAlgorithmMismatch
            | E::UnsupportedSignatureAlgorithmContext(_)
            | E::UnsupportedSignatureAlgorithmForPublicKeyContext(_),
        ) => return Ok(Issuance::NotIssued),
        Err(e) => return Err(format!("the certificate chain is not acceptable: {e}")),
    };
    let mut issuers = Vec::new();
    for cert in path.intermediate_certificates() {
        let cert = parse_certificate(&cert.der())?;
        check_may_issue(&cert)?;
        issuers.push(key_id(&spki_der(&cert)?));
    }
    // An anchor's own constraints are the caller's job in path validation.
    let constraints: Option<BasicConstraints> = extension(&ca.1)?;
    if let Some(max) = constraints.and_then(|b| b.path_len_constraint)
        && issuers.len() > usize::from(max)
    {
        return Err("the certificate chain is longer than its CA allows".into());
    }
    issuers.push(key_id(&spki_der(&ca.1)?));
    Ok(Issuance::Issued(issuers))
}

pub(crate) fn chain_evidence<'a>(
    bundle: &Bundle,
    chain: &[Vec<u8>],
    publishers: &'a [Publisher],
    now: u64,
) -> Checked<Evidence<'a>> {
    let leaf = parse_certificate(&chain[0])?;
    let parsed: Vec<Certificate> = chain
        .iter()
        .map(|der| parse_certificate(der))
        .collect::<Checked<_>>()?;
    let der: Vec<CertificateDer<'_>> = chain
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    // To tell an expired certificate of a known CA from a stranger's: the
    // moment the newest certificate of the chain became valid.
    let issued_at = parsed.iter().map(|c| validity(c).0).max().unwrap_or(0);

    let mut current: Vec<(&Publisher, Vec<String>)> = Vec::new();
    let mut expired: Vec<(&Publisher, Vec<String>)> = Vec::new();
    for p in publishers {
        let Method::Certificate { ca } = &p.method else {
            continue;
        };
        let ca = read_ca(ca).map_err(|e| format!("publisher `{}`: {e}", p.name))?;
        let (from, until) = validity(&ca.1);
        match build_path(&der, &ca, now)? {
            Issuance::Issued(ids) if (from..=until).contains(&now) => current.push((p, ids)),
            Issuance::Issued(ids) => expired.push((p, ids)),
            Issuance::NotIssued => {}
            Issuance::OutsideValidity => {
                if let Issuance::Issued(ids) = build_path(&der, &ca, issued_at)? {
                    expired.push((p, ids));
                }
            }
        }
    }
    let is_expired = current.is_empty() && !expired.is_empty();
    let matched = if is_expired { expired } else { current };

    let spki = spki_der(&leaf)?;
    let mut key_ids = vec![key_id(&spki)];
    let mut signature_valid = false;
    if !matched.is_empty() {
        check_may_sign(&leaf)?;
        let entity = EndEntityCert::try_from(&der[0]).map_err(|e| e.to_string())?;
        signature_valid = entity
            .verify_signature(
                algorithm_for(&spki)?,
                &bundle.signed_message(),
                &bundle.signature,
            )
            .is_ok();
        for (_, ids) in &matched {
            key_ids.extend(ids.iter().cloned());
        }
    }
    Ok(Evidence {
        publishers: matched.iter().map(|(p, _)| *p).collect(),
        signer: leaf.tbs_certificate.subject.to_string(),
        key_ids,
        signature_valid,
        expired: is_expired
            .then(|| "a certificate of the signer is outside its validity period".to_owned()),
    })
}

// ---- what was signed ----

#[derive(Deserialize)]
struct StatementHead {
    _type: String,
    #[serde(rename = "predicateType")]
    predicate_type: String,
}

/// Fields the specification does not define are ignored, as it requires; the
/// signature covers them.
#[derive(Deserialize)]
struct RawStatement {
    subject: Vec<RawSubject>,
    predicate: RawPredicate,
}

#[derive(Deserialize)]
struct RawSubject {
    name: String,
    digest: RawDigest,
}

#[derive(Deserialize)]
struct RawDigest {
    sha256: String,
}

#[derive(Deserialize)]
struct RawPredicate {
    resources: Vec<RawResource>,
    serialization: RawSerialization,
}

#[derive(Deserialize)]
struct RawResource {
    name: String,
    digest: String,
    algorithm: String,
}

#[derive(Deserialize)]
struct RawSerialization {
    method: String,
    hash_type: String,
    shard_size: Option<IgnoredAny>,
    allow_symlinks: bool,
    #[serde(default)]
    ignore_paths: Vec<String>,
}

/// The signed manifest of a folder or of one file.
#[derive(Debug)]
pub struct Statement {
    /// Name of the folder or file, as the signer saw it.
    pub name: String,
    /// Hex digest over the file digests: identifies the signed version.
    pub digest: String,
    /// Relative path to hex SHA-256.
    files: BTreeMap<String, String>,
    ignored: Vec<String>,
}

/// Only paths a listing of the folder could produce.
fn is_plain_relative(name: &str) -> bool {
    !name.contains('\0') && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

impl Statement {
    pub fn parse(payload: &[u8]) -> Checked<Statement> {
        let bad = |why: String| format!("malformed OMS statement: {why}");
        let head: StatementHead =
            serde_json::from_slice(payload).map_err(|e| bad(e.to_string()))?;
        if head._type != STATEMENT_TYPE || head.predicate_type != PREDICATE_TYPE {
            return Err(format!(
                "unsupported statement `{}` (expected {PREDICATE_TYPE})",
                shown_up_to(&head.predicate_type, 80)
            ));
        }
        let raw: RawStatement = serde_json::from_slice(payload).map_err(|e| bad(e.to_string()))?;
        let s = raw.predicate.serialization;
        if s.method != "files" || s.shard_size.is_some() {
            return Err(format!(
                "unsupported OMS serialization `{}`: only `files` is supported",
                shown_up_to(&s.method, 40)
            ));
        }
        if s.hash_type != "sha256" {
            return Err(format!(
                "unsupported OMS hash `{}`: only `sha256` is supported",
                shown_up_to(&s.hash_type, 40)
            ));
        }
        if s.allow_symlinks {
            return Err("unsupported: the signer followed symbolic links".into());
        }
        let Ok([subject]) = <[RawSubject; 1]>::try_from(raw.subject) else {
            return Err(bad("expected exactly one subject".into()));
        };
        if subject.name.is_empty() {
            return Err(bad("the subject has no name".into()));
        }
        let mut files = BTreeMap::new();
        let mut root = Sha256::new();
        let single = raw.predicate.resources.len() == 1;
        for r in raw.predicate.resources {
            let name = shown_up_to(&r.name, 60);
            // The reference implementation calls a lone file `.`.
            if !is_plain_relative(&r.name) && !(single && r.name == ".") {
                return Err(bad(format!("`{name}` is not a plain relative path")));
            }
            if r.algorithm != "sha256" || !is_hex64(&r.digest) {
                return Err(bad(format!("`{name}` has no valid sha256 digest")));
            }
            for pair in r.digest.as_bytes().chunks(2) {
                let text = std::str::from_utf8(pair).unwrap_or_default();
                root.update([u8::from_str_radix(text, 16).unwrap_or_default()]);
            }
            if files.insert(r.name, r.digest).is_some() {
                return Err(bad(format!("`{name}` is listed twice")));
            }
        }
        if files.is_empty() {
            return Err(bad("it lists no files".into()));
        }
        if crypto::hex(&root.finalize()) != subject.digest.sha256 {
            return Err(bad("its digest does not match its own list of files".into()));
        }
        Ok(Statement {
            name: subject.name,
            digest: subject.digest.sha256,
            files,
            ignored: s.ignore_paths,
        })
    }

    /// Compares the manifest with what is at `path` now. Everything in a
    /// folder must be listed, except `signature` itself, what
    /// [`MAY_BE_UNSIGNED`] allows, and the OMS signature of a folder inside it
    /// when `nested(folder, signature)` says that one is trusted by itself.
    pub(crate) fn compare(
        &self,
        path: &Path,
        is_dir: bool,
        signature: &Path,
        nested: &dyn Fn(&Path, &Path) -> bool,
    ) -> Checked<Content> {
        let mut found = Found::default();
        if is_dir {
            self.list_folder(path, signature, nested, &mut found)?;
        } else {
            let on_disk = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let listed = [".", on_disk]
                .into_iter()
                .find(|n| self.files.contains_key(*n));
            match listed.filter(|_| self.files.len() == 1) {
                Some(name) => {
                    found.files.insert(name.to_owned(), hash_file(path)?);
                }
                None => found.unexpected.push(on_disk.to_owned()),
            }
        }

        let mut problems = Vec::new();
        let mut list = |what: &str, names: Vec<&String>| {
            if let Some(first) = names.first() {
                let more = match names.len() - 1 {
                    0 => String::new(),
                    n => format!(" and {n} more"),
                };
                problems.push(format!("{what} `{}`{more}", shown_up_to(first, 80)));
            }
        };
        let differs = |(name, digest): &(&String, &String)| {
            found.files.get(*name).is_some_and(|d| d != *digest)
        };
        list(
            "changed after signing:",
            self.files.iter().filter(differs).map(|(n, _)| n).collect(),
        );
        list(
            "signed but missing:",
            self.files
                .keys()
                .filter(|n| !found.files.contains_key(*n))
                .collect(),
        );
        list(
            "not covered by the signature:",
            found.unexpected.iter().collect(),
        );
        list(
            "symbolic link or special file:",
            found.special.iter().collect(),
        );

        Ok(Content {
            digest: self.digest.clone(),
            signed_name: Some(self.name.clone()),
            files: self.files.values().cloned().collect(),
            mismatch: (!problems.is_empty()).then(|| problems.join("; ")),
            note: (!found.exempt.is_empty()).then(|| {
                let names: Vec<_> = found.exempt.iter().cloned().collect();
                format!("not covered by it: {}", names.join(", "))
            }),
        })
    }

    fn list_folder(
        &self,
        root: &Path,
        signature: &Path,
        nested: &dyn Fn(&Path, &Path) -> bool,
        found: &mut Found,
    ) -> Checked<()> {
        let own = signature
            .parent()
            .and_then(|dir| {
                let dir = if dir.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    dir
                };
                dir.canonicalize().ok()
            })
            .filter(|dir| dir == root)
            .and_then(|_| signature.file_name());
        let mut walker = walkdir::WalkDir::new(root)
            .follow_links(false)
            .min_depth(1)
            .sort_by_file_name()
            .into_iter();
        while let Some(entry) = walker.next() {
            let entry = entry.map_err(|e| format!("cannot list the folder: {e}"))?;
            let relative = entry.path().strip_prefix(root).map_err(|e| e.to_string())?;
            let parts: Option<Vec<&str>> = relative.iter().map(|p| p.to_str()).collect();
            let Some(name) = parts.map(|p| p.join("/")) else {
                found
                    .unexpected
                    .push(relative.to_string_lossy().into_owned());
                continue;
            };
            if entry.depth() == 1 && self.may_be_unsigned(&name) {
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
                }
                found.exempt.insert(name);
                continue;
            }
            if entry.file_type().is_dir() {
                continue;
            }
            if !entry.file_type().is_file() {
                found.special.push(name);
            } else if self.files.contains_key(&name) {
                found.files.insert(name, hash_file(entry.path())?);
            } else if entry.depth() == 1 && own == Some(entry.file_name()) {
                // The signature cannot cover itself.
            } else if !(entry.depth() > 1
                && OMS_FOLDER_SIGNATURES
                    .iter()
                    .any(|n| entry.file_name() == *n)
                && entry
                    .path()
                    .parent()
                    .is_some_and(|d| nested(d, entry.path())))
            {
                found.unexpected.push(name);
            }
        }
        Ok(())
    }

    /// The signer must have said so, and not have signed anything in it.
    fn may_be_unsigned(&self, name: &str) -> bool {
        let inside = |file: &String| {
            file.strip_prefix(name)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        MAY_BE_UNSIGNED.contains(&name)
            && self.ignored.iter().any(|i| i == name)
            && !self.files.keys().any(inside)
    }
}

#[derive(Default)]
struct Found {
    files: BTreeMap<String, String>,
    unexpected: Vec<String>,
    special: Vec<String>,
    exempt: BTreeSet<String>,
}

fn hash_file(path: &Path) -> Checked<String> {
    let failed = |e: std::io::Error| format!("cannot read {}: {e}", path.display());
    let mut file = fs::File::open(path).map_err(failed)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(crypto::hex(&hasher.finalize())),
            Ok(n) => hasher.update(&buffer[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(failed(e)),
        }
    }
}
