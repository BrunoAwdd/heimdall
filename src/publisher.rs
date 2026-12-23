//! Publishers trusted through signature formats other than Heimdall's own
//! (OpenSSF Model Signing, Sigstore).
//!
//! A valid certificate or log entry only says who signed. It authorizes
//! nothing until the operator names that signer here, with the scope they may
//! sign for. Each publisher is one file, `trust/authorities/<name>.publisher`,
//! so it is covered by the signed manifest and the anchor, and it travels in
//! trust bundles like any other authority:
//!
//! ```toml
//! version = 1
//! method = "certificate"            # or "key", "sigstore"
//! scope = ["name:pdf-tools", "under:/home/me/skills"]   # or ["any"]
//! ca = """-----BEGIN CERTIFICATE-----..."""             # certificate
//! # public_key = """-----BEGIN PUBLIC KEY-----..."""    # key
//! # identity = "...", issuer = "https://..."            # sigstore
//! ```
//!
//! This module is always compiled, so a build without the optional formats
//! still lists, removes and seals publishers. It does no cryptography.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::manifest;
use crate::signature::{is_absolute_scope, is_hex64};
use crate::trust_store::Revocations;

pub const SUFFIX: &str = ".publisher";
/// The Sigstore trusted root, in `trust/authorities/`.
pub const ROOT_FILE: &str = "sigstore.root";
pub const DEFAULT_ROOT_MAX_AGE_DAYS: u32 = 90;
const MAX_ROOT_MAX_AGE_DAYS: u32 = 3650;
const SECONDS_PER_DAY: u64 = 86_400;

/// Where a publisher's signatures are accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublisherScope {
    Any,
    /// The file or folder has this name and, if the signature names what it
    /// signed, it says the same name.
    Name(String),
    /// The file or folder is this one or somewhere below it.
    Under(String),
    /// Exactly this version, wherever it is: the hex digest in the signature.
    /// What `heim add` stores, so that a different version signed by the same
    /// publisher, older or newer, needs a new decision.
    Content(String),
}

impl PublisherScope {
    pub fn parse(text: &str) -> Result<PublisherScope> {
        if text.chars().any(char::is_control) {
            return Err(Error::Config(
                "a scope cannot contain control characters".into(),
            ));
        }
        if text == "any" {
            Ok(PublisherScope::Any)
        } else if let Some(name) = text.strip_prefix("name:") {
            if name.is_empty() || matches!(name, "." | "..") || name.contains(['/', '\\']) {
                return Err(Error::Config(format!(
                    "`{text}`: a name scope is one file or folder name"
                )));
            }
            Ok(PublisherScope::Name(name.to_owned()))
        } else if let Some(dir) = text.strip_prefix("under:") {
            if !is_absolute_scope(dir) {
                return Err(Error::Config(format!(
                    "`{text}`: the path must be absolute"
                )));
            }
            Ok(PublisherScope::Under(dir.to_owned()))
        } else if let Some(digest) = text.strip_prefix("content:sha256:") {
            if !is_hex64(digest) {
                return Err(Error::Config(format!(
                    "`{text}`: expected 64 lowercase hexadecimal digits"
                )));
            }
            Ok(PublisherScope::Content(digest.to_owned()))
        } else {
            Err(Error::Config(format!(
                "`{text}` is not a scope (use `name:<name>`, `under:<absolute path>`, `content:sha256:<digest>` or `any`)"
            )))
        }
    }

    pub fn render(&self) -> String {
        match self {
            PublisherScope::Any => "any".to_owned(),
            PublisherScope::Name(n) => format!("name:{n}"),
            PublisherScope::Under(d) => format!("under:{d}"),
            PublisherScope::Content(d) => format!("content:sha256:{d}"),
        }
    }

    /// `path` must be canonical. `signed_name` is the name inside the
    /// signature, for formats that have one, and `digest` identifies the signed
    /// content.
    pub fn permits(&self, path: &Path, signed_name: Option<&str>, digest: &str) -> bool {
        match self {
            PublisherScope::Any => true,
            PublisherScope::Name(name) => {
                path.file_name().and_then(|n| n.to_str()) == Some(name)
                    && signed_name.is_none_or(|n| n == name)
            }
            PublisherScope::Under(dir) => path.starts_with(dir),
            PublisherScope::Content(d) => d == digest,
        }
    }
}

/// How a publisher's signatures are recognized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
    /// One public key (PEM).
    Key { public_key: String },
    /// Any signing certificate issued under this CA certificate (PEM).
    Certificate { ca: String },
    /// This identity, as vouched for by this OIDC issuer. Exact match.
    Sigstore { identity: String, issuer: String },
}

impl Method {
    /// From the fields of a file, where exactly those of the method must be
    /// there.
    pub(crate) fn from_parts(
        method: &str,
        public_key: Option<String>,
        ca: Option<String>,
        identity: (Option<String>, Option<String>),
    ) -> Result<Method> {
        match (method, public_key, ca, identity) {
            ("key", Some(public_key), None, (None, None)) => Ok(Method::Key { public_key }),
            ("certificate", None, Some(ca), (None, None)) => Ok(Method::Certificate { ca }),
            ("sigstore", None, None, (Some(identity), Some(issuer))) => {
                Ok(Method::Sigstore { identity, issuer })
            }
            _ => Err(Error::Config(
                "`method` must be key (with public_key), certificate (with ca) or sigstore (with identity and issuer), and nothing else"
                    .into(),
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Method::Key { .. } => "key",
            Method::Certificate { .. } => "certificate",
            Method::Sigstore { .. } => "sigstore",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publisher {
    pub name: String,
    pub method: Method,
    pub scope: Vec<PublisherScope>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublisherFile {
    version: u32,
    method: String,
    scope: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
}

fn plain(field: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(Error::Config(format!(
            "`{field}` must be one non-empty line, without spaces around it"
        )));
    }
    Ok(())
}

impl Publisher {
    /// Checks everything that needs no cryptography.
    pub fn new(name: &str, method: Method, scope: Vec<PublisherScope>) -> Result<Publisher> {
        if name.is_empty() || !manifest::is_valid_file_name(&format!("{name}{SUFFIX}")) {
            return Err(Error::Refused(format!(
                "`{name}` is not a valid publisher name (letters, digits, `.`, `_`, `-`)"
            )));
        }
        if scope.is_empty() {
            return Err(Error::Config(
                "a publisher needs at least one scope: say what it may sign for".into(),
            ));
        }
        if let Method::Sigstore { identity, issuer } = &method {
            plain("identity", identity)?;
            plain("issuer", issuer)?;
        }
        Ok(Publisher {
            name: name.to_owned(),
            method,
            scope,
        })
    }

    pub fn file_name(&self) -> String {
        format!("{}{SUFFIX}", self.name)
    }

    pub fn parse(name: &str, text: &str) -> Result<Publisher> {
        let f: PublisherFile = toml::from_str(text).map_err(|e| Error::Config(e.to_string()))?;
        if f.version != 1 {
            return Err(Error::Config("unsupported version".into()));
        }
        let method = Method::from_parts(&f.method, f.public_key, f.ca, (f.identity, f.issuer))?;
        let scope = f
            .scope
            .iter()
            .map(|s| PublisherScope::parse(s))
            .collect::<Result<_>>()?;
        Publisher::new(name, method, scope)
    }

    pub fn to_text(&self) -> Result<String> {
        let mut file = PublisherFile {
            version: 1,
            method: self.method.as_str().to_owned(),
            scope: self.scope.iter().map(PublisherScope::render).collect(),
            public_key: None,
            ca: None,
            identity: None,
            issuer: None,
        };
        match self.method.clone() {
            Method::Key { public_key } => file.public_key = Some(public_key),
            Method::Certificate { ca } => file.ca = Some(ca),
            Method::Sigstore { identity, issuer } => {
                file.identity = Some(identity);
                file.issuer = Some(issuer);
            }
        }
        toml::to_string(&file).map_err(|e| Error::Config(e.to_string()))
    }

    /// The first scope that covers the content, if any.
    pub fn permits(
        &self,
        path: &Path,
        signed_name: Option<&str>,
        digest: &str,
    ) -> Option<&PublisherScope> {
        self.scope
            .iter()
            .find(|s| s.permits(path, signed_name, digest))
    }
}

/// The Sigstore trusted root (`trusted_root.json`) as the operator imported
/// it. Heimdall never fetches one: past `max_age_days` nothing verifies with
/// it until the operator imports a fresh copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigstoreRoot {
    pub version: u32,
    pub imported_at: u64,
    pub max_age_days: u32,
    pub trusted_root: String,
}

impl SigstoreRoot {
    pub fn new(trusted_root: String, imported_at: u64, max_age_days: u32) -> Result<SigstoreRoot> {
        if !(1..=MAX_ROOT_MAX_AGE_DAYS).contains(&max_age_days) {
            return Err(Error::Config(format!(
                "max_age_days must be between 1 and {MAX_ROOT_MAX_AGE_DAYS}"
            )));
        }
        Ok(SigstoreRoot {
            version: 1,
            imported_at,
            max_age_days,
            trusted_root,
        })
    }

    pub fn parse(text: &str) -> Result<SigstoreRoot> {
        let r: SigstoreRoot = toml::from_str(text).map_err(|e| Error::Config(e.to_string()))?;
        if r.version != 1 {
            return Err(Error::Config("unsupported version".into()));
        }
        SigstoreRoot::new(r.trusted_root, r.imported_at, r.max_age_days)
    }

    pub fn to_text(&self) -> Result<String> {
        toml::to_string(self).map_err(|e| Error::Config(e.to_string()))
    }

    /// Whether the operator's freshness limit still holds at `now`. A clock
    /// set before the import is no proof of freshness.
    pub fn check_fresh(&self, now: u64) -> std::result::Result<(), String> {
        if now < self.imported_at {
            return Err(
                "the Sigstore trusted root was imported in the future: check the clock".into(),
            );
        }
        let days = (now - self.imported_at) / SECONDS_PER_DAY;
        if days >= u64::from(self.max_age_days) {
            return Err(format!(
                "the Sigstore trusted root was imported {days} days ago, past its limit of {}; import a fresh one with `heim publisher sigstore-root`",
                self.max_age_days
            ));
        }
        Ok(())
    }
}

/// Everything the optional formats need from a verified trust store.
#[derive(Debug, Clone, Default)]
pub struct External {
    pub publishers: Vec<Publisher>,
    pub sigstore_root: Option<SigstoreRoot>,
    pub revocations: Revocations,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sigstore() -> Method {
        Method::Sigstore {
            identity: "dev@example.com".into(),
            issuer: "https://issuer.example".into(),
        }
    }

    #[test]
    fn a_publisher_file_round_trips_and_rejects_anything_else() {
        let scope = vec![
            PublisherScope::Name("a".into()),
            PublisherScope::Under("/srv".into()),
        ];
        let p = Publisher::new("x", sigstore(), scope).unwrap();
        let text = p.to_text().unwrap();
        assert_eq!(Publisher::parse("x", &text).unwrap(), p);

        for (from, to) in [
            ("version = 1", "version = 2"),
            ("method = \"sigstore\"", "method = \"key\""),
            ("method = \"sigstore\"", "method = \"other\""),
            ("version = 1", "version = 1\nextra = 1"),
            ("version = 1", "version = 1\nca = \"x\""),
            ("\"name:a\"", "\"*\""),
            ("\"name:a\"", "\"name:a/b\""),
            ("\"name:a\"", "\"under:relative\""),
            ("[\"name:a\", \"under:/srv\"]", "[]"),
            ("dev@example.com", ""),
        ] {
            let changed = text.replace(from, to);
            assert_ne!(changed, text, "{from}");
            assert!(Publisher::parse("x", &changed).is_err(), "{changed}");
        }
        for bad in ["", "../x", "a b", &"x".repeat(200)] {
            assert!(Publisher::new(bad, sigstore(), vec![PublisherScope::Any]).is_err());
        }
    }

    #[test]
    fn scopes_match_whole_components_and_both_names() {
        let under = PublisherScope::parse("under:/srv/skills").unwrap();
        assert!(under.permits(Path::new("/srv/skills"), None, ""));
        assert!(under.permits(Path::new("/srv/skills/a/b"), None, ""));
        assert!(!under.permits(Path::new("/srv/skills-evil/a"), None, ""));
        let name = PublisherScope::parse("name:a").unwrap();
        assert!(name.permits(Path::new("/x/a"), Some("a"), ""));
        assert!(name.permits(Path::new("/x/a"), None, ""));
        assert!(!name.permits(Path::new("/x/a"), Some("b"), ""));
        assert!(!name.permits(Path::new("/x/b"), Some("a"), ""));
        let digest = "ab".repeat(32);
        let exact = PublisherScope::parse(&format!("content:sha256:{digest}")).unwrap();
        assert!(exact.permits(Path::new("/x"), Some("b"), &digest));
        assert!(!exact.permits(Path::new("/x"), Some("b"), &"cd".repeat(32)));
        assert!(PublisherScope::parse("content:sha256:AB").is_err());
    }

    #[test]
    fn an_old_root_is_not_fresh_and_neither_is_one_from_the_future() {
        let r = SigstoreRoot::new("{}".into(), 1_000_000, 2).unwrap();
        assert_eq!(SigstoreRoot::parse(&r.to_text().unwrap()).unwrap(), r);
        assert!(r.check_fresh(1_000_000).is_ok());
        assert!(r.check_fresh(1_000_000 + 2 * 86_400 - 1).is_ok());
        assert!(r.check_fresh(1_000_000 + 2 * 86_400).is_err());
        assert!(r.check_fresh(999_999).is_err());
        assert!(SigstoreRoot::new("{}".into(), 0, 0).is_err());
    }
}
