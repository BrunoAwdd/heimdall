//! Publishers `heim add` knows by name: where their skills are and which key
//! they sign with.
//!
//! The list is compiled in, so reading it needs no network and changing it
//! takes a release. It authorizes nothing: the operator sees the key and
//! confirms before anything becomes TRUSTED. See `catalog/README.md`.

use std::path::Path;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::publisher::{Method, Publisher, PublisherScope};

const BUILT_IN: [(&str, &str); 1] = [("nvidia", include_str!("../catalog/nvidia.toml"))];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryFile {
    version: u32,
    name: String,
    title: String,
    repository: String,
    branch: Option<String>,
    folder: String,
    evidence: String,
    method: String,
    key_id: Option<String>,
    public_key: Option<String>,
    ca: Option<String>,
    identity: Option<String>,
    issuer: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub title: String,
    pub repository: String,
    pub branch: Option<String>,
    /// Folder of the repository that holds one folder per skill; empty for its
    /// top level.
    pub folder: String,
    /// Where the publisher itself names the key.
    pub evidence: String,
    pub method: Method,
    pub key_id: Option<String>,
    /// Not from the built-in list.
    pub custom: bool,
}

impl Entry {
    fn parse(text: &str, custom: bool) -> Result<Entry> {
        let f: EntryFile = toml::from_str(text).map_err(|e| Error::Config(e.to_string()))?;
        if f.version != 1 {
            return Err(Error::Config("unsupported catalog version".into()));
        }
        let method = Method::from_parts(&f.method, f.public_key, f.ca, (f.identity, f.issuer))?;
        for text in [&f.title, &f.repository, &f.evidence, &f.folder] {
            if text.chars().any(char::is_control) {
                return Err(Error::Config(
                    "a catalog entry cannot contain control characters".into(),
                ));
            }
        }
        let entry = Entry {
            name: f.name,
            title: f.title,
            repository: f.repository,
            branch: f.branch,
            folder: f.folder,
            evidence: f.evidence,
            method,
            key_id: f.key_id,
            custom,
        };
        entry.publisher()?;
        Ok(entry)
    }

    /// The publisher as the operator would trust it for everything. Used in
    /// memory to check a download; what is stored is limited to one version.
    pub fn publisher(&self) -> Result<Publisher> {
        Publisher::new(&self.name, self.method.clone(), vec![PublisherScope::Any])
    }
}

/// The built-in entries, or the one in `file` when the operator gives one.
pub fn load(file: Option<&Path>) -> Result<Vec<Entry>> {
    match file {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
            Ok(vec![Entry::parse(&text, true)?])
        }
        None => BUILT_IN
            .iter()
            .map(|(_, text)| Entry::parse(text, false))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_entries_are_complete() {
        let entries = load(None).unwrap();
        for ((name, _), e) in BUILT_IN.iter().zip(&entries) {
            assert_eq!(*name, e.name);
            assert!(e.repository.starts_with("https://"), "{name}");
            assert!(e.evidence.starts_with("https://"), "{name}");
            assert!(!e.custom);
            // The id people compare must be the one of the key that is used.
            #[cfg(feature = "oms")]
            assert_eq!(
                crate::oms::publisher_key_id(&e.method).unwrap(),
                e.key_id,
                "{name}"
            );
        }
    }

    #[test]
    fn unknown_or_missing_fields_are_errors() {
        let good = BUILT_IN[0].1;
        assert!(Entry::parse(good, true).unwrap().custom);
        for (from, to) in [
            ("version = 1", "version = 2"),
            ("version = 1", "version = 1\nauto = true"),
            ("method = \"certificate\"", "method = \"key\""),
            ("name = \"nvidia\"", "name = \"../x\""),
            ("title = \"NVIDIA\"", "title = \"a\\nb\""),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good);
            assert!(Entry::parse(&bad, true).is_err(), "{to}");
        }
    }
}
