//! Optional anchor for the local trust store, kept where the user can read it
//! but not write it (root, or Administrators on Windows).
//!
//! The signed manifest cannot tell that the whole authority was replaced, or
//! that an older store was put back: everything it could compare against is in
//! user-writable storage. The anchor is that missing outside reference.
//!
//! ```toml
//! [[authority]]
//! key_id = "sha256:<hex>"
//! min_sequence = 3
//! ```
//!
//! One entry per authority, so that several users of a machine can share it.
//! Without the file nothing changes. With it, a store is only used if its
//! authority is listed and its manifest is at least at `min_sequence`; a file
//! that exists but cannot be checked is an error, never a fallback.
//!
//! `heim` only reads it. Writing it is the operator's job, with the commands
//! from [`AnchorSource::commands`].

use std::fs;
use std::io::Read;
use std::path::PathBuf;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::platform::{self, Guard};

const MAX_ANCHOR_BYTES: u64 = 64 * 1024;

/// Where the anchor is and what makes it trustworthy. The location is fixed
/// per system and is never read from the environment or from configuration:
/// whoever could point Heimdall elsewhere could switch the protection off.
#[derive(Debug, Clone)]
pub struct AnchorSource {
    pub path: PathBuf,
    pub guard: Guard,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub key_id: String,
    pub min_sequence: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    #[serde(rename = "authority")]
    pub entries: Vec<Entry>,
}

fn is_key_id(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

impl Anchor {
    pub fn parse(text: &str) -> std::result::Result<Anchor, String> {
        let anchor: Anchor =
            toml::from_str(text).map_err(|e| format!("not a valid anchor: {}", e.message()))?;
        if anchor.entries.is_empty() {
            return Err("it lists no authority".into());
        }
        for (i, e) in anchor.entries.iter().enumerate() {
            if !is_key_id(&e.key_id) {
                return Err("a key_id is not `sha256:<64 hex digits>`".into());
            }
            if anchor.entries[..i].iter().any(|o| o.key_id == e.key_id) {
                return Err("the same key_id is listed twice".into());
            }
        }
        Ok(anchor)
    }

    pub fn render(&self) -> String {
        self.entries
            .iter()
            .map(|e| {
                format!(
                    "[[authority]]\nkey_id = \"{}\"\nmin_sequence = {}\n",
                    e.key_id, e.min_sequence
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn entry(&self, key_id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.key_id == key_id)
    }

    /// Whether a sealed store of `key_id` at `sequence` may be used.
    pub fn check(&self, key_id: &str, sequence: u64) -> std::result::Result<(), String> {
        match self.entry(key_id) {
            None => Err(format!(
                "the authority of this trust store ({key_id}) is not in the anchor: the store may have been replaced"
            )),
            Some(e) if sequence < e.min_sequence => Err(format!(
                "the trust store is at sequence {sequence}, older than the anchored {}: it may have been rolled back",
                e.min_sequence
            )),
            Some(_) => Ok(()),
        }
    }

    /// This anchor with the entry of `key_id` set to `sequence`.
    pub fn with(&self, key_id: &str, sequence: u64) -> Anchor {
        let mut next = self.clone();
        match next.entries.iter_mut().find(|e| e.key_id == key_id) {
            Some(e) => e.min_sequence = sequence,
            None => next.entries.push(Entry {
                key_id: key_id.to_owned(),
                min_sequence: sequence,
            }),
        }
        next
    }
}

impl AnchorSource {
    /// The anchor of this machine: `/etc/heimdall/anchor`, or
    /// `%ProgramData%\heimdall\anchor` as the operating system reports it (not
    /// the environment variable).
    pub fn system() -> Result<AnchorSource> {
        platform::system_anchor()
            .map(|(path, guard)| AnchorSource { path, guard })
            .map_err(|e| Error::Anchor(format!("cannot locate the anchor: {e}")))
    }

    /// `None` when there is no anchor. Anything else that stops it from being
    /// read and believed is an error.
    pub fn load(&self) -> Result<Option<Anchor>> {
        let fail = |why: String| Error::Anchor(format!("{}: {why}", self.path.display()));
        match fs::symlink_metadata(&self.path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Err(fail("it is not a plain file".into())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(fail(format!("cannot be read: {e}"))),
        }
        platform::check_protected(&self.path, &self.guard).map_err(fail)?;
        let mut text = String::new();
        fs::File::open(&self.path)
            .and_then(|f| f.take(MAX_ANCHOR_BYTES + 1).read_to_string(&mut text))
            .map_err(|e| fail(format!("cannot be read: {e}")))?;
        if text.len() as u64 > MAX_ANCHOR_BYTES {
            return Err(fail("too large".into()));
        }
        Anchor::parse(&text).map(Some).map_err(fail)
    }

    /// The commands the operator runs to put `anchor` in place. They replace
    /// the file and set its owner and permissions.
    pub fn commands(&self, anchor: &Anchor) -> String {
        platform::anchor_commands(&self.path, &anchor.render())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    #[test]
    fn renders_what_it_parses() {
        let anchor = Anchor::default().with(&id('a'), 3).with(&id('b'), 1);
        assert_eq!(Anchor::parse(&anchor.render()).unwrap(), anchor);
        // Updating an entry does not add a second one.
        assert_eq!(anchor.with(&id('a'), 4).entries.len(), 2);
        // Line endings written by Windows tools are accepted.
        let crlf = anchor.render().replace('\n', "\r\n");
        assert_eq!(Anchor::parse(&crlf).unwrap(), anchor);
    }

    #[test]
    fn rejects_anything_unexpected() {
        let good = Anchor::default().with(&id('a'), 3).render();
        for bad in [
            String::new(),
            "authority = []\n".to_owned(),
            good.replace("min_sequence = 3\n", ""),
            good.replace("min_sequence = 3", "min_sequence = -1"),
            good.replace("sha256:", "md5:"),
            format!("{good}extra = 1\n"),
            format!("{good}{good}"),
        ] {
            assert!(Anchor::parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_store_must_be_listed_and_recent_enough() {
        let anchor = Anchor::default().with(&id('a'), 3);
        assert!(anchor.check(&id('a'), 3).is_ok());
        assert!(anchor.check(&id('a'), 9).is_ok());
        assert!(
            anchor
                .check(&id('a'), 2)
                .unwrap_err()
                .contains("rolled back")
        );
        assert!(anchor.check(&id('b'), 9).unwrap_err().contains("replaced"));
    }
}
