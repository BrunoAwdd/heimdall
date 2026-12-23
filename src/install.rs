//! Skills installed with `heim add`: what is on disk, where it came from, and
//! how one version replaces another.
//!
//! `heim.lock` is a record, not a source of trust. A folder is TRUSTED because
//! the signed trust store names its publisher and its exact version. The lock
//! says where to look for updates and which format a file must be checked in,
//! so editing it can break an installation but never vouch for one. For the
//! same reason a folder is only ever replaced or deleted after its signature
//! shows that it still is an unmodified copy of a version heim installed.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::adapters::{self, Agent};
use crate::error::{Error, Result};
use crate::external::{ExternalVerifier, Format, MAY_BE_UNSIGNED, OMS_FOLDER_SIGNATURES};
use crate::fetch::{self, RemoteFile, Repository};
use crate::publisher::{External, Publisher, PublisherScope};
use crate::trust_store::{Paths, TrustStore, write_atomic};
use crate::verifier::{Report, TrustState};

/// The signature a skill must have to be installed.
pub const SIGNATURE: &str = OMS_FOLDER_SIGNATURES[0];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installed {
    pub name: String,
    pub publisher: String,
    pub repository: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// The skill's folder in the repository.
    pub folder: String,
    pub commit: String,
    /// Identifies the signed version.
    pub digest: String,
    pub installed_at: u64,
    /// One copy per agent.
    pub dirs: Vec<PathBuf>,
    /// Digests of versions this one replaced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous: Vec<String>,
}

impl Installed {
    /// How the operator names it: `<publisher>/<name>`.
    pub fn id(&self) -> String {
        format!("{}/{}", self.publisher, self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lock {
    version: u32,
    #[serde(default, rename = "skill")]
    pub skills: Vec<Installed>,
}

impl Default for Lock {
    fn default() -> Lock {
        Lock {
            version: 1,
            skills: Vec::new(),
        }
    }
}

impl Lock {
    pub fn load(paths: &Paths) -> Result<Lock> {
        let path = paths.lock_file();
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Lock::default()),
            Err(e) => return Err(Error::io(&path, e)),
        };
        let bad = |why: String| Error::Config(format!("{}: {why}", path.display()));
        let lock: Lock = toml::from_str(&text).map_err(|e| bad(e.to_string()))?;
        if lock.version != 1 {
            return Err(bad("unsupported version".into()));
        }
        for s in &lock.skills {
            let plain = fetch::is_plain_name(&s.name) && fetch::is_plain_name(&s.publisher);
            let ends = |d: &PathBuf| d.is_absolute() && d.file_name() == Some(s.name.as_ref());
            if !plain || !s.dirs.iter().all(ends) {
                return Err(bad("an entry has an invalid name or folder".into()));
            }
        }
        Ok(lock)
    }

    fn save(&self, paths: &Paths) -> Result<()> {
        let text = toml::to_string(self).map_err(|e| Error::Config(e.to_string()))?;
        let text =
            format!("# Written by `heim add`. A record only: editing it grants no trust.\n{text}");
        write_atomic(&paths.lock_file(), text.as_bytes(), 0o644)
    }

    /// By `<publisher>/<name>`, or by the name alone when only one has it.
    pub fn find(&self, id: &str) -> Result<&Installed> {
        let found: Vec<&Installed> = self
            .skills
            .iter()
            .filter(|s| s.id() == id || s.name == id)
            .collect();
        match found.as_slice() {
            [one] => Ok(one),
            [] => Err(Error::Refused(format!(
                "`{id}` was not installed with `heim add`; `heim list` shows what was"
            ))),
            _ => Err(Error::Refused(format!(
                "more than one publisher has `{id}`; use <publisher>/{id}"
            ))),
        }
    }

    /// The real paths of every installed folder that is there.
    pub fn real_dirs(&self) -> Vec<PathBuf> {
        let dirs = self.skills.iter().flat_map(|s| &s.dirs);
        dirs.filter_map(|d| d.canonicalize().ok()).collect()
    }

    /// The installed folder whose signature vouches for `path`: the folder
    /// itself, or a file in it that the signature must cover.
    pub fn folder_of(&self, path: &Path) -> Option<PathBuf> {
        let real = path.canonicalize().ok()?;
        let dir = self.real_dirs().into_iter().find(|d| real.starts_with(d))?;
        let inside = real.strip_prefix(&dir).ok()?;
        let top = inside.iter().next().and_then(|n| n.to_str());
        let covered = match top {
            None => inside.as_os_str().is_empty(),
            Some(top) => {
                !MAY_BE_UNSIGNED.contains(&top)
                    && real.is_file()
                    && !real
                        .file_name()
                        .is_some_and(|f| OMS_FOLDER_SIGNATURES.iter().any(|s| f == *s))
            }
        };
        covered.then_some(dir)
    }
}

/// Splits `<publisher>/<skill>`.
pub fn parse_id(id: &str) -> Result<(&str, &str)> {
    id.split_once('/')
        .filter(|(p, s)| fetch::is_plain_name(p) && fetch::is_plain_name(s))
        .ok_or_else(|| {
            Error::Refused(format!(
                "`{}` is not <publisher>/<skill>, for example nvidia/cuopt",
                id.escape_debug()
            ))
        })
}

/// The skill folders of the chosen agents, each once even when agents share
/// one through a symbolic link.
pub fn skill_dirs(paths: &Paths, selector: &str) -> Result<Vec<PathBuf>> {
    let agents = adapters::select(paths, selector)?;
    let mut seen = BTreeSet::new();
    let dirs: Vec<PathBuf> = agents
        .iter()
        .filter_map(|a: &Agent| Some(a.skill.as_ref()?.parent()?.parent()?.to_owned()))
        .filter(|d| seen.insert(d.canonicalize().unwrap_or_else(|_| d.clone())))
        .collect();
    if dirs.is_empty() {
        return Err(Error::Refused(
            "none of these agents loads skills from a folder; choose one with --dir".into(),
        ));
    }
    Ok(dirs)
}

/// A downloaded skill whose signature was checked. Nothing is installed yet.
#[derive(Debug)]
pub struct Candidate {
    /// What the lock will say.
    pub entry: Installed,
    pub files: Vec<RemoteFile>,
    /// The verdict on the download, as if the publisher could sign anything.
    pub report: Report,
    /// The version being replaced, for an update.
    pub replaces: Option<Installed>,
}

/// Verifies `dir` against one publisher without any limit of scope, but with
/// the revocations and the Sigstore root of the store.
fn verify_as(external: &External, publisher: &Publisher, dir: &Path, now: u64) -> Report {
    let mut only = external.clone();
    only.publishers = vec![Publisher {
        scope: vec![PublisherScope::Any],
        ..publisher.clone()
    }];
    ExternalVerifier::new(only, now).verify(dir, Format::Oms, None)
}

/// Downloads one skill to a temporary folder and verifies it there.
/// `stage` is called with that folder, for reports about the content.
pub fn check<T>(
    repository: &Repository,
    entry: Installed,
    publisher: &Publisher,
    external: &External,
    now: u64,
    stage: impl FnOnce(&Path) -> Result<T>,
) -> Result<(Candidate, T)> {
    let id = entry.id();
    let files = repository.read(&entry.folder)?;
    if files.is_empty() {
        return Err(Error::Refused(format!(
            "{id} does not exist in {}",
            repository.url
        )));
    }
    if !files.iter().any(|f| f.path == SIGNATURE) {
        return Err(Error::Refused(format!(
            "{id} has no signature ({SIGNATURE}); heim installs only signed skills"
        )));
    }
    if !files.iter().any(|f| f.path == "SKILL.md") {
        return Err(Error::Refused(format!(
            "{id} is not a skill: it has no SKILL.md"
        )));
    }
    let tmp = tempfile::tempdir().map_err(|e| Error::io(Path::new("temporary folder"), e))?;
    let dir = tmp.path().join(&entry.name);
    fetch::write_folder(&dir, &files)?;
    let report = verify_as(external, publisher, &dir, now);
    let digest = match (&report.digest, report.state) {
        (Some(digest), TrustState::Trusted) => digest.clone(),
        _ => {
            return Err(Error::Refused(format!(
                "{id} was NOT installed: {} ({})",
                report.state.as_str(),
                report.detail
            )));
        }
    };
    let shown = stage(&dir)?;
    let candidate = Candidate {
        entry: Installed {
            digest,
            commit: repository.commit.clone(),
            installed_at: now,
            ..entry
        },
        files,
        report,
        replaces: None,
    };
    Ok((candidate, shown))
}

/// What a folder heim installed looks like now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDisk {
    Missing,
    /// Exactly a version heim installed. `true` when it is the recorded one.
    Untouched(bool),
    /// Something else: never replaced or deleted.
    Changed,
}

pub fn on_disk(external: &External, entry: &Installed, dir: &Path, now: u64) -> OnDisk {
    match dir.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return OnDisk::Missing,
        Ok(m) if m.is_dir() && dir.join(".git").symlink_metadata().is_err() => {}
        _ => return OnDisk::Changed,
    }
    let Some(publisher) = external
        .publishers
        .iter()
        .find(|p| p.name == entry.publisher)
    else {
        return OnDisk::Changed;
    };
    let report = verify_as(external, publisher, dir, now);
    // These three states are only reached when every file is as signed.
    let intact = matches!(
        report.state,
        TrustState::Trusted | TrustState::Revoked | TrustState::Expired
    );
    match report.digest {
        Some(d) if intact && d == entry.digest => OnDisk::Untouched(true),
        Some(d) if intact && entry.previous.contains(&d) => OnDisk::Untouched(false),
        _ => OnDisk::Changed,
    }
}

/// Refuses unless every folder of `entry` can be replaced or deleted without
/// losing anything the user put there.
pub fn ensure_untouched(external: &External, entry: &Installed, now: u64) -> Result<()> {
    for dir in &entry.dirs {
        if on_disk(external, entry, dir, now) == OnDisk::Changed {
            return Err(Error::Refused(format!(
                "{} is not what heim installed, so heim will not touch it. Move or delete that folder yourself and run this again",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// Scopes of `publisher` after this change: the pins of versions no longer
/// installed go, the new ones come, and what the operator added stays.
fn scopes_after(current: &[PublisherScope], old: &[&str], new: &[&str]) -> Vec<PublisherScope> {
    let mut scopes: Vec<PublisherScope> = current
        .iter()
        .filter(|s| !matches!(s, PublisherScope::Content(d) if old.contains(&d.as_str())))
        .cloned()
        .collect();
    for d in new {
        let pin = PublisherScope::Content((*d).to_owned());
        if !scopes.contains(&pin) {
            scopes.push(pin);
        }
    }
    scopes
}

/// Makes the trust store match `lock` after `before`, for one publisher.
fn seal_pins(
    store: &TrustStore,
    key: &SigningKey,
    publisher: &Publisher,
    before: &Lock,
    after: &Lock,
) -> Result<()> {
    let of = |lock: &Lock| -> Vec<String> {
        let own = lock.skills.iter().filter(|s| s.publisher == publisher.name);
        own.map(|s| s.digest.clone()).collect()
    };
    let (old, new) = (of(before), of(after));
    let external = store.load_external()?;
    let current = external
        .publishers
        .iter()
        .find(|p| p.name == publisher.name);
    if current.is_some_and(|c| c.method != publisher.method) {
        return Err(Error::Refused(format!(
            "you already trust another key as publisher `{}`",
            publisher.name
        )));
    }
    let scope = scopes_after(
        current.map_or(&[], |p| &p.scope),
        &old.iter().map(String::as_str).collect::<Vec<_>>(),
        &new.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    if scope.is_empty() {
        return match current {
            Some(_) => store.remove_publisher(key, &publisher.name),
            None => Ok(()),
        };
    }
    let updated = Publisher::new(&publisher.name, publisher.method.clone(), scope)?;
    if current == Some(&updated) {
        return Ok(());
    }
    store.put_publisher(key, &updated)
}

/// A finished copy next to its destination, removed again unless it moves in.
struct Prepared {
    tmp: PathBuf,
    dir: PathBuf,
}

impl Drop for Prepared {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

fn beside(dir: &Path, what: &str) -> Result<PathBuf> {
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Err(Error::Refused(format!(
            "{} is not a skill folder",
            dir.display()
        )));
    };
    let name = name.to_string_lossy();
    Ok(parent.join(format!(".{name}.heim-{what}-{}", std::process::id())))
}

fn rename(from: &Path, to: &Path) -> Result<()> {
    std::fs::rename(from, to).map_err(|e| Error::io(to, e))
}

/// Installs `candidates`, all from `publisher`. The operator must have agreed
/// to exactly these. The trust store is sealed first and the folders move in
/// last, so a failure leaves something that does not verify, never something
/// unverified that looks installed.
pub fn apply(
    store: &TrustStore,
    key: &SigningKey,
    publisher: &Publisher,
    candidates: &[Candidate],
    now: u64,
) -> Result<()> {
    let external = store.load_external()?;
    let before = Lock::load(&store.paths)?;
    let mut after = before.clone();
    let mut prepared = Vec::new();
    for c in candidates {
        match &c.replaces {
            Some(old) => ensure_untouched(&external, old, now)?,
            None => ensure_free(&before, &c.entry)?,
        }
        after.skills.retain(|s| s.id() != c.entry.id());
        after.skills.push(c.entry.clone());
        for dir in &c.entry.dirs {
            let copy = Prepared {
                tmp: beside(dir, "new")?,
                dir: dir.clone(),
            };
            fetch::write_folder(&copy.tmp, &c.files)?;
            prepared.push(copy);
        }
    }
    after.skills.sort_by_key(Installed::id);
    seal_pins(store, key, publisher, &before, &after)?;
    after.save(&store.paths)?;
    for copy in &prepared {
        let old = beside(&copy.dir, "old")?;
        let replacing = copy.dir.symlink_metadata().is_ok();
        if replacing {
            rename(&copy.dir, &old)?;
        }
        if let Err(e) = rename(&copy.tmp, &copy.dir) {
            if replacing {
                let _ = std::fs::rename(&old, &copy.dir);
            }
            return Err(e);
        }
        if replacing {
            std::fs::remove_dir_all(&old).map_err(|e| Error::io(&old, e))?;
        }
    }
    let verifier = ExternalVerifier::new(store.load_external()?, now);
    for dir in candidates.iter().flat_map(|c| &c.entry.dirs) {
        let r = verifier.verify(dir, Format::Oms, None);
        if !r.state.is_trusted() {
            return Err(Error::Refused(format!(
                "{} is installed but does not verify: {} ({})",
                dir.display(),
                r.state.as_str(),
                r.detail
            )));
        }
    }
    Ok(())
}

/// Refuses to install over anything.
pub fn ensure_free(lock: &Lock, entry: &Installed) -> Result<()> {
    if lock.skills.iter().any(|s| s.id() == entry.id()) {
        return Err(Error::Refused(format!(
            "{0} is already installed; use `heim update {0}`, or `heim remove {0}` first to change where it goes",
            entry.id()
        )));
    }
    for dir in &entry.dirs {
        if dir.symlink_metadata().is_ok() {
            return Err(Error::Refused(format!(
                "{} already exists and heim did not install it",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// Deletes the folders of an installed skill and stops trusting its version.
pub fn remove(store: &TrustStore, key: &SigningKey, id: &str, now: u64) -> Result<()> {
    let external = store.load_external()?;
    let before = Lock::load(&store.paths)?;
    let entry = before.find(id)?.clone();
    ensure_untouched(&external, &entry, now)?;
    let mut after = before.clone();
    after.skills.retain(|s| *s != entry);
    if let Some(p) = external
        .publishers
        .iter()
        .find(|p| p.name == entry.publisher)
    {
        seal_pins(store, key, p, &before, &after)?;
    }
    for dir in &entry.dirs {
        match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(Error::io(dir, e)),
            _ => {}
        }
    }
    after.save(&store.paths)
}

/// Files that differ between an installed folder and a new version.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Changes {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
}

pub fn changes(dir: &Path, new: &[RemoteFile]) -> Changes {
    let mut out = Changes::default();
    for f in new.iter().filter(|f| f.path != SIGNATURE) {
        match std::fs::read(dir.join(&f.path)) {
            Ok(bytes) if bytes == f.bytes => {}
            Ok(_) => out.changed.push(f.path.clone()),
            Err(_) => out.added.push(f.path.clone()),
        }
    }
    let walker = walkdir::WalkDir::new(dir).sort_by_file_name();
    for entry in walker.into_iter().filter_map(|e| e.ok()) {
        let relative = entry.path().strip_prefix(dir).ok();
        let parts = relative.map(|r| r.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>());
        if let Some(parts) = parts.filter(|_| entry.file_type().is_file()) {
            let name = parts.join("/");
            if !new.iter().any(|f| f.path == name) {
                out.removed.push(name);
            }
        }
    }
    out
}
