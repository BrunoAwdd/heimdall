//! What the agents of this machine load, as the operator last approved it.
//!
//! `heim approve` writes one digest for each file that agents load by
//! themselves and signs the list. Later, a file that is not in it or no longer
//! matches is reported, whatever it says: the comparison needs no opinion about
//! the content. It detects; it stops nothing, and being in the list does not
//! make a file TRUSTED.
//!
//! Text format (exactly one valid spelling), signed over `DOMAIN || body`:
//!
//! ```text
//! heimdall-approved v1
//! approved-at: 1800000000
//! authority: sha256:<key id hex>
//! place: /home/me/.claude/skills
//! <SHA-256, base64> pdf/SKILL.md
//! signature: <base64, 64 bytes>
//! ```
//!
//! `v2` has two more lines after `authority`, with the choices of the operator
//! that decide how the check behaves. It is written only when one of them is
//! not the default, so that every list without them stays readable by 1.0:
//!
//! ```text
//! check: 60 s, log blocks
//! quiet: claude codex
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::active;
use crate::crypto;
use crate::error::{Error, Result};
use crate::global::{self, Origin, Place, SETTINGS};
use crate::scan::Kind;
use crate::trust_store::{Paths, TrustStore, read_capped, shown_up_to, write_atomic};

pub const MAGIC: &str = "heimdall-approved v1";
pub const MAGIC_V2: &str = "heimdall-approved v2";
/// Domain separation: it can never pass for a document or a manifest.
pub const DOMAIN: &[u8] = b"HEIMDALL-APPROVED-V1\0";
/// Files of one kind in one place. Far above the limit of a scan, because these
/// are only hashed.
const MAX_FILES: usize = 50_000;

type Hash = [u8; 32];
/// Place, then path in it (`.` when the place is one file).
pub type Files = BTreeMap<String, BTreeMap<String, Hash>>;

/// Which runs of the check are written to `checks.jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Log {
    #[default]
    All,
    /// Everything that did not simply pass.
    Blocks,
    Off,
}

impl Log {
    pub fn as_str(self) -> &'static str {
        match self {
            Log::All => "all",
            Log::Blocks => "blocks",
            Log::Off => "off",
        }
    }

    pub fn parse(text: &str) -> Option<Log> {
        [Log::All, Log::Blocks, Log::Off]
            .into_iter()
            .find(|l| l.as_str() == text)
    }

    pub fn takes(self, result: &str) -> bool {
        match self {
            Log::All => true,
            Log::Blocks => result != "pass",
            Log::Off => false,
        }
    }
}

/// How the check behaves. Signed with the list, because an agent that could
/// change this could make the check quieter or hide what it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choices {
    /// How long the check may take: one of [`SECONDS`].
    pub seconds: u32,
    pub log: Log,
    /// The agents that say nothing when a session starts.
    pub quiet: BTreeSet<String>,
}

pub const SECONDS: [u32; 3] = [30, 60, 120];

impl Default for Choices {
    fn default() -> Self {
        Choices {
            seconds: SECONDS[0],
            log: Log::All,
            quiet: BTreeSet::new(),
        }
    }
}

impl Choices {
    fn to_text(&self) -> String {
        let quiet = match self.quiet.is_empty() {
            true => "-".to_owned(),
            false => Vec::from_iter(self.quiet.iter().map(String::as_str)).join(" "),
        };
        format!(
            "check: {} s, log {}\nquiet: {quiet}\n",
            self.seconds,
            self.log.as_str()
        )
    }

    fn parse(check: &str, quiet: &str) -> Option<Choices> {
        let (seconds, log) = check.strip_prefix("check: ")?.split_once(" s, log ")?;
        let seconds = seconds.parse().ok().filter(|s| SECONDS.contains(s))?;
        let quiet = match quiet.strip_prefix("quiet: ")? {
            "-" => BTreeSet::new(),
            names => names.split(' ').map(str::to_owned).collect(),
        };
        Some(Choices {
            seconds,
            log: Log::parse(log)?,
            quiet,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approved {
    pub at: u64,
    pub authority: String,
    pub choices: Choices,
    pub files: Files,
    pub signature: [u8; 64],
}

fn bad(why: &str) -> Error {
    Error::StoreIntegrity(format!(
        "the list of what you approved ({why}); check your agents' files, then run `heim approve` again"
    ))
}

impl Approved {
    fn body(&self) -> String {
        let (magic, choices) = match self.choices == Choices::default() {
            true => (MAGIC, String::new()),
            false => (MAGIC_V2, self.choices.to_text()),
        };
        let mut s = format!(
            "{magic}\napproved-at: {}\nauthority: {}\n{choices}",
            self.at, self.authority
        );
        for (place, files) in &self.files {
            s.push_str(&format!("place: {place}\n"));
            for (name, hash) in files {
                s.push_str(&format!("{} {name}\n", crypto::b64_encode(hash)));
            }
        }
        s
    }

    fn message(&self) -> Vec<u8> {
        [DOMAIN, self.body().as_bytes()].concat()
    }

    pub fn to_text(&self) -> String {
        let signature = crypto::b64_encode(&self.signature);
        format!("{}signature: {signature}\n", self.body())
    }

    pub fn parse(text: &str) -> Result<Approved> {
        let parse = || {
            let mut lines = text.strip_suffix('\n')?.split('\n');
            let v2 = match lines.next()? {
                MAGIC => false,
                MAGIC_V2 => true,
                _ => return None,
            };
            let at = lines.next()?.strip_prefix("approved-at: ")?.parse().ok()?;
            let authority = lines.next()?.strip_prefix("authority: ")?.to_owned();
            let choices = match v2 {
                true => Choices::parse(lines.next()?, lines.next()?)?,
                false => Choices::default(),
            };
            let mut files = Files::new();
            let mut place = None;
            for line in lines.by_ref() {
                if let Some(b64) = line.strip_prefix("signature: ") {
                    let signature = crypto::b64_decode(b64).ok()?.try_into().ok()?;
                    let list = Approved {
                        at,
                        authority,
                        choices,
                        files,
                        signature,
                    };
                    // Sorting, duplicates, anything after the signature...
                    return (list.to_text() == text).then_some(list);
                }
                if let Some(path) = line.strip_prefix("place: ") {
                    files.entry(path.to_owned()).or_default();
                    place = Some(path.to_owned());
                    continue;
                }
                let (hash, name) = line.split_once(' ')?;
                let hash = crypto::b64_decode(hash).ok()?.try_into().ok()?;
                files
                    .get_mut(place.as_ref()?)?
                    .insert(name.to_owned(), hash);
            }
            None
        };
        parse().ok_or_else(|| bad("it is damaged"))
    }

    pub fn count(&self) -> usize {
        self.files.values().map(BTreeMap::len).sum()
    }
}

/// The list in force, or `None` when nothing was approved yet. Fails when the
/// trust store does not verify or the list was not signed by its own key.
pub fn load(store: &TrustStore) -> Result<Option<Approved>> {
    let bytes = match read_capped(&store.paths.approved()) {
        Ok(b) => b,
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let (_, revocations) = store.load_verified()?;
    let public = store.load_public()?;
    let own = crypto::key_id(&public);
    let text = String::from_utf8(bytes).map_err(|_| bad("it is damaged"))?;
    let list = Approved::parse(&text)?;
    if list.authority != own || !crypto::verify(&public, &list.message(), &list.signature) {
        return Err(bad("your key did not sign it as it is"));
    }
    if revocations.key_revoked(&own) {
        return Err(bad("the key that signed it is revoked"));
    }
    Ok(Some(list))
}

/// The choices in force; the defaults when there is no list to rely on.
pub fn choices(store: &TrustStore) -> Choices {
    let list = load(store).ok().flatten();
    list.map(|l| l.choices).unwrap_or_default()
}

/// Signs `files` as the list in force, with the choices made before.
pub fn save(
    store: &TrustStore,
    files: Files,
    key: &ed25519_dalek::SigningKey,
    now: u64,
) -> Result<Approved> {
    save_with(store, files, choices(store), key, now)
}

pub fn save_with(
    store: &TrustStore,
    files: Files,
    choices: Choices,
    key: &ed25519_dalek::SigningKey,
    now: u64,
) -> Result<Approved> {
    store.ensure_matches_public(key)?;
    let mut list = Approved {
        at: now,
        authority: crypto::key_id(&key.verifying_key()),
        choices,
        files,
        signature: [0; 64],
    };
    list.signature = crypto::sign(key, &list.message());
    write_atomic(&store.paths.approved(), list.to_text().as_bytes(), 0o600)?;
    Ok(list)
}

/// A file as it is now.
#[derive(Debug, Clone)]
pub struct Found {
    pub path: PathBuf,
    pub kind: Kind,
    /// Index in [`Seen::places`].
    pub place: usize,
}

#[derive(Debug, Default)]
pub struct Seen {
    pub places: Vec<Place>,
    pub files: Files,
    /// The files behind each entry of `files`. A `node_modules` folder is one
    /// entry for all of its files, and is not in here.
    found: BTreeMap<(String, String), Found>,
    /// What could not be read, and so cannot be compared.
    pub unread: Vec<String>,
}

/// Unlike a scan, the list leaves out what changes in every session (the notes
/// that agents write for themselves) and the plugins that are only on offer.
fn in_list(place: &Place) -> bool {
    place.origin != Origin::Memory || place.what == SETTINGS
}

/// One line of text for any path, and never the same for two of them.
fn name_of(path: &Path) -> String {
    let encode = |bytes: &[u8]| -> String {
        let one = |b: &u8| match b {
            b' '..=b'~' if *b != b'%' => (*b as char).to_string(),
            _ => format!("%{b:02X}"),
        };
        bytes.iter().map(one).collect()
    };
    let name = match path.to_str() {
        Some(s) if !s.contains(|c: char| c == '%' || c.is_control()) => s.to_owned(),
        Some(s) => s
            .chars()
            .map(|c| match c == '%' || c.is_control() {
                true => encode(c.to_string().as_bytes()),
                false => c.to_string(),
            })
            .collect(),
        None => encode(path.as_os_str().as_encoded_bytes()),
    };
    match cfg!(windows) {
        true => name.replace('\\', "/"),
        false => name,
    }
}

fn hash_file(path: &Path) -> std::io::Result<Hash> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0; 64 * 1024];
    loop {
        match file.read(&mut buf)? {
            0 => return Ok(hasher.finalize().into()),
            n => hasher.update(&buf[..n]),
        }
    }
}

/// The digest of a settings file: of what it makes an agent run or connect to,
/// because agents also write their own preferences in it.
pub fn hash_settings(path: &Path, bytes: &[u8]) -> Hash {
    // These hold nothing else.
    let whole = path.file_name().is_some_and(|n| {
        ["hooks.json", "mcp.json", "mcp_config.json"].contains(&&*n.to_string_lossy())
    });
    match active::fingerprint(path, &String::from_utf8_lossy(bytes)) {
        Some(text) if !whole => Sha256::digest(text.as_bytes()).into(),
        _ => Sha256::digest(bytes).into(),
    }
}

fn hash_of(place: &Place, path: &Path) -> std::io::Result<Hash> {
    // Opening a named pipe would wait for ever.
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    match place.what == SETTINGS {
        true => Ok(hash_settings(
            path,
            &zeroize::Zeroizing::new(std::fs::read(path)?),
        )),
        false => hash_file(path),
    }
}

/// `a/node_modules` for a path below it.
fn packages(inside: &Path) -> Option<PathBuf> {
    let parts: Vec<_> = inside.iter().collect();
    let i = parts.iter().position(|p| *p == "node_modules")?;
    (i + 1 < parts.len()).then(|| parts[..=i].iter().collect())
}

/// Reads everything the list covers.
pub fn observe(paths: &Paths) -> Seen {
    let mut seen = Seen::default();
    for place in global::places(paths, &[]).into_iter().filter(in_list) {
        let index = seen.places.len();
        let root = place.path.clone();
        // Copies of whole marketplaces. A plugin is loaded from `cache`.
        let offers = root.join("marketplaces");
        let on_offer = |p: &Path| place.origin == Origin::ThirdParty && p.starts_with(&offers);
        let listing = global::list(&place, MAX_FILES, &on_offer);
        let links = listing
            .skipped
            .iter()
            .map(|s| PathBuf::from(&s.path))
            .filter(|p| p.is_file());
        let mut files: Vec<(PathBuf, Kind)> = links.map(|p| (p, Kind::Code)).collect();
        for s in &listing.skipped {
            if !Path::new(&s.path).is_file() {
                seen.unread.push(s.path.clone());
            }
        }
        files.extend(listing.files);
        if listing.truncated {
            seen.unread
                .push(format!("{}: more than {MAX_FILES} files", root.display()));
        }
        let place_name = name_of(&root);
        let mut here = BTreeMap::new();
        let mut folders: BTreeMap<String, BTreeMap<String, Hash>> = BTreeMap::new();
        for (path, kind) in files {
            let Ok(hash) = hash_of(&place, &path) else {
                seen.unread.push(path.to_string_lossy().into_owned());
                continue;
            };
            let inside = path.strip_prefix(&root).unwrap_or(&path);
            let name = match inside.as_os_str().is_empty() {
                true => ".".to_owned(),
                false => name_of(inside),
            };
            if let Some(folder) = packages(inside) {
                // Without the folder itself: it has the version in its name.
                let below = inside.strip_prefix(&folder).unwrap_or(inside);
                folders
                    .entry(name_of(&folder))
                    .or_default()
                    .insert(name_of(below), hash);
                continue;
            }
            here.insert(name.clone(), hash);
            let found = Found {
                path,
                kind,
                place: index,
            };
            seen.found.insert((place_name.clone(), name), found);
        }
        for (folder, files) in folders {
            let mut hasher = Sha256::new();
            for (name, hash) in files {
                hasher.update(name.as_bytes());
                hasher.update([0]);
                hasher.update(hash);
            }
            here.insert(folder, hasher.finalize().into());
        }
        seen.places.push(place);
        seen.files.insert(place_name, here);
    }
    seen
}

impl Seen {
    /// Place and name of a file of hooks, and the digest of `text` in it. In a
    /// folder of them (`hooks/heim.json`, `plugins/heim.js`) it is a file like any other.
    fn entry(settings: &Path, text: &str) -> (String, String, Hash) {
        match (settings.parent(), settings.file_name()) {
            (Some(folder), Some(file))
                if folder.ends_with("hooks") || folder.ends_with("plugins") =>
            {
                let hash = Sha256::digest(text.as_bytes()).into();
                (name_of(folder), name_of(Path::new(file)), hash)
            }
            _ => {
                let hash = hash_settings(settings, text.as_bytes());
                (name_of(settings), ".".to_owned(), hash)
            }
        }
    }

    /// Whether the settings file was seen with exactly this text, or not at all.
    pub fn holds(&self, settings: &Path, text: Option<&str>) -> bool {
        let (place, name, hash) = Seen::entry(settings, text.unwrap_or_default());
        let seen = self.files.get(&place).and_then(|f| f.get(&name));
        seen.copied() == text.map(|_| hash)
    }

    /// Replaces what was seen of a settings file by this text, or by no file.
    pub fn put(&mut self, settings: &Path, text: Option<&str>) {
        let (place, name, hash) = Seen::entry(settings, text.unwrap_or_default());
        if text.is_some() {
            self.files.entry(place).or_default().insert(name, hash);
        } else if name == "." {
            self.files.remove(&place);
        } else if let Some(folder) = self.files.get_mut(&place) {
            folder.remove(&name);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kinds {
    New,
    Changed,
    Removed,
}

impl Change {
    /// The approved text and the one of now, when both can be read: agents keep
    /// the old version of a plugin for a while. heim itself keeps no copies.
    pub fn texts(&self) -> Option<(String, String)> {
        let (path, hash) = self.before.as_ref()?;
        let read = |path: &Path| std::fs::read(path).ok();
        let old = read(path).filter(|b| Sha256::digest(b)[..] == hash[..])?;
        let new = read(&self.found.as_ref()?.path)?;
        Some((String::from_utf8(old).ok()?, String::from_utf8(new).ok()?))
    }
}

impl Kinds {
    pub fn as_str(self) -> &'static str {
        match self {
            Kinds::New => "NEW",
            Kinds::Changed => "CHANGED",
            Kinds::Removed => "REMOVED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Change {
    pub change: Kinds,
    /// `claude plugins`; the folder when it is gone.
    pub of: String,
    pub path: PathBuf,
    /// The path in its place, safe to print.
    pub shown: String,
    /// The approved version of the plugin, when this is another one.
    pub was: Option<String>,
    /// Where that version of the file was, and its digest.
    pub before: Option<(PathBuf, Hash)>,
    pub found: Option<Found>,
}

/// `<marketplace>/<plugin>/<version>/<file>` without the version, and the
/// version. Agents keep each version of a plugin in a folder of its own.
fn without_version(place: &str, name: &str) -> Option<(String, String)> {
    let inside = match place.ends_with("/plugins/cache") {
        true => name,
        false if place.ends_with("/plugins") => name.strip_prefix("cache/")?,
        false => return None,
    };
    let mut parts = inside.splitn(4, '/');
    let (market, plugin, version, file) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    Some((format!("{market}/{plugin}//{file}"), version.to_owned()))
}

/// What is not as `shown` says any more, read again now. `heim approve` shows
/// a list and then waits for a confirmation and a passphrase: a file that an
/// agent or a sync rewrites in the meantime must not be signed under the
/// digest that was shown, or the next check finds it changed.
pub fn moved_since(shown: &Seen, paths: &Paths) -> Vec<String> {
    changes(&shown.files, &observe(paths))
        .into_iter()
        .map(|c| c.shown)
        .collect()
}

/// Everything that is not as it was approved, by place.
pub fn changes(approved: &Files, seen: &Seen) -> Vec<Change> {
    let mut out = Vec::new();
    let none = BTreeMap::new();
    for (place, now) in &seen.files {
        let before = approved.get(place).unwrap_or(&none);
        let mut versions: BTreeMap<String, Vec<(String, &Hash, &str)>> = BTreeMap::new();
        for (name, hash) in before {
            if let Some((file, version)) = without_version(place, name) {
                versions
                    .entry(file)
                    .or_default()
                    .push((version, hash, name));
            }
        }
        let info = seen.places.iter().find(|p| name_of(&p.path) == *place);
        let of = info.map_or_else(String::new, |p| {
            format!("{} {}", p.agents.join(", "), p.what)
        });
        let mut add = |change, name: &str, was: Option<&(String, &Hash, &str)>| {
            let found = seen.found.get(&(place.clone(), name.to_owned())).cloned();
            let root = Path::new(place);
            out.push(Change {
                change,
                of: of.clone(),
                path: match &found {
                    Some(f) => f.path.clone(),
                    None if name == "." => root.to_owned(),
                    None => root.join(name),
                },
                shown: shown_up_to(if name == "." { place } else { name }, 160),
                was: was.map(|(version, ..)| shown_up_to(version, 40)),
                before: was.map(|(_, hash, name)| (root.join(name), **hash)),
                found,
            });
        };
        for (name, hash) in now {
            match before.get(name) {
                Some(h) if h == hash => {}
                Some(_) => add(Kinds::Changed, name, None),
                None => {
                    let other = without_version(place, name).and_then(|(f, _)| versions.get(&f));
                    match other {
                        // The same file, in the folder of another version.
                        Some(all) if all.iter().any(|(_, h, _)| *h == hash) => {}
                        Some(all) => {
                            add(Kinds::Changed, name, all.last());
                        }
                        None => add(Kinds::New, name, None),
                    }
                }
            }
        }
        // Agents delete old versions of plugins on their own.
        let downloaded = info.is_some_and(|p| p.origin == Origin::ThirdParty);
        for name in before
            .keys()
            .filter(|n| !downloaded && !now.contains_key(*n))
        {
            add(Kinds::Removed, name, None);
        }
    }
    for place in approved.keys().filter(|p| !seen.files.contains_key(*p)) {
        out.push(Change {
            change: Kinds::Removed,
            of: String::new(),
            path: PathBuf::from(place),
            shown: shown_up_to(place, 160),
            was: None,
            before: None,
            found: None,
        });
    }
    out
}

/// `2026-12-23`, in UTC.
pub fn date(unix: u64) -> String {
    // Howard Hinnant's `civil_from_days`, for days after 1970.
    let z = unix / 86_400 + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// `2026-12-23 14:05 UTC`: the day and the minute, always in UTC so that two
/// machines in two places say the same.
pub fn when(unix: u64) -> String {
    let minute = unix % 86_400 / 60;
    format!("{} {:02}:{:02} UTC", date(unix), minute / 60, minute % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_is_in_utc_and_to_the_minute() {
        assert_eq!(when(0), "1970-01-01 00:00 UTC");
        assert_eq!(when(1_798_761_599), "2026-12-31 23:59 UTC");
        assert_eq!(when(1_798_761_600), "2027-01-01 00:00 UTC");
    }

    #[test]
    fn dates() {
        for (unix, day) in [
            (0, "1970-01-01"),
            (951_782_400, "2000-02-29"),
            (1_798_761_599, "2026-12-31"),
            (1_798_761_600, "2027-01-01"),
        ] {
            assert_eq!(date(unix), day);
        }
    }

    #[test]
    fn names_fit_one_line_and_stay_apart() {
        let names = ["a\nb", "a%0Ab", "a b", "ção"].map(|n| name_of(Path::new(n)));
        assert_eq!(names, ["a%0Ab", "a%250Ab", "a b", "ção"]);
    }
}
