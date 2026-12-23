//! `heim search`, `add`, `update`, `remove` and `list`: skills of others, from
//! their repository to the agent's folder. A publisher signed them, or else the
//! operator does.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::{
    Trust, anchor_reminder, confirm, describe_method, log_event, now, print_report,
    publisher_key_id, require_init, require_terminal, unlock, verified_store,
};
use crate::audit::AuditReport;
use crate::catalog::{self, Entry};
use crate::error::{Error, Result};
use crate::external::{ExternalVerifier, Format};
use crate::fetch::{self, Repository};
use crate::install::{self, Candidate, Changes, Installed, Judge, Lock, OnDisk, Vouch};
use crate::own;
use crate::publisher::{External, Publisher};
use crate::scan::{ScanReport, Triage};
use crate::signature::sig_path;
use crate::trust_store::{TrustStore, shown_up_to};
use crate::verifier::{Report, Verifier};
use std::cell::RefCell;
use std::collections::HashMap;

const SHOWN_FILES: usize = 8;

/// Where `add` puts the skills.
pub(super) enum Destination<'a> {
    Agents(&'a str),
    Folder(&'a Path),
}

// ---- what verify and audit ask ----

/// The lock, or none with a warning: a broken record must not stop native
/// verification, and without it nothing gets trusted that would not be.
fn lock_or_warn(store: &TrustStore) -> Lock {
    Lock::load(&store.paths).unwrap_or_else(|e| {
        eprintln!("warning: ignoring the record of installed skills: {e}");
        Lock::default()
    })
}

/// The folders of installed skills, to recognise the files in them.
pub(super) struct InstalledDirs {
    /// Signed by a publisher; empty in a build that cannot verify those.
    pub(super) publishers: Vec<PathBuf>,
    own: Vec<PathBuf>,
}

pub(super) enum Place {
    Publisher(PathBuf),
    /// The folder, and the real path of what was asked about.
    Own(PathBuf, PathBuf),
}

impl InstalledDirs {
    pub(super) fn load(store: &TrustStore) -> InstalledDirs {
        let lock = lock_or_warn(store);
        InstalledDirs {
            publishers: match Format::Oms.require() {
                Ok(()) => lock.real_dirs(true),
                Err(_) => Vec::new(),
            },
            own: lock.real_dirs(false),
        }
    }

    /// The installed skill that `path` is part of, unless the operator signed
    /// `path` itself, which includes every `SKILL.md` of their own skills.
    pub(super) fn find(&self, path: &Path) -> Option<Place> {
        if sig_path(path).symlink_metadata().is_ok() {
            return None;
        }
        let real = path.canonicalize().ok()?;
        let covering = |d: &&PathBuf| install::publisher_covers(d, &real);
        if let Some(dir) = self.publishers.iter().find(covering) {
            return Some(Place::Publisher(dir.clone()));
        }
        let dir = self.own.iter().find(|d| real.starts_with(d))?.clone();
        Some(Place::Own(dir, real))
    }
}

/// The report of a skill the operator signed, for the file or folder `path`.
pub(super) fn verify_own(native: &Verifier, path: &Path, dir: &Path, real: &Path) -> Report {
    let mut report = match real == dir {
        true => own::verify_folder(native, dir),
        false => own::verify_file(native, dir, real),
    };
    report.path = path.to_string_lossy().into_owned();
    report
}

/// The report of `path` as part of the folder `dir` that a publisher signed.
pub(super) fn inside_publishers(mut report: Report, path: &Path, dir: &Path) -> Report {
    if path.canonicalize().ok().as_deref() != Some(dir) {
        report.detail = format!(
            "{} (the signature covers the whole skill, {})",
            report.detail,
            dir.display()
        );
    }
    report.path = path.to_string_lossy().into_owned();
    report
}

/// Answers like `heim verify <file>` for many files, checking each folder that
/// a publisher signed only once.
pub(super) fn trust_of(store: &TrustStore) -> Result<impl Fn(&Path) -> Report> {
    let native = Trust::Store(store).native()?;
    let external: ExternalVerifier = Trust::Store(store).external()?;
    let installed = InstalledDirs::load(store);
    let checked: RefCell<HashMap<PathBuf, Report>> = RefCell::default();
    Ok(move |path: &Path| match installed.find(path) {
        None => native.verify(path),
        Some(Place::Own(dir, real)) => verify_own(&native, path, &dir, &real),
        Some(Place::Publisher(dir)) => {
            let mut checked = checked.borrow_mut();
            let report = checked
                .entry(dir.clone())
                .or_insert_with(|| external.verify(&dir, Format::Oms, None));
            inside_publishers(report.clone(), path, &dir)
        }
    })
}

/// The report of `path` when it is part of an installed skill.
pub(super) fn verify_installed(
    trust: &Trust<'_>,
    store: &TrustStore,
    path: &Path,
) -> Result<Option<Report>> {
    Ok(match InstalledDirs::load(store).find(path) {
        None => None,
        Some(Place::Publisher(dir)) => {
            let report = trust.external()?.verify(&dir, Format::Oms, None);
            Some(inside_publishers(report, path, &dir))
        }
        Some(Place::Own(dir, real)) => Some(verify_own(&trust.native()?, path, &dir, &real)),
    })
}

// ---- search ----

pub(super) fn search(
    store: &TrustStore,
    text: Option<&str>,
    file: Option<&Path>,
    json: bool,
) -> Result<u8> {
    if let Some(url) = text.filter(|t| t.contains("://")) {
        return search_repository(store, url, json);
    }
    let entries = catalog::load(file)?;
    let Some(text) = text else {
        let rows: Vec<Value> = entries
            .iter()
            .map(|e| json!({ "name": e.name, "title": e.title, "repository": e.repository, "evidence": e.evidence, "key_id": e.key_id }))
            .collect();
        if json {
            println!("{}", json!({ "publishers": rows }));
        } else {
            println!("Publishers heim knows. Being listed does not make them trusted.");
            for e in &entries {
                println!("  {:<12} {}  {}", e.name, e.title, e.repository);
            }
            println!("Search their skills with `heim search <text>` (downloads their lists).");
        }
        return Ok(0);
    };
    let wanted = text.to_lowercase();
    let lock = lock_or_warn(store);
    let mut found = Vec::new();
    for e in &entries {
        let repository = open(&e.repository, e.branch.as_deref())?;
        for name in repository.signed_folders(&e.folder, install::SIGNATURE)? {
            let id = format!("{}/{name}", e.name);
            if id.to_lowercase().contains(&wanted) {
                let installed = lock.skills.iter().any(|s| s.id() == id);
                found.push((id, installed));
            }
        }
    }
    if json {
        let rows: Vec<Value> = found
            .iter()
            .map(|(id, installed)| json!({ "skill": id, "installed": installed }))
            .collect();
        println!("{}", json!({ "skills": rows }));
    } else if found.is_empty() {
        println!("No signed skill matches `{text}`.");
    } else {
        for (id, installed) in &found {
            println!("{id}{}", if *installed { "  (installed)" } else { "" });
        }
        println!("Install one with `heim add <publisher>/<skill>`.");
    }
    Ok(0)
}

/// Lists every skill of one repository, signed or not.
fn search_repository(store: &TrustStore, url: &str, json: bool) -> Result<u8> {
    let address = fetch::parse_address(url)?;
    let repository = open(&address.url, address.branch.as_deref())?;
    let found = repository.skills(&address.folder, install::SIGNATURE)?;
    let lock = lock_or_warn(store);
    let installed = |folder: &str| {
        let mut all = lock.skills.iter();
        all.any(|s| s.repository == repository.url && s.folder == folder)
    };
    if json {
        let rows: Vec<Value> = found
            .iter()
            .map(|(folder, signed)| json!({ "skill": folder, "signed": signed, "installed": installed(folder) }))
            .collect();
        println!("{}", json!({ "skills": rows }));
        return Ok(0);
    }
    if found.is_empty() {
        println!("No skills there.");
        return Ok(0);
    }
    for (folder, signed) in &found {
        let folder_shown = if folder.is_empty() { "." } else { folder };
        println!(
            "{}{}{}",
            shown_up_to(folder_shown, 200),
            if *signed { "  (signed)" } else { "" },
            if installed(folder) {
                "  (installed)"
            } else {
                ""
            }
        );
    }
    println!(
        "Install one with `heim add {} <skill>`.",
        shown_up_to(url, 200)
    );
    Ok(0)
}

fn open(url: &str, branch: Option<&str>) -> Result<Repository> {
    eprintln!("Downloading from {}", shown_up_to(url, 200));
    Repository::open(url, branch)
}

// ---- add ----

fn catalog_entry(entries: Vec<Entry>, name: &str) -> Result<Entry> {
    let known: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
    entries.into_iter().find(|e| e.name == name).ok_or_else(|| {
        Error::Refused(format!(
            "`{name}` is not a publisher heim knows (it knows: {}); --catalog takes a file with another",
            known.join(", ")
        ))
    })
}

/// The publisher to check against. One the operator already configured under
/// this name must have the key the catalog says.
fn publisher_for(entry: &Entry, external: &External) -> Result<(Publisher, bool)> {
    let listed = entry.publisher()?;
    let key_id = publisher_key_id(&listed.method)?;
    if entry.key_id != key_id {
        return Err(Error::Refused(format!(
            "the catalog entry of {} is inconsistent: its key is not the one it announces",
            entry.name
        )));
    }
    let Some(known) = external.publishers.iter().find(|p| p.name == entry.name) else {
        return Ok((listed, true));
    };
    let same = match &key_id {
        Some(_) => publisher_key_id(&known.method)? == key_id,
        None => known.method == listed.method,
    };
    if !same {
        return Err(Error::Refused(format!(
            "you already trust a publisher named `{0}` with a different key. If {0} changed its key, check that with them, then run `heim publisher remove {0}` and try again",
            entry.name
        )));
    }
    Ok((known.clone(), false))
}

/// Everything the summary says about one skill, gathered while it is still in
/// a temporary folder.
struct About {
    scripts: Vec<String>,
    high_risk: Vec<String>,
    /// The same files with what was found in each.
    findings: Vec<String>,
    review: usize,
}

fn look_at(dir: &Path) -> Result<About> {
    let scan = ScanReport::run(dir, None)?;
    let mut about = About {
        scripts: Vec::new(),
        high_risk: Vec::new(),
        findings: Vec::new(),
        review: scan.count(Triage::Review),
    };
    for f in scan.files.iter().filter(|f| f.triage == Triage::HighRisk) {
        let path = Path::new(&f.path);
        let path = path.strip_prefix(dir).unwrap_or(path);
        let path = path.to_string_lossy().replace('\\', "/");
        let kinds: Vec<&str> = f.categories.keys().map(String::as_str).collect();
        about
            .findings
            .push(format!("{path} ({})", kinds.join(", ")));
        about.high_risk.push(path);
    }
    Ok(about)
}

struct Item {
    candidate: Candidate,
    about: About,
    changes: Option<Changes>,
    /// Where a browser shows these exact files.
    page: Option<String>,
    /// A publisher in the catalog signs this skill.
    better: Option<String>,
}

fn check(
    repository: &Repository,
    entry: Installed,
    publisher: Option<&Publisher>,
    external: &External,
) -> Result<Item> {
    let page = repository.page(&entry.folder);
    let (candidate, mut about) =
        install::check(repository, entry, publisher, external, now()?, look_at)?;
    let script = |path: &str| {
        let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
        ext.is_some_and(|e| {
            [
                "sh", "bash", "zsh", "py", "js", "mjs", "ts", "rb", "pl", "ps1", "bat", "cmd",
            ]
            .contains(&e.as_str())
        })
    };
    let files = candidate.files.iter();
    let scripts = files.filter(|f| f.executable || script(&f.path));
    about.scripts = scripts.map(|f| f.path.clone()).collect();
    Ok(Item {
        candidate,
        about,
        changes: None,
        page,
        better: None,
    })
}

/// Where the skills of one `add` go.
fn parents(store: &TrustStore, to: Destination<'_>) -> Result<Vec<PathBuf>> {
    match to {
        Destination::Agents(selector) => install::skill_dirs(&store.paths, selector),
        Destination::Folder(dir) => Ok(vec![
            std::path::absolute(dir).map_err(|e| Error::io(dir, e))?,
        ]),
    }
}

pub(super) fn add(
    store: &TrustStore,
    ids: &[String],
    to: Destination<'_>,
    file: Option<&Path>,
    plan: bool,
    json: bool,
) -> Result<u8> {
    let address = ids.iter().find(|id| id.contains("://"));
    if address.is_none() {
        Format::Oms.require()?;
    }
    require_init(store)?;
    if !plan {
        require_terminal()?;
    }
    verified_store(store)?;
    if address.is_some() {
        if file.is_some() {
            return Err(Error::Refused(
                "--catalog is for <publisher>/<skill>, not for an address".into(),
            ));
        }
        return add_own(store, ids, &parents(store, to)?, plan, json);
    }
    let mut wanted: Vec<(&str, &str)> = Vec::new();
    for id in ids {
        let id = install::parse_id(id)?;
        if !wanted.contains(&id) {
            wanted.push(id);
        }
    }
    let name = wanted[0].0;
    if wanted.iter().any(|(p, _)| *p != name) {
        return Err(Error::Refused(
            "these skills are from different publishers; add them in separate commands".into(),
        ));
    }
    let entry = catalog_entry(catalog::load(file)?, name)?;
    let external = store.load_external()?;
    let (publisher, is_new) = publisher_for(&entry, &external)?;
    let parents = parents(store, to)?;
    let lock = Lock::load(&store.paths)?;
    let entries: Vec<Installed> = wanted
        .iter()
        .map(|(_, skill)| Installed {
            name: (*skill).to_owned(),
            publisher: Some(entry.name.clone()),
            repository: entry.repository.clone(),
            branch: entry.branch.clone(),
            folder: match entry.folder.as_str() {
                "" => (*skill).to_owned(),
                folder => format!("{folder}/{skill}"),
            },
            commit: String::new(),
            digest: String::new(),
            installed_at: 0,
            dirs: parents.iter().map(|p| p.join(skill)).collect(),
            previous: Vec::new(),
        })
        .collect();
    for e in &entries {
        install::ensure_free(&lock, e)?;
    }

    let repository = open(&entry.repository, entry.branch.as_deref())?;
    let mut items = Vec::new();
    for e in entries {
        items.push(check(&repository, e, Some(&publisher), &external)?);
    }
    let who = describe_method(&publisher.method)?;
    if plan {
        return show_plan(&items, json);
    }
    let mut summary = String::from("You are about to INSTALL instructions for your agents:\n");
    items.iter().for_each(|i| summary.push_str(&describe(i)));
    summary.push_str(&format!("Signed by {}:\n{who}\n", entry.title));
    if is_new {
        summary.push_str(&format!(
            "  This is the first time you trust them. Their page about the key: {}\n",
            entry.evidence
        ));
    }
    if entry.custom {
        summary.push_str(
            "  The key comes from the catalog file you gave, not from heim's own list.\n",
        );
    }
    summary.push_str(LIMITS);
    if !confirm(&summary)? {
        return Err(Error::Refused("nothing was installed".into()));
    }
    finish(
        store,
        Vouch::Publisher(&publisher),
        items,
        "skill-add",
        json,
    )
}

const LIMITS: &str = "Only these exact versions will be TRUSTED. The signature says who made them, not that they are safe.";

const OWN_LIMITS: &str = "No publisher vouches for this: heim only knows where it came from. If you go on, YOU sign these exact files, and your agents will follow them. Read them first.";

/// `<address> [<skill>...]`: skills without a signature that heim can check.
fn add_own(
    store: &TrustStore,
    ids: &[String],
    parents: &[PathBuf],
    plan: bool,
    json: bool,
) -> Result<u8> {
    let (url, names) = match ids.split_first() {
        Some((url, names)) if !names.iter().any(|n| n.contains("://")) => (url, names),
        _ => {
            return Err(Error::Refused(
                "give one address, then the names of the skills there".into(),
            ));
        }
    };
    let address = fetch::parse_address(url)?;
    let repository = open(&address.url, address.branch.as_deref())?;
    let found = repository.skills(&address.folder, install::SIGNATURE)?;
    let mut folders = Vec::new();
    if names.is_empty() {
        folders.push(the_skill(&found, &address.folder, None)?);
    }
    for name in names {
        let folder = the_skill(&found, &address.folder, Some(name))?;
        if !folders.contains(&folder) {
            folders.push(folder);
        }
    }

    let external = store.load_external()?;
    let lock = Lock::load(&store.paths)?;
    let mut items: Vec<Item> = Vec::new();
    for (folder, signed) in folders {
        // A repository that is itself one skill gives it its name.
        let place = if folder.is_empty() {
            &address.url
        } else {
            &folder
        };
        let name = place.rsplit('/').next().unwrap_or(place);
        let name = name.trim_end_matches(".git").to_owned();
        if !fetch::is_plain_name(&name) {
            return Err(Error::Refused(format!(
                "`{}` cannot be the name of an installed skill",
                shown_up_to(&name, 80)
            )));
        }
        if items.iter().any(|i| i.candidate.entry.name == name) {
            return Err(Error::Refused(format!(
                "two of these skills are named `{name}`; add one of them"
            )));
        }
        let entry = Installed {
            dirs: parents.iter().map(|p| p.join(&name)).collect(),
            name,
            publisher: None,
            repository: address.url.clone(),
            branch: address.branch.clone(),
            folder: folder.clone(),
            commit: String::new(),
            digest: String::new(),
            installed_at: 0,
            previous: Vec::new(),
        };
        install::ensure_free(&lock, &entry)?;
        let mut item = check(&repository, entry, None, &external)?;
        if signed {
            item.better = in_catalog(&address.url, &folder)?;
        }
        items.push(item);
    }
    if plan {
        return show_plan(&items, json);
    }
    let (expires_at, until) = own_expiry(store)?;
    let mut summary =
        String::from("You are about to INSTALL and SIGN instructions for your agents:\n");
    items.iter().for_each(|i| summary.push_str(&describe(i)));
    summary.push_str(&format!("\n{until}{OWN_LIMITS}"));
    if !confirm(&summary)? {
        return Err(Error::Refused("nothing was installed".into()));
    }
    finish(
        store,
        Vouch::Operator { expires_at },
        items,
        "skill-add",
        json,
    )
}

/// The skill called `name`, by folder or by the last part of it. Without a
/// name: the one at the address, or the only one below it.
fn the_skill(found: &[(String, bool)], at: &str, name: Option<&str>) -> Result<(String, bool)> {
    let last = |folder: &str| folder.rsplit('/').next().unwrap_or(folder).to_owned();
    let matching: Vec<&(String, bool)> = match name {
        None => match found.iter().find(|(f, _)| f == at) {
            Some(exact) => vec![exact],
            None => found.iter().collect(),
        },
        Some(name) => {
            let wanted = name.trim_matches('/');
            match found.iter().find(|(f, _)| f == wanted) {
                Some(exact) => vec![exact],
                None => found.iter().filter(|(f, _)| last(f) == wanted).collect(),
            }
        }
    };
    if let [one] = matching.as_slice() {
        return Ok((*one).clone());
    }
    let listed = if matching.is_empty() {
        found.iter().collect()
    } else {
        matching
    };
    let names: Vec<&str> = listed.iter().map(|(f, _)| f.as_str()).collect();
    Err(Error::Refused(if names.is_empty() {
        "there is no skill there: no folder has a SKILL.md".into()
    } else {
        format!(
            "{}; add its name after the address:\n{}",
            match name {
                Some(name) => format!("which skill is `{}`?", shown_up_to(name, 80)),
                None => "there is more than one skill there".to_owned(),
            },
            files_line(
                "skills",
                &names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>()
            )
            .trim_end()
        )
    }))
}

/// `<publisher>/<skill>` when the built-in catalog has this very folder.
fn in_catalog(url: &str, folder: &str) -> Result<Option<String>> {
    let plain = |u: &str| {
        u.trim_end_matches('/')
            .trim_end_matches(".git")
            .to_lowercase()
    };
    Ok(catalog::load(None)?.into_iter().find_map(|e| {
        let name = match e.folder.as_str() {
            "" => Some(folder),
            parent => folder.strip_prefix(parent)?.strip_prefix('/'),
        }?;
        let same = plain(&e.repository) == plain(url) && fetch::is_plain_name(name);
        same.then(|| format!("{}/{name}", e.name))
    }))
}

/// When the operator's signature ends, as `heim sign` would choose it.
fn own_expiry(store: &TrustStore) -> Result<(Option<u64>, String)> {
    let Some(days) = store.load_config()?.default_expiry_days else {
        return Ok((None, String::new()));
    };
    let end = days
        .checked_mul(86_400)
        .and_then(|s| now().ok()?.checked_add(s));
    let end = end.ok_or_else(|| Error::Refused("expiry out of range".into()))?;
    Ok((
        Some(end),
        format!("Your signature lasts {days} days (default_expiry_days from config.toml).\n"),
    ))
}

fn finish(
    store: &TrustStore,
    vouch: Vouch<'_>,
    items: Vec<Item>,
    event: &str,
    json: bool,
) -> Result<u8> {
    let key = unlock(store)?;
    let candidates: Vec<Candidate> = items.into_iter().map(|i| i.candidate).collect();
    install::apply(store, &key, vouch, &candidates, now()?)?;
    if matches!(vouch, Vouch::Publisher(_)) {
        anchor_reminder(store);
    }
    let mut rows = Vec::new();
    for c in &candidates {
        let e = &c.entry;
        let row = json!({ "skill": e.id(), "signed_by_you": e.publisher.is_none(), "commit": e.commit, "digest": e.digest, "dirs": e.dirs });
        log_event(store, event, row.clone());
        rows.push(row);
    }
    if json {
        println!("{}", json!({ "installed": rows }));
    } else {
        for c in &candidates {
            for dir in &c.entry.dirs {
                println!("TRUSTED  {}  {}", c.entry.id(), dir.display());
            }
        }
    }
    Ok(0)
}

fn files_line(what: &str, names: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    let shown: Vec<String> = names
        .iter()
        .take(SHOWN_FILES)
        .map(|n| shown_up_to(n, 60))
        .collect();
    let more = match names.len().saturating_sub(SHOWN_FILES) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    format!("  {what:<8}: {}{more}\n", shown.join(", "))
}

fn describe(item: &Item) -> String {
    let (c, a) = (&item.candidate, &item.about);
    let mut out = format!(
        "\n{}\n  from    : {} at {}\n  files   : {} ({} that can run)\n",
        c.entry.id(),
        c.entry.repository,
        c.entry.commit.get(..12).unwrap_or(&c.entry.commit),
        c.files.len(),
        a.scripts.len()
    );
    let own = c.entry.publisher.is_none();
    if own {
        out.push_str(&files_line("can run", &a.scripts));
        out.push_str("  signer  : you, if you accept it; no publisher signature was checked\n");
    }
    out.push_str(&match (a.high_risk.len(), a.review) {
        (0, 0) => {
            "  scan    : nothing flagged (keywords only: this is not a clean bill)\n".to_owned()
        }
        (h, r) => format!(
            "  scan    : {h} high-risk and {r} to review (keywords only, false alarms are common)\n"
        ),
    });
    out.push_str(&files_line("flagged", &a.findings));
    if own {
        let page = item.page.as_deref();
        out.push_str(&page.map_or(String::new(), |p| format!("  read it : {p}\n")));
    }
    if let Some(better) = &item.better {
        out.push_str(&format!(
            "  WARNING : its publisher signs this skill. `heim add {better}` checks that; this does not.\n"
        ));
    }
    if let Some(ch) = &item.changes {
        out.push_str(&files_line("changed", &ch.changed));
        out.push_str(&files_line("added", &ch.added));
        out.push_str(&files_line("removed", &ch.removed));
    }
    if let Some(old) = &c.replaces
        && old.previous.contains(&c.entry.digest)
    {
        out.push_str("  WARNING : this is an OLDER version that you already replaced once.\n");
    }
    if let (
        Some(old),
        Some(Changes {
            added,
            changed,
            removed,
        }),
    ) = (&c.replaces, &item.changes)
        && old.digest == c.entry.digest
        && [added, changed, removed].iter().all(|l| l.is_empty())
    {
        out.push_str("  same version: this puts back or signs again what is missing\n");
    }
    for dir in &c.entry.dirs {
        out.push_str(&format!("  into    : {}\n", dir.display()));
    }
    out
}

fn show_plan(items: &[Item], json: bool) -> Result<u8> {
    if json {
        let rows: Vec<Value> = items
            .iter()
            .map(|i| {
                let c = &i.candidate;
                json!({
                    "skill": c.entry.id(),
                    "signer": c.signer,
                    "signed": c.entry.publisher.is_some(),
                    "page": i.page,
                    "repository": c.entry.repository,
                    "commit": c.entry.commit,
                    "digest": c.entry.digest,
                    "files": c.files.len(),
                    "scripts": i.about.scripts.len(),
                    "scan": { "high_risk": i.about.high_risk, "review": i.about.review },
                    "older_version": c.replaces.as_ref().is_some_and(|o| o.previous.contains(&c.entry.digest)),
                    "changes": i.changes,
                    "dirs": c.entry.dirs,
                })
            })
            .collect();
        println!("{}", json!({ "plan": rows }));
    } else {
        items.iter().for_each(|i| print!("{}", describe(i)));
        let own = |i: &Item| i.candidate.entry.publisher.is_none();
        println!(
            "\nNothing was changed: this is a plan.{}",
            if items.iter().any(own) {
                " Read a skill before you sign it."
            } else {
                " The signatures are valid."
            }
        );
        println!("To go ahead, run the same command without --plan in your own terminal.");
    }
    Ok(0)
}

// ---- update ----

pub(super) fn update(store: &TrustStore, ids: &[String], plan: bool, json: bool) -> Result<u8> {
    require_init(store)?;
    if !plan {
        require_terminal()?;
    }
    verified_store(store)?;
    let judge = Judge::new(store, now()?)?;
    let external = &judge.external;
    let lock = Lock::load(&store.paths)?;
    let mut wanted: Vec<&Installed> = Vec::new();
    for id in ids {
        let found = lock.find(id)?;
        if !wanted.contains(&found) {
            wanted.push(found);
        }
    }
    if ids.is_empty() {
        wanted = lock.skills.iter().collect();
    }

    let mut repositories: Vec<(&str, Option<&str>, Repository)> = Vec::new();
    // Skills of one publisher are confirmed and sealed together, and so are
    // the operator's own.
    let mut groups: Vec<(Option<&Publisher>, Vec<Item>)> = Vec::new();
    let mut current = Vec::new();
    let mut failed = Vec::new();
    for old in wanted {
        let publisher = match &old.publisher {
            None => None,
            Some(name) => {
                let known = external.publishers.iter().find(|p| p.name == *name);
                let problem = match (Format::Oms.require(), known) {
                    (Err(e), _) => e.to_string(),
                    (Ok(()), None) => format!("you no longer trust publisher `{name}`"),
                    (Ok(()), Some(_)) => String::new(),
                };
                if !problem.is_empty() {
                    failed.push((old.id(), problem));
                    continue;
                }
                known
            }
        };
        let source = (old.repository.as_str(), old.branch.as_deref());
        if !repositories.iter().any(|(u, b, _)| (*u, *b) == source) {
            repositories.push((source.0, source.1, open(source.0, source.1)?));
        }
        let repository = repositories
            .iter()
            .find(|(u, b, _)| (*u, *b) == source)
            .map(|(_, _, r)| r);
        let Some(repository) = repository else {
            continue;
        };
        match newer(repository, old, publisher, &judge) {
            Ok(None) => current.push(old.id()),
            Ok(Some(item)) => match groups.iter_mut().find(|(p, _)| *p == publisher) {
                Some((_, items)) => items.push(item),
                None => groups.push((publisher, vec![item])),
            },
            // One bad skill must not hold back the others.
            Err(e) => failed.push((old.id(), e.to_string())),
        }
    }
    for (id, why) in &failed {
        eprintln!("{id}: {why}");
    }
    if !json && !current.is_empty() {
        println!("Up to date: {}", current.join(", "));
    }
    let code = u8::from(!failed.is_empty());
    if plan {
        let items: Vec<Item> = groups.into_iter().flat_map(|(_, items)| items).collect();
        if !items.is_empty() || json {
            show_plan(&items, json)?;
        }
        return Ok(code);
    }
    if groups.is_empty() && json {
        println!("{}", json!({ "installed": [] }));
    }
    for (publisher, items) in groups {
        let mut summary = String::from("You are about to REPLACE installed skills:\n");
        items.iter().for_each(|i| summary.push_str(&describe(i)));
        let vouch = match publisher {
            Some(p) => {
                let who = format!("Signed by the publisher you trust as `{}`.\n", p.name);
                summary.push_str(&format!("{who}{LIMITS}"));
                Vouch::Publisher(p)
            }
            None => {
                let (expires_at, until) = own_expiry(store)?;
                summary.push_str(&format!("\n{until}{OWN_LIMITS}"));
                Vouch::Operator { expires_at }
            }
        };
        if !confirm(&summary)? {
            return Err(Error::Refused("nothing was replaced".into()));
        }
        finish(store, vouch, items, "skill-update", json)?;
    }
    Ok(code)
}

/// The latest version of `old`, or none when that is what is installed.
fn newer(
    repository: &Repository,
    old: &Installed,
    publisher: Option<&Publisher>,
    judge: &Judge,
) -> Result<Option<Item>> {
    judge.ensure_untouched(old)?;
    let in_place = old.dirs.iter().all(|d| {
        // An operator's signature can expire while the files stay the same.
        judge.on_disk(old, d) == OnDisk::Untouched(true)
            && (publisher.is_some() || judge.verify(old, d).state.is_trusted())
    });
    let mut previous = old.previous.clone();
    if !previous.contains(&old.digest) {
        previous.push(old.digest.clone());
    }
    let entry = Installed {
        previous,
        ..old.clone()
    };
    let mut item = check(repository, entry, publisher, &judge.external)?;
    let digest = item.candidate.entry.digest.clone();
    if digest == old.digest && in_place {
        return Ok(None);
    }
    item.candidate.entry.previous.retain(|d| *d != digest);
    item.changes = old
        .dirs
        .first()
        .map(|d| install::changes(d, &item.candidate.files));
    item.candidate.replaces = Some(old.clone());
    Ok(Some(item))
}

// ---- remove and list ----

pub(super) fn remove(store: &TrustStore, id: &str, json: bool) -> Result<u8> {
    require_init(store)?;
    require_terminal()?;
    verified_store(store)?;
    let entry = Lock::load(&store.paths)?.find(id)?.clone();
    if entry.publisher.is_some() {
        Format::Oms.require()?;
    }
    Judge::new(store, now()?)?.ensure_untouched(&entry)?;
    let mut summary = format!(
        "You are about to DELETE {} and stop trusting its version:\n",
        entry.id()
    );
    for dir in &entry.dirs {
        summary.push_str(&format!("  {}\n", dir.display()));
    }
    if !confirm(summary.trim_end())? {
        return Err(Error::Refused("nothing was removed".into()));
    }
    let key = match entry.publisher {
        Some(_) => Some(unlock(store)?),
        None => None,
    };
    install::remove(store, key.as_ref(), &entry.id(), now()?)?;
    if key.is_some() {
        anchor_reminder(store);
    }
    log_event(
        store,
        "skill-remove",
        json!({ "skill": entry.id(), "dirs": entry.dirs }),
    );
    if json {
        println!("{}", json!({ "skill": entry.id(), "removed": true }));
    } else {
        println!("Removed {}", entry.id());
    }
    Ok(0)
}

pub(super) fn list(store: &TrustStore, json: bool) -> Result<u8> {
    require_init(store)?;
    let lock = Lock::load(&store.paths)?;
    let judge = Judge::new(store, now()?)?;
    let mut results = Vec::new();
    let mut rows = Vec::new();
    for s in &lock.skills {
        for dir in &s.dirs {
            let r = judge.verify(s, dir);
            rows.push(json!({ "skill": s.id(), "signed_by_you": s.publisher.is_none(), "commit": s.commit, "installed_at": s.installed_at, "report": r }));
            results.push(r);
        }
    }
    let audit = AuditReport {
        root: String::new(),
        results,
    };
    if json {
        println!("{}", json!({ "skills": rows }));
    } else if lock.skills.is_empty() {
        println!("No skills installed with `heim add`. Find some with `heim search`.");
    } else {
        for (row, r) in rows.iter().zip(&audit.results) {
            let by_you = row["signed_by_you"] == true;
            println!(
                "{}{}",
                row["skill"].as_str().unwrap_or_default(),
                if by_you { "  (signed by you)" } else { "" }
            );
            print_report(r);
        }
    }
    Ok(audit.exit_code())
}
