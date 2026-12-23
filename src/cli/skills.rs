//! `heim search`, `add`, `update`, `remove` and `list`: skills signed by
//! others, from their repository to the agent's folder.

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
use crate::fetch::Repository;
use crate::install::{self, Candidate, Changes, Installed, Lock, OnDisk};
use crate::publisher::{External, Publisher};
use crate::scan::{ScanReport, Triage};
use crate::signature::sig_path;
use crate::trust_store::{TrustStore, shown_up_to};
use crate::verifier::{Report, TrustState};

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

pub(super) fn installed_dirs(store: &TrustStore) -> Vec<PathBuf> {
    match Format::Oms.require() {
        Ok(()) => lock_or_warn(store).real_dirs(),
        Err(_) => Vec::new(),
    }
}

/// The folder installed with `heim add` whose signature covers `path`, unless
/// the operator signed `path` natively.
pub(super) fn folder_of(store: &TrustStore, path: &Path) -> Option<PathBuf> {
    Format::Oms.require().ok()?;
    if sig_path(path).symlink_metadata().is_ok() {
        return None;
    }
    lock_or_warn(store).folder_of(path)
}

/// The report of the installed folder `dir`, for `path` in it.
pub(super) fn verify_inside(trust: &Trust<'_>, path: &Path, dir: &Path) -> Result<Report> {
    let mut report = trust.external()?.verify(dir, Format::Oms, None);
    if path.canonicalize().ok().as_deref() != Some(dir) {
        report.detail = format!(
            "{} (the signature covers the whole skill, {})",
            report.detail,
            dir.display()
        );
    }
    report.path = path.to_string_lossy().into_owned();
    Ok(report)
}

// ---- search ----

pub(super) fn search(
    store: &TrustStore,
    text: Option<&str>,
    file: Option<&Path>,
    json: bool,
) -> Result<u8> {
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
    scripts: usize,
    high_risk: Vec<String>,
    review: usize,
}

fn look_at(dir: &Path) -> Result<About> {
    let scan = ScanReport::run(dir, None)?;
    let flagged = scan.files.iter().filter(|f| f.triage == Triage::HighRisk);
    let relative = |path: &str| {
        let path = Path::new(path).strip_prefix(dir).unwrap_or(Path::new(path));
        path.to_string_lossy().replace('\\', "/")
    };
    Ok(About {
        scripts: 0,
        high_risk: flagged.map(|f| relative(&f.path)).collect(),
        review: scan.count(Triage::Review),
    })
}

struct Item {
    candidate: Candidate,
    about: About,
    changes: Option<Changes>,
}

fn check(
    repository: &Repository,
    entry: Installed,
    publisher: &Publisher,
    external: &External,
) -> Result<Item> {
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
    about.scripts = files.filter(|f| f.executable || script(&f.path)).count();
    Ok(Item {
        candidate,
        about,
        changes: None,
    })
}

pub(super) fn add(
    store: &TrustStore,
    ids: &[String],
    to: Destination<'_>,
    file: Option<&Path>,
    plan: bool,
    json: bool,
) -> Result<u8> {
    Format::Oms.require()?;
    require_init(store)?;
    if !plan {
        require_terminal()?;
    }
    verified_store(store)?;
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
    let parents = match to {
        Destination::Agents(selector) => install::skill_dirs(&store.paths, selector)?,
        Destination::Folder(dir) => {
            vec![std::path::absolute(dir).map_err(|e| Error::io(dir, e))?]
        }
    };
    let lock = Lock::load(&store.paths)?;
    let entries: Vec<Installed> = wanted
        .iter()
        .map(|(_, skill)| Installed {
            name: (*skill).to_owned(),
            publisher: entry.name.clone(),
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
        items.push(check(&repository, e, &publisher, &external)?);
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
    finish(store, &publisher, items, "skill-add", json)
}

const LIMITS: &str = "Only these exact versions will be TRUSTED. The signature says who made them, not that they are safe.";

fn finish(
    store: &TrustStore,
    publisher: &Publisher,
    items: Vec<Item>,
    event: &str,
    json: bool,
) -> Result<u8> {
    let key = unlock(store)?;
    let candidates: Vec<Candidate> = items.into_iter().map(|i| i.candidate).collect();
    install::apply(store, &key, publisher, &candidates, now()?)?;
    anchor_reminder(store);
    let mut rows = Vec::new();
    for c in &candidates {
        let e = &c.entry;
        let row =
            json!({ "skill": e.id(), "commit": e.commit, "digest": e.digest, "dirs": e.dirs });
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
        a.scripts
    );
    out.push_str(&match (a.high_risk.len(), a.review) {
        (0, 0) => {
            "  scan    : nothing flagged (keywords only: this is not a clean bill)\n".to_owned()
        }
        (h, r) => format!(
            "  scan    : {h} high-risk and {r} to review (keywords only, false alarms are common)\n"
        ),
    });
    out.push_str(&files_line("flagged", &a.high_risk));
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
                    "signer": c.report.signer,
                    "repository": c.entry.repository,
                    "commit": c.entry.commit,
                    "digest": c.entry.digest,
                    "files": c.files.len(),
                    "scripts": i.about.scripts,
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
        println!("\nThe signatures are valid. Nothing was changed: this is a plan.");
        println!("To go ahead, run the same command without --plan in your own terminal.");
    }
    Ok(0)
}

// ---- update ----

pub(super) fn update(store: &TrustStore, ids: &[String], plan: bool, json: bool) -> Result<u8> {
    Format::Oms.require()?;
    require_init(store)?;
    if !plan {
        require_terminal()?;
    }
    verified_store(store)?;
    let external = store.load_external()?;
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
    // Skills of one publisher are confirmed and sealed together.
    let mut groups: Vec<(&Publisher, Vec<Item>)> = Vec::new();
    let mut current = Vec::new();
    let mut failed = Vec::new();
    for old in wanted {
        let source = (old.repository.as_str(), old.branch.as_deref());
        if !repositories.iter().any(|(u, b, _)| (*u, *b) == source) {
            repositories.push((source.0, source.1, open(source.0, source.1)?));
        }
        let repository = repositories
            .iter()
            .find(|(u, b, _)| (*u, *b) == source)
            .map(|(_, _, r)| r);
        let publisher = external.publishers.iter().find(|p| p.name == old.publisher);
        let (Some(repository), Some(publisher)) = (repository, publisher) else {
            failed.push((
                old.id(),
                format!("you no longer trust publisher `{}`", old.publisher),
            ));
            continue;
        };
        match newer(repository, old, publisher, &external) {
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
        summary.push_str(&format!(
            "Signed by the publisher you trust as `{}`.\n{LIMITS}",
            publisher.name
        ));
        if !confirm(&summary)? {
            return Err(Error::Refused("nothing was replaced".into()));
        }
        finish(store, publisher, items, "skill-update", json)?;
    }
    Ok(code)
}

/// The latest version of `old`, or none when that is what is installed.
fn newer(
    repository: &Repository,
    old: &Installed,
    publisher: &Publisher,
    external: &External,
) -> Result<Option<Item>> {
    let ts = now()?;
    let states: Vec<OnDisk> = old
        .dirs
        .iter()
        .map(|d| install::on_disk(external, old, d, ts))
        .collect();
    install::ensure_untouched(external, old, ts)?;
    let mut previous = old.previous.clone();
    if !previous.contains(&old.digest) {
        previous.push(old.digest.clone());
    }
    let entry = Installed {
        previous,
        ..old.clone()
    };
    let mut item = check(repository, entry, publisher, external)?;
    let digest = item.candidate.entry.digest.clone();
    if digest == old.digest && states.iter().all(|s| *s == OnDisk::Untouched(true)) {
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
    Format::Oms.require()?;
    require_init(store)?;
    require_terminal()?;
    verified_store(store)?;
    let entry = Lock::load(&store.paths)?.find(id)?.clone();
    install::ensure_untouched(&store.load_external()?, &entry, now()?)?;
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
    let key = unlock(store)?;
    install::remove(store, &key, &entry.id(), now()?)?;
    anchor_reminder(store);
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
    Format::Oms.require()?;
    require_init(store)?;
    let lock = Lock::load(&store.paths)?;
    let verifier = ExternalVerifier::new(store.load_external()?, now()?);
    let mut results = Vec::new();
    let mut rows = Vec::new();
    for s in &lock.skills {
        for dir in &s.dirs {
            let mut r = verifier.verify(dir, Format::Oms, None);
            // Trusted, but through a wider scope the operator gave.
            if r.state.is_trusted() && r.digest.as_ref() != Some(&s.digest) {
                r.state = TrustState::ScopeMismatch;
                r.detail = "a version other than the one heim installed".into();
            }
            rows.push(json!({ "skill": s.id(), "commit": s.commit, "installed_at": s.installed_at, "report": r }));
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
            println!("{}", row["skill"].as_str().unwrap_or_default());
            print_report(r);
        }
    }
    Ok(audit.exit_code())
}
