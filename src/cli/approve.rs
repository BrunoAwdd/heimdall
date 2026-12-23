//! `heim approve` and `heim changes`: what the agents of this machine load, and
//! what is different from the last time the operator looked.

use super::*;
use crate::approved::{self, Approved, Change, Kinds, Seen, date};
use crate::hook;
use crate::scan::{FileScan, TrustOf};

/// Lines of `heim changes`; the rest is counted.
const SHOWN: usize = 40;
/// Lines of the message when a session starts.
const SHOWN_IN_HOOK: usize = 6;

/// A change, with what the scan says of the file.
pub(super) struct Looked {
    change: Change,
    scan: Option<FileScan>,
}

impl Looked {
    /// A file that is gone cannot instruct anybody: worth a line, no alarm.
    fn counts(&self) -> bool {
        self.change.change != Kinds::Removed
    }

    fn line(&self) -> String {
        let c = &self.change;
        let was = c.was.as_ref().map(|v| format!("  (you approved {v})"));
        let risk = match &self.scan {
            Some(f) if f.triage == Triage::HighRisk => "  <-- high-risk",
            _ => "",
        };
        format!(
            "{:<8} {}  {}{}{risk}",
            c.change.as_str(),
            c.of,
            c.shown,
            was.unwrap_or_default()
        )
    }

    fn print(&self) {
        println!("  {}", self.line());
        for a in self.scan.iter().flat_map(|f| &f.active) {
            let alarm = a.alarm.map_or(String::new(), |w| format!("  <-- {w}"));
            println!(
                "           {:<8} {}: {}{alarm}",
                a.effect.as_str(),
                a.at,
                a.what
            );
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "change": self.change.change.as_str().to_lowercase(),
            "path": self.change.path,
            "approved_version": self.change.was,
            "scan": self.scan,
        })
    }
}

/// Leaves out the files that the operator signed one by one: `heim sign` and
/// `heim add` are approvals too.
fn look(changes: Vec<Change>, trust: Option<&TrustOf<'_>>) -> Vec<Looked> {
    let one = |change: Change| {
        let scan = change.found.as_ref().and_then(|f| {
            let files = vec![(f.path.clone(), f.kind)];
            ScanReport::of(&f.path, files, trust).files.pop()
        });
        let state = scan.as_ref().and_then(|f| f.trust_state.as_deref());
        (state != Some(TrustState::Trusted.as_str())).then_some(Looked { change, scan })
    };
    let mut all: Vec<Looked> = changes.into_iter().filter_map(one).collect();
    // What runs or looks bad first; what is gone last.
    all.sort_by_key(|l| {
        let (risk, runs) = match &l.scan {
            Some(f) => (f.triage == Triage::HighRisk, !f.active.is_empty()),
            None => (false, false),
        };
        (!l.counts(), !risk, !runs)
    });
    all
}

/// Where things stand against the list.
pub(super) enum Since {
    Nothing,
    Approved {
        list: Approved,
        changes: Vec<Looked>,
        unread: Vec<String>,
    },
    /// The list exists and cannot be relied on.
    Broken(Error),
}

pub(super) fn since(store: &TrustStore, trust: Option<&TrustOf<'_>>) -> Since {
    match approved::load(store) {
        Ok(None) => Since::Nothing,
        Err(e) => Since::Broken(e),
        Ok(Some(list)) => {
            let seen = approved::observe(&store.paths);
            Since::Approved {
                changes: look(approved::changes(&list.files, &seen), trust),
                unread: seen.unread,
                list,
            }
        }
    }
}

impl Since {
    pub(super) fn exit_code(&self) -> u8 {
        match self {
            Since::Nothing => 0,
            Since::Broken(_) => 21,
            Since::Approved { changes, .. } if changes.iter().any(Looked::counts) => 20,
            Since::Approved { .. } => 0,
        }
    }

    pub(super) fn to_json(&self) -> Value {
        match self {
            Since::Nothing => Value::Null,
            Since::Broken(e) => json!({ "error": e.to_string() }),
            Since::Approved {
                list,
                changes,
                unread,
            } => json!({
                "approved_at": list.at,
                "files": list.count(),
                "changes": changes.iter().map(Looked::to_json).collect::<Vec<_>>(),
                "unread": unread,
            }),
        }
    }

    pub(super) fn print(&self) {
        match self {
            Since::Nothing => println!(
                "\nHave you looked at this? `heim approve` remembers it, and heim tells you when any of it changes."
            ),
            Since::Broken(e) => println!("\nCANNOT TELL WHAT CHANGED: {e}"),
            Since::Approved {
                list,
                changes,
                unread,
            } => {
                let (n, day) = (changes.iter().filter(|c| c.counts()).count(), date(list.at));
                println!();
                match n {
                    0 => println!("Nothing new or changed since you approved it on {day}."),
                    n => println!("{n} file(s) new or changed since you approved it on {day}:"),
                }
                print_changes(changes, unread);
                if n > 0 {
                    println!("Look at them (`heim review <file>`), then `heim approve`.");
                }
            }
        }
    }
}

fn print_changes(changes: &[Looked], unread: &[String]) {
    changes.iter().take(SHOWN).for_each(Looked::print);
    if changes.len() > SHOWN {
        println!("  and {} more (--json lists all)", changes.len() - SHOWN);
    }
    for path in unread.iter().take(5) {
        println!("  not compared: {}", shown_up_to(path, 200));
    }
    if unread.len() > 5 {
        println!(
            "  and {} more that heim could not compare",
            unread.len() - 5
        );
    }
}

pub(super) fn changes(store: &TrustStore, for_hook: bool, json: bool) -> Result<u8> {
    let trust = skills::trust_of(store).ok();
    let trust = trust.as_ref().map(|t| t as &TrustOf<'_>);
    let since = since(store, trust);
    if for_hook {
        if let Some(answer) = hook_answer(&since) {
            println!("{answer}");
        }
        // Anything else would be shown as a failure of the hook.
        return Ok(0);
    }
    match since {
        Since::Broken(e) => Err(e),
        Since::Nothing if !json => Err(Error::Refused(
            "you have not approved anything on this machine yet; see `heim scan --global`, then `heim approve`"
                .into(),
        )),
        since if json => {
            println!("{}", since.to_json());
            Ok(since.exit_code())
        }
        since => {
            since.print();
            Ok(since.exit_code())
        }
    }
}

fn hook_answer(since: &Since) -> Option<Value> {
    match since {
        Since::Nothing => Some(hook::answer(
            "heim: the list of what you approved is gone. Run `heim scan --global`, then `heim approve`.",
            0,
        )),
        Since::Broken(e) => Some(hook::answer(
            &format!("heim: cannot tell what changed: {e}"),
            0,
        )),
        Since::Approved { list, changes, .. } => {
            let all: Vec<&Looked> = changes.iter().filter(|c| c.counts()).collect();
            if all.is_empty() {
                return None;
            }
            let mut text = format!(
                "heim: {} file(s) that Claude Code or another agent loads are new or changed since you approved them on {}:\n",
                all.len(),
                date(list.at)
            );
            for l in all.iter().take(SHOWN_IN_HOOK) {
                text.push_str(&format!("  {}\n", l.line()));
            }
            if all.len() > SHOWN_IN_HOOK {
                text.push_str(&format!("  and {} more\n", all.len() - SHOWN_IN_HOOK));
            }
            text.push_str("See them with `heim changes`, accept them with `heim approve`.");
            Some(hook::answer(&text, all.len()))
        }
    }
}

// ---- approve ----

fn settings_file(store: &TrustStore) -> PathBuf {
    store.paths.claude_dir.join("settings.json")
}

fn hook_command() -> Result<String> {
    let program = std::env::current_exe().map_err(|e| Error::io(Path::new("heim"), e))?;
    hook::command_for(&program)
}

pub(super) fn approve(store: &TrustStore, no_hook: bool, json: bool) -> Result<u8> {
    require_init(store)?;
    require_terminal()?;
    verified_store(store)?;
    let trust = trust_for_scan(store);
    let trust = trust.as_ref().map(|t| t as &TrustOf<'_>);
    let mut seen = approved::observe(&store.paths);

    // What the settings will be, before anything is asked.
    let settings = settings_file(store);
    let edit = match no_hook || !store.paths.claude_dir.is_dir() {
        true => None,
        false => {
            let old = policy::read_existing(&policy::resolve(&settings))?;
            let text = old.clone().unwrap_or_default();
            let new = hook::add(&text, &hook_command()?)?;
            (new != text).then_some((old, new))
        }
    };

    let before = match approved::load(store) {
        Ok(list) => list,
        Err(e) => {
            println!("The last list cannot be used, so all of it is shown again: {e}\n");
            None
        }
    };
    match &before {
        None => {
            let places = global::places(&store.paths, &[]);
            print_places(&GlobalReport::run(places, trust), false, trust.is_some());
        }
        Some(list) => {
            let differences = approved::changes(&list.files, &seen);
            if differences.is_empty() && edit.is_none() {
                println!(
                    "Nothing changed since you approved it on {}.",
                    date(list.at)
                );
                return Ok(0);
            }
            println!("Since you approved it on {}:", date(list.at));
            let looked = look(differences, trust);
            if looked.is_empty() {
                println!("  only files that you signed one by one");
            }
            print_changes(&looked, &seen.unread);
        }
    }

    let total: usize = seen.files.values().map(|f| f.len()).sum();
    let mut summary = format!(
        "\nYou are about to approve what the agents on this machine load now: {total} file(s) and folders.\n\
         heim will tell you when any of it changes. It does not make a file TRUSTED, and it does not say that a file is safe."
    );
    if edit.is_some() {
        summary.push_str(&format!(
            "\nIt also adds a check to {}, so that Claude Code tells you when a session starts (`--no-hook` leaves it out).",
            settings.display()
        ));
    }
    if !confirm(&summary)? {
        return Err(Error::Refused("nothing was approved or changed".into()));
    }
    let key = unlock(store)?;
    if let Some((old, new)) = &edit {
        install_hook(&settings, old.as_deref(), new, &mut seen)?;
    }
    let list = approved::save(store, seen.files, &key, now()?)?;
    log_event(store, "approve", json!({ "files": list.count() }));
    if json {
        println!(
            "{}",
            json!({ "approved": list.count(), "hook_added": edit.is_some() })
        );
    } else {
        println!(
            "Approved. `heim changes` shows what is different from now on{}.",
            match edit {
                Some(_) => ", and Claude Code tells you when a session starts",
                None => "",
            }
        );
    }
    Ok(0)
}

/// Writes the settings the operator agreed to and puts exactly those into the
/// list, unless the file changed since it was read.
fn install_hook(settings: &Path, old: Option<&str>, new: &str, seen: &mut Seen) -> Result<()> {
    let path = policy::resolve(settings);
    if policy::read_existing(&path)?.as_deref() != old || !seen.holds(settings, old) {
        return Err(Error::Refused(format!(
            "{} changed while you were looking; nothing was approved, run it again",
            settings.display()
        )));
    }
    if old.is_some() {
        policy::backup_once(&path)?;
    }
    write_atomic(&path, new.as_bytes(), policy::existing_mode(&path))?;
    seen.put_settings(settings, new);
    Ok(())
}

pub(super) fn remove_hook(store: &TrustStore) -> Result<()> {
    let path = policy::resolve(&settings_file(store));
    let Some(text) = policy::read_existing(&path)? else {
        return Ok(());
    };
    // Not ours to complain about when heim never wrote in it.
    if !text.contains("changes --hook") {
        return Ok(());
    }
    let new = hook::remove(&text)?;
    if new != text {
        write_atomic(&path, new.as_bytes(), policy::existing_mode(&path))?;
    }
    Ok(())
}
