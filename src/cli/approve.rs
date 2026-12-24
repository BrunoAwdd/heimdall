//! `heim approve` and `heim changes`: what the agents of this machine load, and
//! what is different from the last time the operator looked.

use super::*;
use crate::approved::{self, Approved, Change, Choices, Kinds, Log, when};
use crate::diff;
use crate::hook::{self, Host, Want};
use crate::platform;
use crate::scan::{FileScan, TrustOf};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long to wait before each further look at what seems to be different.
const LOOK_AGAIN: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
];
const TRUST_IN_CODEX: &str = "Codex does not run a new check until you trust it, and does not say so: open Codex, type /hooks and trust it.";
/// Lines of `heim changes`; the rest is counted.
const SHOWN: usize = 40;
/// Lines of the difference in one file.
const DIFF_LINES: usize = 200;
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

    fn print_diff(&self) {
        if !self.counts() {
            return;
        }
        println!("\n{}", self.line());
        match self.change.texts() {
            Some((old, new)) => diff::lines(&old, &new, DIFF_LINES)
                .iter()
                .for_each(|l| println!("  {l}")),
            None if self.change.change == Kinds::New => {
                println!(
                    "  new; read it with `heim review {}`",
                    self.change.path.display()
                );
            }
            None => println!("  the version you approved is not on this machine any more"),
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

/// [`since`] for the hooks. A program that writes a file again, with the same
/// text, leaves it empty or half written for a moment, and a check in that
/// moment would stop the agent for nothing. So what seems to be different is
/// looked at again, and only what is different every time counts. This lets
/// nothing pass that a check at another moment would have stopped for good.
///
/// Also says how often it looked, and what was only different for a moment.
fn since_settled(store: &TrustStore, trust: Option<&TrustOf<'_>>) -> (Since, usize, Vec<String>) {
    let mut last = since(store, trust);
    let first = last.names();
    let mut looks = 1;
    for wait in LOOK_AGAIN {
        if last.names().is_empty() {
            break;
        }
        std::thread::sleep(wait);
        looks += 1;
        let mut now = since(store, trust);
        if let (Since::Approved { changes: old, .. }, Since::Approved { changes: new, .. }) =
            (&last, &mut now)
        {
            new.retain(|n| {
                !n.counts()
                    || old
                        .iter()
                        .any(|o| o.counts() && o.change.path == n.change.path)
            });
        }
        last = now;
    }
    let left = last.names();
    let passed = first.into_iter().filter(|n| !left.contains(n)).collect();
    (last, looks, passed)
}

impl Since {
    /// `CHANGED <path in its place>` for everything that counts.
    fn names(&self) -> Vec<String> {
        let Since::Approved { changes, .. } = self else {
            return Vec::new();
        };
        let counted = changes.iter().filter(|l| l.counts());
        counted
            .map(|l| format!("{} {}", l.change.change.as_str(), l.change.shown))
            .collect()
    }

    /// What to log of this run. Without a list to rely on, everything.
    fn log(&self) -> Log {
        match self {
            Since::Approved { list, .. } => list.choices.log,
            _ => Log::All,
        }
    }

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
                let (n, day) = (changes.iter().filter(|c| c.counts()).count(), when(list.at));
                println!();
                match n {
                    0 => println!("Nothing new or changed since you approved it on {day}."),
                    n => println!("{n} file(s) new or changed since you approved it on {day}:"),
                }
                print_changes(changes, unread);
                if changes.iter().any(|c| c.change.texts().is_some()) {
                    println!("`heim changes --diff` shows the lines that differ.");
                }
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

/// `heim changes --diff`.
pub(super) fn diff(store: &TrustStore) -> Result<u8> {
    let trust = skills::trust_of(store).ok();
    let since = since(store, trust.as_ref().map(|t| t as &TrustOf<'_>));
    if let Since::Approved { changes, .. } = &since {
        changes.iter().take(SHOWN).for_each(Looked::print_diff);
        if changes.len() > SHOWN {
            println!("\nand {} more files", changes.len() - SHOWN);
        }
        println!();
    }
    finish(since, false)
}

/// After heim itself wrote into the files of the agents: those are changes too,
/// and an agent that heim blocks would stop at its next action. It is said and
/// not approved, because something else may have changed as well.
pub(super) fn print_next(store: &TrustStore, setup: bool) {
    // After `uninstall` nobody may be left to be told.
    let any = blockable(store)
        .iter()
        .any(|a| hook_state(store, a).is_some());
    if !setup && !any {
        return;
    }
    let trust = skills::trust_of(store).ok();
    match since(store, trust.as_ref().map(|t| t as &TrustOf<'_>)) {
        Since::Nothing if setup => println!(
            "\nNext, if you want it:\n  \
             heim approve   look at what your agents load now; heim tells you when any of it changes\n  \
             heim config    your settings, such as stopping an agent until you have looked at a change"
        ),
        Since::Nothing => {}
        Since::Approved { changes, .. } => {
            let n = changes.iter().filter(|c| c.counts()).count();
            if n == 0 {
                return;
            }
            println!(
                "\nNow run `heim approve`: {n} file(s) that your agents load are not as you approved them. Those that heim itself has just written count too."
            );
            let blocked: Vec<&str> = blockable(store)
                .into_iter()
                .filter(|a| matches!(hook_state(store, a), Some("blocks" | "enforced")))
                .collect();
            if !blocked.is_empty() {
                println!(
                    "Until then heim stops every action of {}.",
                    blocked.join(", ")
                );
            }
        }
        Since::Broken(e) => println!("\nCANNOT TELL WHAT CHANGED: {e}"),
    }
}

pub(super) fn changes(store: &TrustStore, for_hook: bool, json: bool) -> Result<u8> {
    let trust = skills::trust_of(store).ok();
    let trust = trust.as_ref().map(|t| t as &TrustOf<'_>);
    let started = std::time::Instant::now();
    if for_hook {
        let (since, looks, passed) = since_settled(store, trust);
        let (result, files) = match &since {
            Since::Nothing => ("no-list", 0),
            Since::Broken(_) => ("broken", 0),
            Since::Approved { changes, .. } => {
                match changes.iter().filter(|c| c.counts()).count() {
                    0 => ("pass", 0),
                    n => ("block", n),
                }
            }
        };
        // At the start of a session nothing is stopped: it only tells.
        let result = if result == "block" { "warn" } else { result };
        log_check(
            store,
            "session-start",
            result,
            started,
            files,
            "",
            Vec::new(),
            (looks, passed),
            since.log(),
        );
        if let Some(answer) = hook_answer(&since) {
            println!("{answer}");
        }
        // Anything else would be shown as a failure of the hook.
        return Ok(0);
    }
    let done = finish(since(store, trust), json);
    if !json && hook_trusted(store, "codex") == Some(false) {
        println!("Codex skips the check of heim until you trust it: open Codex and type /hooks.");
    }
    done
}

fn finish(since: Since, json: bool) -> Result<u8> {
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
                when(list.at)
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

/// What `heim changes --block` ends with: 0 lets the action pass, 2 stops it.
/// Whatever keeps heim from comparing stops it too.
pub(super) fn block(store: &TrustStore) -> u8 {
    let started = std::time::Instant::now();
    let trust = skills::trust_of(store).ok();
    let (since, looks, passed) = since_settled(store, trust.as_ref().map(|t| t as &TrustOf<'_>));
    let names = since.names().into_iter().take(10).collect();
    let log = since.log();
    let (result, files, why, names) = match since {
        Since::Nothing => (
            "no-list",
            0,
            "the list of what the user approved is missing".to_owned(),
            Vec::new(),
        ),
        Since::Broken(_) => (
            "broken",
            0,
            "the list of what the user approved cannot be relied on".to_owned(),
            Vec::new(),
        ),
        Since::Approved { changes, .. } => {
            let counted: Vec<&Looked> = changes.iter().filter(|c| c.counts()).collect();
            match counted.is_empty() {
                true => ("pass", 0, String::new(), names),
                false => ("block", counted.len(), kinds_of(&counted), names),
            }
        }
    };
    log_check(
        store,
        "block",
        result,
        started,
        files,
        &why,
        names,
        (looks, passed),
        log,
    );
    if result == "pass" {
        return 0;
    }
    eprintln!("{}", hook::stopped(files, &why));
    2
}

/// What `checks.jsonl` keeps of one run. The names are escaped by `shown`; they
/// are for the operator who reads the file, and never go into what the agent is told.
#[allow(clippy::too_many_arguments)]
fn log_check(
    store: &TrustStore,
    mode: &str,
    result: &str,
    started: std::time::Instant,
    files: usize,
    why: &str,
    mut names: Vec<String>,
    (looks, mut passed): (usize, Vec<String>),
    log: Log,
) {
    // A stop that a second look prevented is worth a line too, although it passed.
    let takes = log.takes(result) || (log == Log::Blocks && looks > 1);
    if !takes || !store.is_initialized() {
        return;
    }
    if store.load_config().is_ok_and(|c| !c.log_file_names) {
        names.clear();
        passed.clear();
    }
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return;
    };
    crate::audit::CheckLog::new(&store.paths).record(
        json!({
            "mode": mode,
            "result": result,
            "ms": started.elapsed().as_millis() as u64,
            "files": files,
            "why": why,
            "names": names,
            "looks": looks,
            "only_for_a_moment": passed.iter().take(10).collect::<Vec<_>>(),
            "io_stall": crate::audit::io_stall_percent(),
        }),
        now.as_secs(),
    );
}

/// "2 changed (claude skills), 1 new (codex plugins)": only what heim knows
/// about the kind and the place of each file, and never a name from a file.
fn kinds_of(changes: &[&Looked]) -> String {
    let mut groups: BTreeMap<(&'static str, &str), usize> = BTreeMap::new();
    for l in changes {
        let c = &l.change;
        *groups.entry((c.change.as_str(), &c.of)).or_default() += 1;
    }
    let mut parts: Vec<String> = groups
        .iter()
        .take(SHOWN_IN_HOOK)
        .map(|((kind, of), n)| format!("{n} {} ({of})", kind.to_lowercase()))
        .collect();
    if groups.len() > SHOWN_IN_HOOK {
        parts.push(format!("and {} more kinds", groups.len() - SHOWN_IN_HOOK));
    }
    let risky = changes
        .iter()
        .filter(|l| matches!(&l.scan, Some(f) if f.triage == Triage::HighRisk))
        .count();
    let risk = match risky {
        0 => String::new(),
        n => format!("; {n} of them the scan of heim marks high-risk"),
    };
    format!("{}{risk}", parts.join(", "))
}

/// Reads what the agent sends to a hook, and forgets it: an agent that cannot
/// write all of it may take the hook for one that failed.
pub(super) fn with_stdin_read<T>(work: impl FnOnce() -> T) -> T {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        return work();
    }
    let (done, all_read) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
        let _ = done.send(());
    });
    let result = work();
    let _ = all_read.recv_timeout(std::time::Duration::from_secs(2));
    result
}

// ---- approve ----

/// The agents in use that heim can put a hook into, with the file it goes to.
fn hosts(store: &TrustStore) -> Vec<(&'static Host, PathBuf)> {
    let agents = adapters::resolve(&store.paths).into_iter();
    agents
        .filter_map(|a| Some((Host::of(&a.name)?, a.target.parent()?.to_owned())))
        .filter(|(_, folder)| folder.is_dir())
        .map(|(host, folder)| (host, folder.join(host.file)))
        .collect()
}

/// The agents of this machine that heim can block.
pub(super) fn blockable(store: &TrustStore) -> Vec<&'static str> {
    hosts(store).iter().map(|(h, _)| h.agent).collect()
}

fn own_program(host: &Host) -> Result<String> {
    let program = std::env::current_exe().map_err(|e| Error::io(Path::new("heim"), e))?;
    host.word_for(&program)
}

/// What is to be written into the settings of one agent.
struct Edit {
    host: &'static Host,
    path: PathBuf,
    old: Option<String>,
    /// `None` when nothing is left to keep the file for.
    new: Option<String>,
    does: Does,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Does {
    Nothing,
    Warns,
    Blocks,
}

/// Whether `host` is one of the agents that the user named; no name is all.
fn is_named(agents: &[String], host: &Host) -> bool {
    agents.is_empty() || agents.iter().any(|a| a == host.agent)
}

/// The names must be of agents that heim can block and that are in use.
fn check_names(store: &TrustStore, agents: &[String]) -> Result<()> {
    let known = blockable(store);
    match agents.iter().find(|a| !known.contains(&a.as_str())) {
        None => Ok(()),
        Some(a) => Err(Error::Refused(format!(
            "heim cannot block `{}` here; the agents on this machine that it can block: {}",
            shown_up_to(a, 40),
            if known.is_empty() {
                "none".to_owned()
            } else {
                known.join(", ")
            }
        ))),
    }
}

impl From<Want> for Does {
    fn from(want: Want) -> Does {
        match (want.block, want.warn) {
            (true, _) => Does::Blocks,
            (false, true) => Does::Warns,
            (false, false) => Does::Nothing,
        }
    }
}

fn wanted(host: &Host, block: bool, choices: &Choices) -> Want {
    Want {
        warn: host.warns() && !choices.quiet.contains(host.agent),
        block,
        seconds: choices.seconds,
    }
}

/// What the settings will be, before anything is asked. An agent that the user
/// did not name with `--block` stays as it is. Also says which agents have to
/// stay without.
fn plan_hooks(
    store: &TrustStore,
    block: Option<&[String]>,
    choices: &Choices,
) -> Result<(Vec<Edit>, Vec<String>)> {
    let (mut edits, mut without) = (Vec::new(), Vec::new());
    for (host, path) in hosts(store) {
        let program = own_program(host)?;
        let old = policy::read_existing(&policy::resolve(&path))?;
        let text = old.clone().unwrap_or_default();
        let asked = block.is_some_and(|agents| is_named(agents, host));
        let block = asked || hook::has_block(&text);
        let want = wanted(host, block, choices);
        let new = match want.warn || want.block {
            true => hook::set_as(host, &text, &program, want),
            false if hook::has_any(&text) => hook::remove(&text),
            false => Ok(text.clone()),
        };
        match new {
            Ok(new) if new == text => {}
            Ok(new) => edits.push(Edit {
                host,
                path,
                old,
                new: (!is_left_over(host, &new)).then_some(new),
                does: want.into(),
            }),
            Err(e) if host.agent == "claude" => return Err(e),
            Err(e) => without.push(format!("{}: {e}", host.agent)),
        }
    }
    Ok((edits, without))
}

/// A file that heim made, without what heim put into it.
fn is_left_over(host: &Host, text: &str) -> bool {
    host.only_hooks && matches!(&text.split_whitespace().collect::<String>()[..], "" | "{}")
}

fn agents(edits: &[Edit], does: Does) -> Vec<&'static str> {
    let which = edits.iter().filter(|e| e.does == does);
    which.map(|e| e.host.agent).collect()
}

pub(super) fn approve(
    store: &TrustStore,
    no_hook: bool,
    block: Option<&[String]>,
    json: bool,
) -> Result<u8> {
    require_init(store)?;
    check_names(store, block.unwrap_or_default())?;
    require_terminal()?;
    verified_store(store)?;
    let trust = trust_for_scan(store);
    let trust = trust.as_ref().map(|t| t as &TrustOf<'_>);
    let mut seen = approved::observe(&store.paths);
    let (edits, without) = match no_hook {
        true => Default::default(),
        false => plan_hooks(store, block, &approved::choices(store))?,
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
            if differences.is_empty() && edits.is_empty() {
                println!(
                    "Nothing changed since you approved it on {}.",
                    when(list.at)
                );
                return Ok(0);
            }
            println!("Since you approved it on {}:", when(list.at));
            let looked = look(differences, trust);
            if looked.is_empty() {
                println!("  only files that you signed one by one");
            }
            print_changes(&looked, &seen.unread);
        }
    }
    for why in &without {
        println!("No check for {why}");
    }

    let total: usize = seen.files.values().map(|f| f.len()).sum();
    let mut summary = format!(
        "\nYou are about to approve what the agents on this machine load now: {total} file(s) and folders.\n\
         heim will tell you when any of it changes. It does not make a file TRUSTED, and it does not say that a file is safe."
    );
    let [warned, blocked] = [Does::Warns, Does::Blocks].map(|d| agents(&edits, d).join(", "));
    if !warned.is_empty() {
        summary.push_str(&format!(
            "\nIt also adds a check to the settings of {warned}, which tells you when a session starts (`--no-hook` leaves it out)."
        ));
    }
    if !blocked.is_empty() {
        summary.push_str(&format!(
            "\nIt also adds a check to the settings of {blocked}, which stops every action of the agent while something is not as you approved it, until you run `heim approve` again (`heim approve --no-block` turns that off)."
        ));
    }
    if !confirm(&summary)? {
        return Err(Error::Refused("nothing was approved or changed".into()));
    }
    let key = unlock(store)?;
    // The list was read before the confirmation and the passphrase. Sign what
    // was shown, not what happens to be there now.
    let moved = approved::moved_since(&seen, &store.paths);
    if !moved.is_empty() {
        let names: Vec<&str> = moved.iter().take(3).map(String::as_str).collect();
        let more = match moved.len() > names.len() {
            true => format!(" and {} more", moved.len() - names.len()),
            false => String::new(),
        };
        return Err(Error::Refused(format!(
            "{} file(s) changed while you were looking ({}{more}); nothing was approved, run `heim approve` again",
            moved.len(),
            names.join(", ")
        )));
    }
    for e in &edits {
        let now = policy::read_existing(&policy::resolve(&e.path))?;
        if now != e.old || !seen.holds(&e.path, e.old.as_deref()) {
            return Err(Error::Refused(format!(
                "{} changed while you were looking; nothing was approved, run it again",
                e.path.display()
            )));
        }
        seen.put(&e.path, e.new.as_deref());
    }
    // First the list: a check that already runs would find the new settings
    // before it knows them.
    let list = approved::save(store, seen.files, &key, now()?)?;
    log_event(store, "approve", json!({ "files": list.count() }));
    edits.iter().try_for_each(write_hooks)?;
    if json {
        println!(
            "{}",
            json!({ "approved": list.count(), "warns": agents(&edits, Does::Warns), "blocks": agents(&edits, Does::Blocks) })
        );
        return Ok(0);
    }
    println!("Approved. `heim changes` shows what is different from now on.");
    if !warned.is_empty() {
        println!("Tells you when a session starts: {warned}.");
    }
    if !blocked.is_empty() {
        println!(
            "Stops every action after a change: {blocked}. Restart the sessions that are open."
        );
        let open = edits
            .iter()
            .filter(|e| e.does == Does::Blocks && !e.host.is_strict());
        let open: Vec<&str> = open.map(|e| e.host.agent).collect();
        if !open.is_empty() {
            println!(
                "  In {} an action passes when the check itself fails or takes too long.",
                open.join(", ")
            );
        }
    }
    if edits
        .iter()
        .any(|e| e.host.agent == "codex" && e.new.is_some())
    {
        println!("{TRUST_IN_CODEX}");
    }
    Ok(0)
}

/// `heim approve --no-block`. Approves nothing, so that nobody has to accept a
/// change to be able to work again.
pub(super) fn unblock(store: &TrustStore, agents: &[String], json: bool) -> Result<u8> {
    require_init(store)?;
    require_terminal()?;
    check_names(store, agents)?;
    let choices = approved::choices(store);
    let mut edits = Vec::new();
    for (host, path) in hosts(store) {
        let text = policy::read_existing(&policy::resolve(&path))?.unwrap_or_default();
        if !is_named(agents, host) || !hook::has_block(&text) {
            continue;
        }
        let want = wanted(host, false, &choices);
        let new = match want.warn {
            true => hook::set_as(host, &text, &own_program(host)?, want)?,
            false => hook::remove(&text)?,
        };
        edits.push(Edit {
            host,
            path,
            old: Some(text),
            new: (!is_left_over(host, &new)).then_some(new),
            does: Does::Nothing,
        });
    }
    let names = self::agents(&edits, Does::Nothing).join(", ");
    if edits.is_empty() {
        println!("heim blocks no agent here.");
        return Ok(0);
    }
    if !confirm(&format!(
        "You are about to stop blocking {names}. This approves nothing: heim still tells you what is new or changed."
    ))? {
        return Err(Error::Refused("nothing was changed".into()));
    }
    // Without a list that can be used there is nothing to keep in step.
    if let Ok(Some(list)) = approved::load(store) {
        keep_in_step(store, list, &edits)?;
    }
    log_event(store, "unblock", json!({ "agents": names }));
    edits.iter().try_for_each(write_hooks)?;
    match json {
        true => println!(
            "{}",
            json!({ "unblocked": self::agents(&edits, Does::Nothing) })
        ),
        false => println!(
            "heim does not block {names} any more. Restart the sessions that are open. `heim changes` shows what is not approved."
        ),
    }
    Ok(0)
}

/// Signs `list` again with what heim is about to write, and nothing else that
/// changed. Asks for the passphrase.
fn keep_in_step(store: &TrustStore, list: Approved, edits: &[Edit]) -> Result<()> {
    let key = unlock(store)?;
    let mut files = approved::Seen::default();
    files.files = list.files;
    for e in edits {
        if policy::read_existing(&policy::resolve(&e.path))? != e.old {
            return Err(Error::Refused(format!(
                "{} changed while you were looking; nothing was changed, run it again",
                e.path.display()
            )));
        }
        // One that was changed by somebody else stays a change.
        if files.holds(&e.path, e.old.as_deref()) {
            files.put(&e.path, e.new.as_deref());
        }
    }
    approved::save_with(store, files.files, list.choices, &key, list.at).map(drop)
}

/// For `heim config`: how the check behaves. Approves nothing, like
/// [`unblock`]. `what` says to the user what is about to change.
pub(super) fn choose(store: &TrustStore, choices: Choices, what: &str) -> Result<()> {
    require_init(store)?;
    require_terminal()?;
    let Some(mut list) = approved::load(store)? else {
        return Err(Error::Refused(
            "this is kept with the list of what you approved, and there is none yet; run `heim approve` first".into(),
        ));
    };
    if list.choices == choices {
        println!("Nothing to change.");
        return Ok(());
    }
    // An agent that heim is not in yet gets its check from `heim approve`,
    // unless it was only quiet.
    let was_quiet = |host: &Host| list.choices.quiet.contains(host.agent);
    let (mut edits, _) = plan_hooks(store, None, &choices)?;
    edits.retain(|e| {
        let old = e.old.as_deref().unwrap_or_default();
        hook::has_any(old) || (was_quiet(e.host) && !choices.quiet.contains(e.host.agent))
    });
    let mut summary = format!("You are about to {what}. This approves nothing.");
    let names: Vec<&str> = edits.iter().map(|e| e.host.agent).collect();
    if !names.is_empty() {
        summary.push_str(&format!(
            "\nheim writes this into the settings of {}.",
            names.join(", ")
        ));
    }
    if !confirm(&summary)? {
        return Err(Error::Refused("nothing was changed".into()));
    }
    list.choices = choices;
    let details = json!({
        "seconds": list.choices.seconds,
        "log": list.choices.log.as_str(),
        "quiet": list.choices.quiet,
    });
    keep_in_step(store, list, &edits)?;
    log_event(store, "config", details);
    edits.iter().try_for_each(write_hooks)?;
    println!("Changed.");
    if !names.is_empty() {
        println!("Restart the sessions that are open.");
    }
    if edits
        .iter()
        .any(|e| e.host.agent == "codex" && e.new.is_some())
    {
        println!("{TRUST_IN_CODEX}");
    }
    Ok(())
}

fn write_hooks(edit: &Edit) -> Result<()> {
    let path = policy::resolve(&edit.path);
    let Some(new) = &edit.new else {
        return std::fs::remove_file(&path).map_err(|e| Error::io(&path, e));
    };
    if let Some(old) = &edit.old {
        // Not a copy with entries of heim in it.
        if hook::remove(old)? == *old {
            policy::backup_once(&path)?;
        }
    } else if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder).map_err(|e| Error::io(folder, e))?;
    }
    write_atomic(&path, new.as_bytes(), policy::existing_mode(&path))
}

pub(super) fn remove_hook(store: &TrustStore, agent: &str) -> Result<()> {
    for (host, path) in hosts(store).into_iter().filter(|(h, _)| h.agent == agent) {
        let path = policy::resolve(&path);
        let Some(text) = policy::read_existing(&path)? else {
            continue;
        };
        // Not ours to complain about when heim never wrote in it.
        if !text.contains("changes --hook") && !text.contains("changes --block") {
            continue;
        }
        let new = hook::remove(&text)?;
        if is_left_over(host, &new) {
            std::fs::remove_file(&path).map_err(|e| Error::io(&path, e))?;
        } else if new != text {
            write_atomic(&path, new.as_bytes(), policy::existing_mode(&path))?;
        }
    }
    Ok(())
}

// ---- status ----

/// What the hooks of heim do in `agent`; `enforced` when an administrator set
/// them up where the user, and so the agent, cannot take them out.
pub(super) fn hook_state(store: &TrustStore, agent: &str) -> Option<&'static str> {
    let host = Host::of(agent)?;
    if agent == "claude"
        && let Some(folder) = platform::claude_managed_dir()
        && let Ok((_, guard)) = platform::system_anchor()
        && enforced_in(host, &folder, &guard)
    {
        return Some("enforced");
    }
    let (_, path) = hosts(store).into_iter().find(|(h, _)| h.agent == agent)?;
    let text = policy::read_existing(&policy::resolve(&path)).ok()??;
    let warn = !approved::choices(store).quiet.contains(agent);
    let mode = hook::mode_as(host, &text, &own_program(host).ok()?, warn);
    (mode != hook::Mode::None).then_some(mode.as_str())
}

/// The agents where heim can speak when a session starts, and whether it does.
pub(super) fn warnings(store: &TrustStore) -> Vec<(&'static str, bool)> {
    let hosts = hosts(store).into_iter().filter(|(h, _)| h.warns());
    hosts
        .map(|(host, path)| {
            let text = policy::read_existing(&policy::resolve(&path))
                .ok()
                .flatten();
            (host.agent, hook::has_warning(&text.unwrap_or_default()))
        })
        .collect()
}

/// Whether Codex runs the hooks of heim; `None` for the other agents, which do
/// not ask, and when it cannot be told.
pub(super) fn hook_trusted(store: &TrustStore, agent: &str) -> Option<bool> {
    let (_, path) = hosts(store)
        .into_iter()
        .find(|(h, _)| h.agent == agent && agent == "codex")?;
    let text = policy::read_existing(&policy::resolve(&path)).ok()??;
    let config = path.with_file_name("config.toml");
    let config = policy::read_existing(&policy::resolve(&config)).ok()?;
    hook::codex_trust(&path, &text, &config.unwrap_or_default())
}

/// Whether the settings in `folder` start heim before every action, and only
/// `guard` can change them and the program.
fn enforced_in(host: &Host, folder: &Path, guard: &platform::Guard) -> bool {
    let mut files = vec![folder.join("managed-settings.json")];
    let more = std::fs::read_dir(folder.join("managed-settings.d")).into_iter();
    files.extend(
        more.flatten()
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                name.ends_with(".json") && !name.starts_with('.')
            }),
    );
    let texts: Vec<(PathBuf, String)> = files
        .into_iter()
        .filter_map(|f| Some((f.clone(), std::fs::read_to_string(f).ok()?)))
        .collect();
    let off = |text: &str| {
        serde_json::from_str::<Value>(text).is_ok_and(|v| v["disableAllHooks"] == true)
    };
    let safe = |path: &Path| platform::check_protected(path, guard).is_ok();
    !texts.iter().any(|(_, t)| off(t))
        && texts.iter().any(|(file, text)| {
            let mut programs = hook::blocking_programs(host, text).into_iter();
            safe(file) && programs.any(|p| safe(Path::new(&p)))
        })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn enforced_only_where_the_user_cannot_change_it() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("managed");
        std::fs::create_dir_all(folder.join("managed-settings.d")).unwrap();
        for d in [tmp.path(), &folder, &folder.join("managed-settings.d")] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let guard = platform::Guard {
            owner: std::fs::metadata(tmp.path()).unwrap().uid(),
            top: tmp.path().to_owned(),
        };
        let claude = Host::of("claude").unwrap();
        let check = || enforced_in(claude, &folder, &guard);
        let put = |file: &Path, text: &str, mode: u32| {
            std::fs::write(file, text).unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        assert!(!check());
        let program = tmp.path().join("heim");
        let word = hook::word_for(&program).unwrap();
        let settings = folder.join("managed-settings.d/heim.json");
        put(&program, "", 0o755);
        put(
            &settings,
            &hook::set(claude, "", &word, true).unwrap(),
            0o644,
        );
        assert!(check());
        put(&program, "", 0o777);
        assert!(!check());
        put(&program, "", 0o755);
        put(
            &settings,
            &hook::set(claude, "", &word, false).unwrap(),
            0o644,
        );
        assert!(!check());
        put(
            &settings,
            &hook::set(claude, "", &word, true).unwrap(),
            0o644,
        );
        put(
            &folder.join("managed-settings.json"),
            r#"{"disableAllHooks": true}"#,
            0o644,
        );
        assert!(!check());
    }
}
