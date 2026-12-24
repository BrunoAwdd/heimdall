//! `heim config`: the choices of the operator in one place.
//!
//! It keeps no copy of what an agent does: that is read from the settings of
//! the agent, so that this never shows a block that is not there.

use super::*;
use crate::approved::{self, Choices, Log, SECONDS};
use crate::config::{Config, MAX_EXPIRY_DAYS};

enum Item {
    Block {
        agent: &'static str,
        state: Option<&'static str>,
        trusted: Option<bool>,
    },
    /// Whether heim speaks when a session of the agent starts.
    Warn {
        agent: &'static str,
        on: bool,
    },
    Seconds(u32),
    Log(Log),
    Names(bool),
    Expiry(Option<u64>),
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

impl Item {
    fn value(&self) -> String {
        match self {
            Item::Block { state, trusted, .. } => match state {
                Some("enforced") => "on, set by an administrator".into(),
                Some("blocks") if *trusted == Some(false) => {
                    "on, but Codex skips it until you trust it: open Codex and type /hooks".into()
                }
                Some("blocks") => "on".into(),
                _ => "off".into(),
            },
            Item::Warn { on, .. } => on_off(*on).into(),
            Item::Seconds(s) => format!("{s} seconds"),
            Item::Log(log) => log.as_str().into(),
            Item::Names(on) => on_off(*on).into(),
            Item::Expiry(None) => "no limit".into(),
            Item::Expiry(Some(days)) => format!("{days} days"),
        }
    }

    fn name(&self) -> String {
        match self {
            Item::Block { agent, .. } => format!("block {agent}"),
            Item::Warn { agent, .. } => format!("warn {agent}"),
            Item::Seconds(_) => "check may take".into(),
            Item::Log(_) => "log checks".into(),
            Item::Names(_) => "names in log".into(),
            Item::Expiry(_) => "signatures last".into(),
        }
    }
}

fn items(store: &TrustStore) -> Result<Vec<Item>> {
    let config = store.load_config()?;
    let choices = approved::choices(store);
    let mut items: Vec<Item> = approve::blockable(store)
        .into_iter()
        .map(|agent| Item::Block {
            agent,
            state: approve::hook_state(store, agent),
            trusted: approve::hook_trusted(store, agent),
        })
        .collect();
    items.extend(
        approve::warnings(store)
            .into_iter()
            .map(|(agent, on)| Item::Warn { agent, on }),
    );
    items.extend([
        Item::Seconds(choices.seconds),
        Item::Log(choices.log),
        Item::Names(config.log_file_names),
        Item::Expiry(config.default_expiry_days),
    ]);
    Ok(items)
}

pub(super) fn config(store: &TrustStore, json: bool) -> Result<u8> {
    require_init(store)?;
    if json {
        let mut all = json!({ "block": {}, "warn": {} });
        for item in items(store)? {
            match item {
                Item::Block { agent, state, .. } => {
                    all["block"][agent] = json!(matches!(state, Some("blocks" | "enforced")));
                }
                Item::Warn { agent, on } => all["warn"][agent] = json!(on),
                Item::Seconds(s) => all["check_seconds"] = json!(s),
                Item::Log(log) => all["log"] = json!(log.as_str()),
                Item::Names(on) => all["log_file_names"] = json!(on),
                Item::Expiry(days) => all["default_expiry_days"] = json!(days),
            }
        }
        println!("{all}");
        return Ok(0);
    }
    let asks = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    loop {
        let items = items(store)?;
        print(&items);
        if !asks {
            println!("\nTo change something, run `heim config` in your own terminal.");
            return Ok(0);
        }
        let answer = prompt("", "Number to change, or Enter to leave: ")?;
        if answer.is_empty() {
            return Ok(0);
        }
        let item = answer.parse::<usize>().ok().and_then(|n| n.checked_sub(1));
        let done = match item.and_then(|i| items.get(i)) {
            Some(item) => change(store, item),
            None => Err(Error::Refused(format!(
                "answer with a number from 1 to {}",
                items.len()
            ))),
        };
        // A wrong passphrase or a "no" is no reason to leave.
        if let Err(e) = done {
            eprintln!("{e}");
        }
        println!();
    }
}

fn print(items: &[Item]) {
    println!("Settings of heim\n");
    for (i, item) in items.iter().enumerate() {
        println!("  {:>2}  {:<17} {}", i + 1, item.name(), item.value());
    }
    println!(
        "\n  block: stop every action of that agent while something it loads is not as you approved it.\n         \
         Off, heim still tells you.\n  \
         warn: say it when a session of that agent starts.\n  \
         check may take: more helps when the disk is busy. Past it, claude, grok and opencode stop the action; the others let it pass.\n  \
         log checks: all, only those that did not pass, or none (audit/checks.jsonl).\n  \
         names in log: the files that stopped the agent, not only how many.\n  \
         signatures last: for `heim sign`, when you do not say how long."
    );
}

fn change(store: &TrustStore, item: &Item) -> Result<()> {
    match item {
        Item::Block { agent, state, .. } => match state {
            Some("enforced") => Err(Error::Refused(format!(
                "an administrator set this up for {agent}; only they can change it"
            ))),
            Some("blocks") => approve::unblock(store, &[agent.to_string()], false).map(drop),
            _ => approve::approve(store, false, Some(&[agent.to_string()]), false).map(drop),
        },
        Item::Warn { agent, on } => {
            let mut choices = approved::choices(store);
            let what = match on {
                true => {
                    choices.quiet.insert((*agent).to_owned());
                    format!(
                        "stop heim from telling you of changes when a session of {agent} starts"
                    )
                }
                false if choices.quiet.remove(*agent) => {
                    format!("let heim tell you of changes when a session of {agent} starts")
                }
                false => {
                    return Err(Error::Refused(format!(
                        "heim is not in the settings of {agent} yet; `heim approve` puts it there"
                    )));
                }
            };
            approve::choose(store, choices, &what)
        }
        Item::Seconds(_) => {
            let answer = prompt("", "Seconds (30, 60 or 120): ")?;
            let seconds = answer
                .parse()
                .ok()
                .filter(|s| SECONDS.contains(s))
                .ok_or_else(|| {
                    Error::Refused("answer 30, 60 or 120; nothing was changed".into())
                })?;
            let choices = Choices {
                seconds,
                ..approved::choices(store)
            };
            approve::choose(
                store,
                choices,
                &format!("let each check take up to {seconds} seconds"),
            )
        }
        Item::Log(_) => {
            let answer = prompt("", "Log which checks (all, blocks or off): ")?;
            let log = Log::parse(&answer.to_ascii_lowercase()).ok_or_else(|| {
                Error::Refused("answer all, blocks or off; nothing was changed".into())
            })?;
            let what = match log {
                Log::All => "log every check",
                Log::Blocks => "log only the checks that did not pass",
                Log::Off => "stop logging the checks: nothing will show what heim stopped, or when",
            };
            let choices = Choices {
                log,
                ..approved::choices(store)
            };
            approve::choose(store, choices, what)
        }
        Item::Names(on) => {
            let wanted = Config {
                log_file_names: !on,
                ..store.load_config()?
            };
            // On is what a file without the line means.
            set_line(store, "log_file_names", on.then(|| "false".into()), wanted)
        }
        Item::Expiry(_) => {
            let answer = prompt(
                "",
                &format!("Days (1 to {MAX_EXPIRY_DAYS}), or 0 for no limit: "),
            )?;
            let days: u64 = answer
                .parse()
                .map_err(|_| Error::Refused("that is not a number; nothing was changed".into()))?;
            set_expiry(store, (days > 0).then_some(days))
        }
    }
}

fn set_expiry(store: &TrustStore, days: Option<u64>) -> Result<()> {
    let wanted = Config {
        default_expiry_days: days,
        ..store.load_config()?
    };
    let value = days.map(|d| d.to_string());
    set_line(store, "default_expiry_days", value, wanted)
}

/// Changes one line and keeps the rest of the file, comments included.
fn set_line(store: &TrustStore, name: &str, value: Option<String>, wanted: Config) -> Result<()> {
    wanted.validate()?;
    let path = store.paths.config_file();
    let old = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default().to_text()?,
        Err(e) => return Err(Error::io(&path, e)),
    };
    let mut text: String = old
        .lines()
        .filter(|l| !l.trim_start().starts_with(name))
        .map(|l| format!("{l}\n"))
        .collect();
    if let Some(value) = value {
        text.push_str(&format!("{name} = {value}\n"));
    }
    // Somebody wrote it in a way this does not know.
    if Config::parse(&text).ok().as_ref() != Some(&wanted) {
        return Err(Error::Refused(format!(
            "could not change {}; edit `{name}` in it yourself",
            path.display()
        )));
    }
    write_atomic(&path, text.as_bytes(), 0o644)
}
