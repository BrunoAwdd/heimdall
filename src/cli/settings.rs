//! `heim config`: the choices of the operator in one place.
//!
//! It keeps no copy of what an agent does: that is read from the settings of
//! the agent, so that this never shows a block that is not there.

use super::*;
use crate::config::{Config, MAX_EXPIRY_DAYS};

enum Item {
    Block {
        agent: &'static str,
        state: Option<&'static str>,
    },
    Expiry(Option<u64>),
}

impl Item {
    fn value(&self) -> String {
        match self {
            Item::Block { state, .. } => match state {
                Some("enforced") => "on, set by an administrator".into(),
                Some("blocks") => "on".into(),
                _ => "off".into(),
            },
            Item::Expiry(None) => "no limit".into(),
            Item::Expiry(Some(days)) => format!("{days} days"),
        }
    }

    fn name(&self) -> String {
        match self {
            Item::Block { agent, .. } => format!("block {agent}"),
            Item::Expiry(_) => "signatures last".into(),
        }
    }
}

fn items(store: &TrustStore) -> Result<Vec<Item>> {
    let expiry = store.load_config()?.default_expiry_days;
    let mut items: Vec<Item> = approve::blockable(store)
        .into_iter()
        .map(|agent| Item::Block {
            agent,
            state: approve::hook_state(store, agent),
        })
        .collect();
    items.push(Item::Expiry(expiry));
    Ok(items)
}

pub(super) fn config(store: &TrustStore, json: bool) -> Result<u8> {
    require_init(store)?;
    if json {
        let mut block = serde_json::Map::new();
        let mut days = None;
        for item in items(store)? {
            match item {
                Item::Block { agent, state } => {
                    let on = matches!(state, Some("blocks" | "enforced"));
                    block.insert(agent.to_owned(), json!(on));
                }
                Item::Expiry(d) => days = d,
            }
        }
        println!("{}", json!({ "block": block, "default_expiry_days": days }));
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
        println!("  {}  {:<17} {}", i + 1, item.name(), item.value());
    }
    println!(
        "\n  block: stop every action of that agent while something it loads is not as you approved it.\n         \
         Off, heim still tells you.\n  \
         signatures last: for `heim sign`, when you do not say how long."
    );
    let codex = |i: &Item| {
        matches!(
            i,
            Item::Block {
                agent: "codex",
                state: Some("blocks")
            }
        )
    };
    if items.iter().any(codex) {
        println!(
            "  codex: blocks only after you trust the check there; open Codex and type /hooks."
        );
    }
}

fn change(store: &TrustStore, item: &Item) -> Result<()> {
    match item {
        Item::Block { agent, state } => match state {
            Some("enforced") => Err(Error::Refused(format!(
                "an administrator set this up for {agent}; only they can change it"
            ))),
            Some("blocks") => approve::unblock(store, &[agent.to_string()], false).map(drop),
            _ => approve::approve(store, false, Some(&[agent.to_string()]), false).map(drop),
        },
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

/// Changes one line and keeps the rest of the file, comments included.
fn set_expiry(store: &TrustStore, days: Option<u64>) -> Result<()> {
    const NAME: &str = "default_expiry_days";
    let wanted = Config {
        default_expiry_days: days,
        ..store.load_config()?
    };
    wanted.validate()?;
    let path = store.paths.config_file();
    let old = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default().to_text()?,
        Err(e) => return Err(Error::io(&path, e)),
    };
    let mut text: String = old
        .lines()
        .filter(|l| !l.trim_start().starts_with(NAME))
        .map(|l| format!("{l}\n"))
        .collect();
    if let Some(days) = days {
        text.push_str(&format!("{NAME} = {days}\n"));
    }
    // Somebody wrote it in a way this does not know.
    if Config::parse(&text).ok().as_ref() != Some(&wanted) {
        return Err(Error::Refused(format!(
            "could not change {}; edit `{NAME}` in it yourself",
            path.display()
        )));
    }
    write_atomic(&path, text.as_bytes(), 0o644)
}
