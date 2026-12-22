//! Per-agent integration. The cryptographic core knows nothing about agents;
//! an agent is only (a) the markdown file it reads global instructions from and
//! (b) the folder it loads skills from, if it has skills.
//!
//! The built-in table below is data, so supporting another agent is one entry.
//! Anything not in the table is covered by `install --file`, which records a
//! custom entry under `adapters/<name>.toml`.
//!
//! Every integration is Advisory: it asks the agent to follow the policy, it
//! does not control what the agent loads (RFC §9).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::trust_store::Paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The path is stated in the vendor's own documentation.
    Documented,
    /// The path is used by a community tool or is not confirmed by the vendor.
    Community,
    /// Registered by the user with `install --file`.
    Custom,
}

#[derive(Debug, Clone)]
pub struct Agent {
    pub name: String,
    /// The agent's global instruction file.
    pub target: PathBuf,
    /// Where the agent loads the `heimdall` skill from; `None` if it has no skills.
    pub skill: Option<PathBuf>,
    pub source: Source,
    pub note: &'static str,
    /// The agent's own configuration directory (its existence means it is used).
    config_dir: Option<PathBuf>,
    /// Executable names that identify the agent on PATH.
    binaries: &'static [&'static str],
}

impl Agent {
    /// The agent seems to be in use on this machine: its configuration
    /// directory exists or its executable is on PATH. Custom entries were
    /// registered by the user, so they always count.
    pub fn detected(&self) -> bool {
        self.source == Source::Custom
            || self.config_dir.as_deref().is_some_and(Path::exists)
            || self.binaries.iter().any(|b| on_path(b))
    }
}

fn on_path(binary: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| crate::platform::is_program(&dir, binary))
    })
}

/// The agents Heimdall knows out of the box.
pub fn builtin(p: &Paths) -> Vec<Agent> {
    let agent =
        |name: &str, dir: PathBuf, file: &str, skills: Option<&str>, source, note, binaries| {
            Agent {
                name: name.to_owned(),
                target: dir.join(file),
                skill: skills.map(|s| dir.join(s).join("heimdall/SKILL.md")),
                source,
                note,
                config_dir: Some(dir),
                binaries,
            }
        };
    vec![
        agent(
            "claude",
            p.claude_dir.clone(),
            "CLAUDE.md",
            Some("skills"),
            Source::Documented,
            "",
            &["claude"],
        ),
        agent(
            "codex",
            p.codex_dir.clone(),
            "AGENTS.md",
            Some("skills"),
            Source::Documented,
            "",
            &["codex"],
        ),
        agent(
            "opencode",
            p.config_home.join("opencode"),
            "AGENTS.md",
            Some("skills"),
            Source::Documented,
            "without its own AGENTS.md OpenCode falls back to ~/.claude/CLAUDE.md",
            &["opencode"],
        ),
        agent(
            "gemini",
            p.home.join(".gemini"),
            "GEMINI.md",
            Some("skills"),
            Source::Documented,
            "Antigravity IDE writes to the same GEMINI.md; the managed block coexists with it",
            &["gemini"],
        ),
        agent(
            "qwen",
            p.home.join(".qwen"),
            "QWEN.md",
            Some("skills"),
            Source::Documented,
            "",
            &["qwen"],
        ),
        agent(
            "windsurf",
            p.home.join(".codeium/windsurf"),
            "memories/global_rules.md",
            None,
            Source::Documented,
            "Windsurf's global rules file; Windsurf caps it at 6,000 characters (older versions) or 12,000 (current), and the managed block is well under that",
            &["windsurf"],
        ),
        agent(
            "goose",
            // Goose keeps its configuration in %APPDATA%\Block\goose\config on
            // Windows and in $XDG_CONFIG_HOME/goose elsewhere.
            match &p.app_data {
                Some(app) => app.join("Block/goose/config"),
                None => p.config_home.join("goose"),
            },
            ".goosehints",
            None,
            Source::Documented,
            "documented for macOS and Linux; the Windows folder comes from Goose's source code, not its docs. Needs the Developer extension",
            &["goose"],
        ),
        agent(
            "amp",
            p.home.join(".config/amp"),
            "AGENTS.md",
            None,
            Source::Documented,
            "Amp's personal AGENTS.md (the docs also read ~/.config/AGENTS.md); not applied to subagents",
            &["amp"],
        ),
        agent(
            "grok",
            p.home.join(".grok"),
            "AGENTS.md",
            None,
            Source::Community,
            "path of the community grok-cli; xAI's official CLI documents no global file (use `install --file` if yours differs)",
            &["grok"],
        ),
    ]
}

/// Persisted in `adapters/<name>.toml` when an agent is installed.
#[derive(Debug, Serialize, Deserialize)]
pub struct AdapterRecord {
    pub agent: String,
    pub target: String,
    /// Always `advisory`: no integration offers external context control.
    pub mode: String,
    pub policy_version: u32,
    pub installed_at: u64,
    /// True for agents registered with `install --file`.
    #[serde(default)]
    pub custom: bool,
    #[serde(default)]
    pub skill: Option<String>,
}

/// Names of custom agents: short, lowercase, and never a built-in or a keyword.
pub fn valid_custom_name(name: &str, p: &Paths) -> Result<()> {
    let plain = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !plain || name == "all" || name == "auto" {
        return Err(Error::Refused(
            "--name must be 1 to 32 characters of a-z, 0-9 and `-` (and not `all` or `auto`)"
                .into(),
        ));
    }
    if builtin(p).iter().any(|a| a.name == name) {
        return Err(Error::Refused(format!(
            "`{name}` is a built-in agent; use `--agent {name}`"
        )));
    }
    Ok(())
}

/// A custom agent for `install --file`.
pub fn custom_agent(name: &str, target: PathBuf, skill_dir: Option<PathBuf>) -> Agent {
    Agent {
        name: name.to_owned(),
        target,
        skill: skill_dir.map(|d| d.join("heimdall/SKILL.md")),
        source: Source::Custom,
        note: "",
        config_dir: None,
        binaries: &[],
    }
}

/// Custom agents recorded by earlier `install --file` runs. A record that does
/// not parse, or whose paths are not absolute, is ignored: it can only decide
/// where the policy block is written or removed, never what is trusted.
fn recorded_custom(p: &Paths) -> Vec<Agent> {
    let Ok(entries) = std::fs::read_dir(p.adapters_dir()) else {
        return Vec::new();
    };
    let mut out: Vec<Agent> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .filter_map(|t| toml::from_str::<AdapterRecord>(&t).ok())
        .filter(|r| r.custom && valid_custom_name(&r.agent, p).is_ok())
        .filter(|r| Path::new(&r.target).is_absolute())
        .map(|r| Agent {
            name: r.agent,
            target: PathBuf::from(r.target),
            skill: r.skill.map(PathBuf::from).filter(|s| s.is_absolute()),
            source: Source::Custom,
            note: "",
            config_dir: None,
            binaries: &[],
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Built-in agents followed by the custom ones.
pub fn resolve(p: &Paths) -> Vec<Agent> {
    let mut all = builtin(p);
    all.extend(recorded_custom(p));
    all
}

/// `all` (every known agent), `auto` (only those that seem to be in use), or one name.
pub fn select(p: &Paths, selector: &str) -> Result<Vec<Agent>> {
    let all = resolve(p);
    match selector {
        "all" => Ok(all),
        "auto" => {
            let found: Vec<Agent> = all.into_iter().filter(Agent::detected).collect();
            if found.is_empty() {
                return Err(Error::Refused(
                    "no supported agent was detected on this machine; name one with --agent <name> or register a file with --file".into(),
                ));
            }
            Ok(found)
        }
        name => {
            let names: Vec<String> = all.iter().map(|a| a.name.clone()).collect();
            all.into_iter()
                .find(|a| a.name == name)
                .map(|a| vec![a])
                .ok_or_else(|| {
                    Error::Refused(format!(
                        "unknown agent `{name}`; choose one of: {}, all, auto (or use --file)",
                        names.join(", ")
                    ))
                })
        }
    }
}
