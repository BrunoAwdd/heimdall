//! `heim scan --global`: the files that the agents on this machine load by
//! themselves, wherever they are opened, plus those of the projects the user
//! names. The files are only read, with the rules of [`crate::scan`].
//!
//! Besides instructions, agents obey configuration: hooks and MCP servers are
//! programs that start without being asked for. Those are listed one by one
//! ([`crate::active`]), and the code of plugins and skills is read with the few
//! rules that make sense there. The list of places is data, like the table of
//! agents.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::active;
use crate::adapters::{self, Source};
use crate::scan::{self, FileScan, Kind, Listing, ScanReport, Skipped, Triage, TrustOf};
use crate::trust_store::Paths;
use crate::verifier::TrustState;

/// How much a place is expected to hold what the user chose word by word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    /// Written or put there by the user.
    Yours,
    /// Downloaded as a package.
    ThirdParty,
    /// Written by the agent itself.
    Memory,
    /// A folder the user named.
    Project,
}

#[derive(Debug, Clone, Serialize)]
pub struct Place {
    pub agents: Vec<String>,
    pub what: &'static str,
    pub origin: Origin,
    pub path: PathBuf,
}

/// What a place is called when it is one settings file.
pub const SETTINGS: &str = "settings";

/// Files and folders below an agent's configuration folder.
type Folders = &'static [(&'static str, &'static str, Origin)];

/// From the vendors' documentation or source code (December 2026).
fn folders_of(agent: &str) -> Folders {
    use Origin::*;
    match agent {
        "claude" => &[
            (SETTINGS, "settings.json", Yours),
            (SETTINGS, "settings.local.json", Yours),
            // Inside this folder only when the user moved it.
            (SETTINGS, ".claude.json", Memory),
            ("hooks", "hooks", Yours),
            ("output styles", "output-styles", Yours),
            ("rules", "rules", Yours),
            ("commands", "commands", Yours),
            ("subagents", "agents", Yours),
            ("plugins", "plugins", ThirdParty),
            ("memory", "agent-memory", Memory),
        ],
        "codex" => &[
            (SETTINGS, "config.toml", Yours),
            (SETTINGS, "hooks.json", Yours),
            ("instructions", "AGENTS.override.md", Yours),
            // Older versions; replaced by skills.
            ("commands", "prompts", Yours),
            ("plugins", "plugins/cache", ThirdParty),
        ],
        "opencode" => &[
            (SETTINGS, "opencode.json", Yours),
            (SETTINGS, "opencode.jsonc", Yours),
            (SETTINGS, "config.json", Yours),
            ("plugins", "plugins", Yours),
            ("plugins", "plugin", Yours),
            ("commands", "commands", Yours),
            ("subagents", "agents", Yours),
        ],
        "gemini" => &[
            (SETTINGS, "settings.json", Yours),
            ("commands", "commands", Yours),
            ("subagents", "agents", Yours),
            ("extensions", "extensions", ThirdParty),
        ],
        "qwen" => &[
            (SETTINGS, "settings.json", Yours),
            ("commands", "commands", Yours),
            ("subagents", "agents", Yours),
            ("extensions", "extensions", ThirdParty),
        ],
        "amp" => &[(SETTINGS, "settings.json", Yours)],
        "grok" => &[
            (SETTINGS, "config.toml", Yours),
            ("hooks", "hooks", Yours),
            ("rules", "rules", Yours),
        ],
        _ => &[],
    }
}

/// Agents that also load skills from `~/.agents/skills`.
const SHARED_SKILLS: [&str; 5] = ["codex", "opencode", "gemini", "qwen", "grok"];

/// Folders of a project that agents load from, besides its instruction files.
const PROJECT_FOLDERS: [&str; 10] = [
    ".agents",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
    ".github",
    ".grok",
    ".opencode",
    ".qwen",
    ".windsurf",
];

/// Every place that exists, each once even when agents share it.
pub fn places(paths: &Paths, projects: &[PathBuf]) -> Vec<Place> {
    let mut all: Vec<Place> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut add = |agent: Option<&str>, what, origin, path: PathBuf| {
        let Ok(real) = path.canonicalize() else {
            return;
        };
        let agent = agent.map(str::to_owned);
        if let Some(i) = seen.iter().position(|s| *s == real) {
            if let Some(agent) = agent.filter(|a| !all[i].agents.contains(a)) {
                all[i].agents.push(agent);
            }
            return;
        }
        seen.push(real);
        all.push(Place {
            agents: agent.into_iter().collect(),
            what,
            origin,
            path,
        });
    };
    for a in adapters::resolve(paths) {
        let name = Some(a.name.as_str());
        add(name, "instructions", Origin::Yours, a.target.clone());
        // <skills>/heimdall/SKILL.md
        let skills = a.skill.as_deref().and_then(Path::parent);
        if let Some(skills) = skills.and_then(Path::parent) {
            add(name, "skills", Origin::Yours, skills.to_owned());
        }
        if a.source == Source::Custom {
            continue;
        }
        if SHARED_SKILLS.contains(&a.name.as_str()) {
            let shared = paths.home.join(".agents/skills");
            add(name, "skills", Origin::Yours, shared);
        }
        if a.name == "amp" {
            let shared = paths.home.join(".config/AGENTS.md");
            add(name, "instructions", Origin::Yours, shared);
        }
        let Some(config) = a.target.parent() else {
            continue;
        };
        for (what, folder, origin) in folders_of(&a.name) {
            add(name, what, *origin, config.join(folder));
        }
        if a.name == "claude" {
            // Claude Code's own record; servers added for one user are in it.
            let state = paths.home.join(".claude.json");
            add(name, SETTINGS, Origin::Memory, state);
            for project in children(&config.join("projects")) {
                add(name, "memory", Origin::Memory, project.join("memory"));
            }
        }
    }
    // Not agents that heim installs its policy for.
    for (agent, file) in [
        ("cursor", ".cursor/mcp.json"),
        ("cursor", ".cursor/hooks.json"),
        ("windsurf", ".codeium/windsurf/mcp_config.json"),
    ] {
        add(Some(agent), SETTINGS, Origin::Yours, paths.home.join(file));
    }
    for root in projects {
        add(None, "project", Origin::Project, root.clone());
    }
    all
}

fn children(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten();
    let mut found: Vec<PathBuf> = entries.filter_map(|e| Some(e.ok()?.path())).collect();
    found.sort();
    found
}

#[derive(Debug, Serialize)]
pub struct PlaceScan {
    #[serde(flatten)]
    pub place: Place,
    #[serde(flatten)]
    pub scan: ScanReport,
}

impl PlaceScan {
    /// Whether the user should look at `f`: its signature does not hold, its
    /// text was flagged, or agents take it as instructions and nobody signed
    /// it. What the user already signed is left out, and so are the milder
    /// findings where files come by the thousand.
    pub fn needs_a_look(&self, f: &FileScan) -> bool {
        let state = f.trust_state.as_deref();
        if state == Some(TrustState::Trusted.as_str()) {
            return false;
        }
        if broken(f) || f.triage == Triage::HighRisk {
            return true;
        }
        if f.only_own_policy {
            return false;
        }
        let chosen = matches!(self.place.origin, Origin::Yours | Origin::Project);
        match f.kind {
            Kind::Code => false,
            Kind::Config => chosen && self.place.what != "skills" && f.triage == Triage::Review,
            Kind::Text => {
                self.place.origin == Origin::Yours
                    && (f.triage == Triage::Review || (state.is_some() && self.is_entry(f)))
            }
        }
    }

    /// Worth a line even when nothing is wrong with it: what an agent wrote
    /// down for itself to start or connect to.
    pub fn worth_showing(&self, f: &FileScan) -> bool {
        self.needs_a_look(f) || (self.place.origin == Origin::Memory && !f.active.is_empty())
    }

    /// Read by the agent as it is, not only when another file points to it.
    fn is_entry(&self, f: &FileScan) -> bool {
        self.place.what != "skills" || Path::new(&f.path).ends_with("SKILL.md")
    }

    pub fn in_state(&self, state: TrustState) -> usize {
        let is = |f: &&FileScan| f.trust_state.as_deref() == Some(state.as_str());
        self.scan.files.iter().filter(is).count()
    }
}

/// It has a signature, and that signature does not hold.
pub fn broken(f: &FileScan) -> bool {
    let fine = [TrustState::Trusted, TrustState::Unsigned].map(TrustState::as_str);
    f.trust_state.as_deref().is_some_and(|s| !fine.contains(&s))
}

/// Most worrying first.
fn rank(f: &FileScan) -> (bool, Triage) {
    (broken(f), f.triage)
}

#[derive(Debug, Serialize)]
pub struct GlobalReport {
    pub places: Vec<PlaceScan>,
}

impl GlobalReport {
    /// Never fails as a whole: what cannot be read is listed as skipped.
    pub fn run(places: Vec<Place>, trust: Option<&TrustOf<'_>>) -> GlobalReport {
        let scan_place = |place: Place| {
            let mut scan = scan_place(&place, trust);
            scan.files
                .sort_by(|a, b| rank(b).cmp(&rank(a)).then(a.path.cmp(&b.path)));
            PlaceScan { place, scan }
        };
        GlobalReport {
            places: places.into_iter().map(scan_place).collect(),
        }
    }

    pub fn to_look_at(&self) -> Vec<&FileScan> {
        let of = |p: &'_ PlaceScan| -> Vec<usize> {
            let files = p.scan.files.iter().enumerate();
            files
                .filter(|(_, f)| p.needs_a_look(f))
                .map(|(i, _)| i)
                .collect()
        };
        self.places
            .iter()
            .flat_map(|p| of(p).into_iter().map(|i| &p.scan.files[i]))
            .collect()
    }

    /// 0 when nothing needs a look; 21 when a signature does not hold or a
    /// file is high-risk; 20 for the rest.
    pub fn exit_code(&self) -> u8 {
        let files = self.to_look_at();
        if files
            .iter()
            .any(|f| broken(f) || f.triage == Triage::HighRisk)
        {
            21
        } else if files.is_empty() {
            0
        } else {
            20
        }
    }
}

/// How to read `path`, found in `place`; none for what agents ignore.
fn kind_of(place: &Place, path: &Path) -> Option<Kind> {
    let inside = path.strip_prefix(&place.path).unwrap_or(path);
    let below = |name: &str| inside.iter().any(|part| part == name);
    if place.origin == Origin::Project {
        let by_itself = inside.file_name().is_some_and(|n| {
            [".mcp.json", "opencode.json", "opencode.jsonc"]
                .iter()
                .any(|k| n == *k)
        });
        if by_itself {
            return Some(Kind::Config);
        }
        if scan::is_instruction(path) {
            return Some(Kind::Text);
        }
        if !PROJECT_FOLDERS.iter().any(|f| below(f)) {
            return None;
        }
    }
    let toml = path.extension().is_some_and(|e| e == "toml");
    let command = toml && (place.what == "commands" || below("commands"));
    if scan::is_markdown_candidate(path) || command {
        return Some(Kind::Text);
    }
    if place.origin == Origin::Memory {
        return None;
    }
    if active::is_config(path) {
        return Some(Kind::Config);
    }
    scan::is_code(path).then_some(Kind::Code)
}

/// Code is listed last, so that thousands of files of it cannot use up the
/// limit before the instructions.
fn list_folder(root: &Path, max: usize, kind_of: &dyn Fn(&Path) -> Option<Kind>) -> Listing {
    let only = |code: bool| move |p: &Path| kind_of(p).filter(|k| (*k == Kind::Code) == code);
    let mut all = Listing::walk(root, max, &only(false));
    let code = Listing::walk(root, max, &only(true));
    all.files.extend(code.files);
    all.truncated |= code.truncated;
    let real_root = root.canonicalize().unwrap_or_else(|_| root.to_owned());
    for s in code.skipped {
        // A link to something in the same place: that is read anyway.
        let path = Path::new(&s.path);
        let again = path.symlink_metadata().is_ok_and(|m| m.is_symlink())
            && path.canonicalize().is_ok_and(|p| p.starts_with(&real_root));
        if !again && all.skipped.iter().all(|o| o.path != s.path) {
            all.skipped.push(s);
        }
    }
    all
}

/// The files of `place` that agents load or run, at most `max` of a kind and
/// without those that `leave_out` names.
pub fn list(place: &Place, max: usize, leave_out: &dyn Fn(&Path) -> bool) -> Listing {
    let root = &place.path;
    if root.is_file() {
        let kind = match place.what {
            SETTINGS => Kind::Config,
            _ => Kind::Text,
        };
        return Listing::of(vec![(root.clone(), kind)]);
    }
    let kind_of = |p: &Path| kind_of(place, p).filter(|_| !leave_out(p));
    let mut all = list_folder(root, max, &kind_of);
    if place.origin == Origin::Project {
        return all;
    }
    // Agents follow links, and people keep skills and commands elsewhere and
    // link to them. One level: a link inside a linked folder is only listed.
    for path in children(root) {
        let is_link = path.symlink_metadata().is_ok_and(|m| m.is_symlink());
        if !is_link {
            continue;
        }
        let linked = if path.is_dir() {
            list_folder(&path, max, &kind_of)
        } else if let Some(kind) = kind_of(&path) {
            Listing::of(vec![(path.clone(), kind)])
        } else {
            continue;
        };
        let shown = path.to_string_lossy();
        all.skipped.retain(|s: &Skipped| s.path != shown);
        all.files.extend(linked.files);
        all.skipped.extend(linked.skipped);
        all.truncated |= linked.truncated;
    }
    all
}

fn scan_place(place: &Place, trust: Option<&TrustOf<'_>>) -> ScanReport {
    let listing = list(place, scan::MAX_FILES, &|_| false);
    ScanReport::read(&place.path, listing, trust)
}
