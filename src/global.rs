//! `heim scan --global`: the files that the agents on this machine load by
//! themselves, wherever they are opened, plus those of the projects the user
//! names. The files are only read, with the rules of [`crate::scan`].
//!
//! The list of places is data, like the table of agents. It holds Markdown
//! only: hooks, MCP servers, settings and code inside plugins also decide what
//! an agent does, and are not looked at here.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::adapters::{self, Source};
use crate::scan::{self, FileScan, ScanReport, Skipped, Triage, TrustOf};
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

/// Folders below an agent's configuration folder.
type Folders = &'static [(&'static str, &'static str, Origin)];

/// From the vendors' documentation or source code (December 2026).
fn folders_of(agent: &str) -> Folders {
    use Origin::*;
    match agent {
        "claude" => &[
            ("rules", "rules", Yours),
            ("commands", "commands", Yours),
            ("subagents", "agents", Yours),
            ("plugins", "plugins", ThirdParty),
            ("memory", "agent-memory", Memory),
        ],
        "codex" => &[
            ("instructions", "AGENTS.override.md", Yours),
            // Older versions; replaced by skills.
            ("commands", "prompts", Yours),
            ("plugins", "plugins/cache", ThirdParty),
        ],
        "opencode" => &[
            ("commands", "commands", Yours),
            ("subagents", "agents", Yours),
        ],
        "gemini" => &[
            ("subagents", "agents", Yours),
            ("extensions", "extensions", ThirdParty),
        ],
        "qwen" => &[
            ("commands", "commands", Yours),
            ("subagents", "agents", Yours),
            ("extensions", "extensions", ThirdParty),
        ],
        _ => &[],
    }
}

/// Agents that also load skills from `~/.agents/skills`.
const SHARED_SKILLS: [&str; 4] = ["codex", "opencode", "gemini", "qwen"];

/// Folders of a project that agents load from, besides its instruction files.
const PROJECT_FOLDERS: [&str; 9] = [
    ".agents",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
    ".github",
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
            for project in children(&config.join("projects")) {
                add(name, "memory", Origin::Memory, project.join("memory"));
            }
        }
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
        self.place.origin == Origin::Yours
            && (f.triage == Triage::Review || (state.is_some() && self.is_entry(f)))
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

fn scan_place(place: &Place, trust: Option<&TrustOf<'_>>) -> ScanReport {
    let root = &place.path;
    if root.is_file() {
        return ScanReport::of(root, vec![root.clone()], trust);
    }
    if place.origin == Origin::Project {
        return ScanReport::walk(root, trust, &|p| {
            let inside = p.strip_prefix(root).unwrap_or(p);
            let known = |part: &std::ffi::OsStr| PROJECT_FOLDERS.iter().any(|f| part == *f);
            scan::is_instruction(p) || scan::is_markdown_candidate(p) && inside.iter().any(known)
        });
    }
    let mut all = ScanReport::walk(root, trust, &scan::is_markdown_candidate);
    // Agents follow links, and people keep skills and commands elsewhere and
    // link to them. One level: a link inside a linked folder is only listed.
    for path in children(root) {
        let is_link = path.symlink_metadata().is_ok_and(|m| m.is_symlink());
        if !is_link {
            continue;
        }
        let linked = if path.is_dir() {
            ScanReport::walk(&path, trust, &scan::is_markdown_candidate)
        } else if scan::is_markdown_candidate(&path) {
            ScanReport::of(root, vec![path.clone()], trust)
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
