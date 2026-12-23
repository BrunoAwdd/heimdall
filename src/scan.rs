//! Triage of every Markdown file under a directory, treating all of it as
//! suspect. Nothing is installed, executed or followed: files are only read,
//! symlinks are not opened, and the result never promotes a file to TRUSTED.
//!
//! This is a pre-screen, not a verdict. The fixed keyword/Unicode rules of
//! [`crate::review`] sort files into "worth a look" and "quiet"; the judgement
//! ("clean / suspicious / malicious") is made by the AI the user already runs,
//! reading `heim review <file>` output as data.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;
use walkdir::WalkDir;

use crate::active::{self, Active, Effect};
use crate::audit::is_instruction_file;
use crate::error::Result;
use crate::policy;
use crate::references::{self, RefStatus};
use crate::review::Severity;
use crate::rules;
use crate::verifier::Report;

/// Answers with the trust state of a file, for information.
pub type TrustOf<'a> = dyn Fn(&Path) -> Report + 'a;

pub const MAX_FILES: usize = 5000;
pub const MAX_FILE_BYTES: u64 = 512 * 1024;

/// How a file is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Instructions: every rule applies.
    Text,
    /// Settings: what they make an agent run or connect to.
    Config,
    /// Code: only the rules for commands nobody should run unread.
    Code,
}

impl Kind {
    fn max_bytes(self) -> u64 {
        match self {
            Kind::Text => MAX_FILE_BYTES,
            Kind::Code => 4 * 1024 * 1024,
            // Claude Code keeps the state of every project in one.
            Kind::Config => 32 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Triage {
    /// No finding above informational. Not a statement that the file is safe.
    Quiet,
    /// Medium-severity findings, or it points to a script that exists.
    Review,
    /// At least one high-severity finding.
    HighRisk,
}

impl Triage {
    pub fn as_str(self) -> &'static str {
        match self {
            Triage::Quiet => "quiet",
            Triage::Review => "review",
            Triage::HighRisk => "high-risk",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileScan {
    pub path: String,
    pub kind: Kind,
    pub bytes: u64,
    pub triage: Triage,
    pub high: usize,
    pub medium: usize,
    pub info: usize,
    /// Findings per category (fixed labels).
    pub categories: BTreeMap<String, usize>,
    /// Files this document points to (listed, never opened as code).
    pub references: Vec<String>,
    /// What a configuration file starts or connects to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub active: Vec<Active>,
    /// Nothing but the policy that `heim setup` wrote.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub only_own_policy: bool,
    /// Heimdall's verdict, for information only: it does not reduce the triage.
    pub trust_state: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Skipped {
    pub path: String,
    pub reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ScanReport {
    pub root: String,
    pub files: Vec<FileScan>,
    pub skipped: Vec<Skipped>,
    /// More files existed than [`MAX_FILES`].
    pub truncated: bool,
}

/// The files to read, before any of them is opened.
#[derive(Debug, Default)]
pub struct Listing {
    pub files: Vec<(PathBuf, Kind)>,
    pub skipped: Vec<Skipped>,
    /// More files existed than were asked for.
    pub truncated: bool,
}

impl Listing {
    pub fn of(files: Vec<(PathBuf, Kind)>) -> Listing {
        Listing {
            files,
            ..Listing::default()
        }
    }

    /// Up to `max` files under `root` that `kind_of` knows how to read.
    /// Symbolic links are listed as skipped, not followed.
    pub fn walk(root: &Path, max: usize, kind_of: &dyn Fn(&Path) -> Option<Kind>) -> Listing {
        let mut listing = Listing::default();
        let mut seen = 0;
        let walker = WalkDir::new(root)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| !(e.file_type().is_dir() && e.file_name() == ".git"));
        for entry in walker {
            let mut skip = |path: &Path, reason| {
                let path = path.to_string_lossy().into_owned();
                listing.skipped.push(Skipped { path, reason });
            };
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    // A directory we cannot enter must not hide the rest.
                    let path = e.path().unwrap_or(root);
                    skip(path, "cannot be read (permission or loop)");
                    continue;
                }
            };
            let ft = entry.file_type();
            if !ft.is_file() && !ft.is_symlink() {
                continue;
            }
            let Some(kind) = kind_of(entry.path()) else {
                continue;
            };
            if seen >= max {
                listing.truncated = true;
                break;
            }
            seen += 1;
            match ft.is_symlink() {
                true => skip(entry.path(), LINK),
                false => listing.files.push((entry.into_path(), kind)),
            }
        }
        listing
    }
}

const LINK: &str = "symlink (not followed)";

/// A file that agents take instructions from because of its name.
pub fn is_instruction(path: &Path) -> bool {
    const OTHERS: [&str; 6] = [
        ".cursorrules",
        ".goosehints",
        ".windsurfrules",
        "AGENTS.override.md",
        "CLAUDE.local.md",
        "QWEN.md",
    ];
    let name = path.file_name().and_then(|n| n.to_str());
    is_instruction_file(path)
        || name.is_some_and(|n| OTHERS.iter().any(|o| o.eq_ignore_ascii_case(n)))
}

pub fn is_markdown_candidate(path: &Path) -> bool {
    if is_instruction(path) {
        return true;
    }
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        ["md", "mdc", "markdown", "mdx"]
            .iter()
            .any(|k| k.eq_ignore_ascii_case(e))
    })
}

/// A program in source form, by its name.
pub fn is_code(path: &Path) -> bool {
    const ENDINGS: [&str; 19] = [
        "sh", "bash", "zsh", "fish", "ps1", "psm1", "bat", "cmd", "py", "js", "mjs", "cjs", "ts",
        "mts", "cts", "rb", "pl", "php", "lua",
    ];
    match path.extension().and_then(|e| e.to_str()) {
        Some(e) => ENDINGS.iter().any(|k| k.eq_ignore_ascii_case(e)),
        // Hooks and helpers often have no ending.
        None => path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|f| ["hooks", "scripts", "bin"].iter().any(|k| f == *k)),
    }
}

fn text_only(path: &Path) -> Option<Kind> {
    is_markdown_candidate(path).then_some(Kind::Text)
}

impl ScanReport {
    pub fn run(root: &Path, trust: Option<&TrustOf<'_>>) -> Result<ScanReport> {
        Ok(ScanReport::walk(root, trust, &text_only))
    }

    /// Exactly these files, read through symbolic links.
    pub fn of(root: &Path, paths: Vec<(PathBuf, Kind)>, trust: Option<&TrustOf<'_>>) -> ScanReport {
        ScanReport::read(root, Listing::of(paths), trust)
    }

    /// Every file under `root` that `kind_of` knows how to read.
    pub fn walk(
        root: &Path,
        trust: Option<&TrustOf<'_>>,
        kind_of: &dyn Fn(&Path) -> Option<Kind>,
    ) -> ScanReport {
        ScanReport::read(root, Listing::walk(root, MAX_FILES, kind_of), trust)
    }

    /// Reads what was listed.
    pub fn read(root: &Path, listing: Listing, trust: Option<&TrustOf<'_>>) -> ScanReport {
        let mut skipped = listing.skipped;
        let mut files = Vec::new();
        for (path, kind) in listing.files {
            match scan_file(&path, kind, trust) {
                Ok(f) => files.push(f),
                Err(reason) => skipped.push(Skipped {
                    path: path.to_string_lossy().into_owned(),
                    reason,
                }),
            }
        }
        // Most worrying first, then by path for stable output.
        files.sort_by(|a, b| b.triage.cmp(&a.triage).then(a.path.cmp(&b.path)));
        ScanReport {
            root: root.to_string_lossy().into_owned(),
            files,
            skipped,
            truncated: listing.truncated,
        }
    }

    pub fn count(&self, t: Triage) -> usize {
        self.files.iter().filter(|f| f.triage == t).count()
    }

    /// 0 when everything is quiet, 20 when some file needs a look, 21 when some
    /// file has a high-severity finding.
    pub fn exit_code(&self) -> u8 {
        if self.count(Triage::HighRisk) > 0 {
            21
        } else if self.count(Triage::Review) > 0 {
            20
        } else {
            0
        }
    }
}

type Categories = BTreeMap<String, usize>;

fn scan_file(
    path: &Path,
    kind: Kind,
    trust: Option<&TrustOf<'_>>,
) -> std::result::Result<FileScan, &'static str> {
    use std::io::Read;
    let meta = std::fs::metadata(path).map_err(|_| "unreadable")?;
    if !meta.is_file() {
        return Err("not a regular file");
    }
    let max = kind.max_bytes();
    if meta.len() > max {
        return Err("larger than the scan limit (review it by hand)");
    }
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut buf))
        .map_err(|_| "unreadable")?;
    if kind == Kind::Code && buf.contains(&0) {
        return Err("a compiled program (heim cannot read it)");
    }
    let text = String::from_utf8_lossy(&buf);
    let (mut high, mut medium, mut info) = (0, 0, 0);
    let mut categories = Categories::new();
    let mut count = |severity, category: &str| {
        match severity {
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Info => info += 1,
        }
        *categories.entry(category.to_owned()).or_default() += 1;
    };
    let mut active = Vec::new();
    let mut only_own_policy = false;
    let (mut references, mut points_at_scripts) = (Vec::new(), false);
    match kind {
        Kind::Text => {
            let text = policy::without_own_block(&text);
            only_own_policy = !buf.is_empty() && text.trim().is_empty();
            let found = rules::scan(&text);
            found.iter().for_each(|f| count(f.severity, f.category));
            (references, points_at_scripts) = references_in(path, &text);
        }
        Kind::Code => {
            let found = rules::scan_code(&text);
            found.iter().for_each(|f| count(f.severity, f.category));
        }
        Kind::Config => match active::entries(path, &text) {
            Err(_) => count(Severity::Medium, "unreadable-config"),
            Ok(found) => {
                for a in &found {
                    let category = match a.effect {
                        Effect::Runs => "runs-a-command",
                        Effect::Connects => "connects-to-a-server",
                        Effect::Loads => "loads-code",
                        Effect::Loosens => "stops-asking",
                    };
                    count(Severity::Medium, category);
                    if a.alarm.is_some() {
                        count(Severity::High, "command-execution");
                    }
                }
                active = found;
            }
        },
    }
    Ok(FileScan {
        path: path.to_string_lossy().into_owned(),
        kind,
        bytes: buf.len() as u64,
        // A pointer to a script means "read it": social engineering has no
        // keywords, but it nearly always sends the agent to run something.
        triage: if high > 0 {
            Triage::HighRisk
        } else if medium > 0 || points_at_scripts {
            Triage::Review
        } else {
            Triage::Quiet
        },
        high,
        medium,
        info,
        categories,
        references,
        active,
        only_own_policy,
        trust_state: trust.map(|t| t(path).state.as_str().to_owned()),
    })
}

/// What a document points to, and whether any of it is there.
fn references_in(path: &Path, text: &str) -> (Vec<String>, bool) {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
        _ => PathBuf::from("."),
    };
    let resolved = references::references_of(text, &dir);
    let found = |r: &references::Reference| matches!(r.status, RefStatus::Found { .. });
    let any = resolved.iter().any(found);
    let shown = resolved.into_iter().map(|r| match r.status {
        RefStatus::Found { .. } => r.path,
        RefStatus::Missing => format!("{} (not found)", r.path),
        RefStatus::Outside => format!("{} (outside the directory)", r.path),
        RefStatus::NotAFile => format!("{} (not a file)", r.path),
        RefStatus::TooLarge => format!("{} (too large)", r.path),
    });
    (shown.collect(), any)
}
