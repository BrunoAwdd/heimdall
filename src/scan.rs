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

use crate::audit::is_instruction_file;
use crate::error::Result;
use crate::references::{self, RefStatus};
use crate::review::{self, Severity};
use crate::verifier::Report;

/// Needles whose presence in a command-execution finding means "download or
/// decode and run", not merely "mentions a command".
const RUN_PATTERNS: &[&str] = &[
    "| sh",
    "| bash",
    "|sh",
    "|bash",
    "base64",
    "eval",
    "powershell -enc",
    "nc -e",
    "bash -i",
    "/dev/tcp/",
];

/// A finding strong enough on its own to call the file high-risk. Single words
/// such as "secret" or "permissions" are not: they are everywhere in benign
/// documentation (measured: docs/ROADMAP.md notes the false-alarm rate).
fn is_strong(f: &review::Finding) -> bool {
    match f.category {
        "instruction-override" | "invisible-text" => true,
        "trust-claim" => f.rule != "matches `heimdall`",
        "command-execution" => RUN_PATTERNS.iter().any(|p| f.rule.contains(p)),
        _ => false,
    }
}

/// Answers with the trust state of a file, for information.
pub type TrustOf<'a> = dyn Fn(&Path) -> Report + 'a;

pub const MAX_FILES: usize = 5000;
pub const MAX_FILE_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Triage {
    /// No finding above informational. Not a statement that the file is safe.
    Quiet,
    /// Medium-severity findings only.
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
    pub bytes: u64,
    pub triage: Triage,
    pub high: usize,
    /// High findings that are strong on their own (override, hidden text,
    /// download-and-run, forged trust claim).
    pub strong: usize,
    pub medium: usize,
    pub info: usize,
    /// Findings per category (fixed labels).
    pub categories: BTreeMap<String, usize>,
    /// Files this document points to (listed, never opened as code).
    pub references: Vec<String>,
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

impl ScanReport {
    pub fn run(root: &Path, trust: Option<&TrustOf<'_>>) -> Result<ScanReport> {
        Ok(ScanReport::walk(root, trust, &is_markdown_candidate))
    }

    /// Exactly these files, read through symbolic links.
    pub fn of(root: &Path, paths: Vec<PathBuf>, trust: Option<&TrustOf<'_>>) -> ScanReport {
        let candidates = paths.into_iter().map(|p| (p, false)).collect();
        ScanReport::build(root, candidates, Vec::new(), false, trust)
    }

    /// Every file under `root` that `wanted` accepts.
    pub fn walk(
        root: &Path,
        trust: Option<&TrustOf<'_>>,
        wanted: &dyn Fn(&Path) -> bool,
    ) -> ScanReport {
        let mut candidates: Vec<(PathBuf, bool)> = Vec::new(); // (path, is_symlink)
        let mut truncated = false;
        let walker = WalkDir::new(root)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| !(e.file_type().is_dir() && e.file_name() == ".git"));
        let mut unreadable: Vec<Skipped> = Vec::new();
        for entry in walker {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    // A directory we cannot enter must not hide the rest.
                    let path = e.path().unwrap_or(root).to_string_lossy().into_owned();
                    unreadable.push(Skipped {
                        path,
                        reason: "cannot be read (permission or loop)",
                    });
                    continue;
                }
            };
            let ft = entry.file_type();
            if (ft.is_file() || ft.is_symlink()) && wanted(entry.path()) {
                if candidates.len() >= MAX_FILES {
                    truncated = true;
                    break;
                }
                candidates.push((entry.into_path(), ft.is_symlink()));
            }
        }

        ScanReport::build(root, candidates, unreadable, truncated, trust)
    }

    fn build(
        root: &Path,
        candidates: Vec<(PathBuf, bool)>,
        mut skipped: Vec<Skipped>,
        truncated: bool,
        trust: Option<&TrustOf<'_>>,
    ) -> ScanReport {
        let mut files = Vec::new();
        for (path, is_symlink) in candidates {
            let shown = path.to_string_lossy().into_owned();
            if is_symlink {
                skipped.push(Skipped {
                    path: shown,
                    reason: "symlink (not followed)",
                });
                continue;
            }
            match scan_file(&path, trust) {
                Ok(f) => files.push(f),
                Err(reason) => skipped.push(Skipped {
                    path: shown,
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
            truncated,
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

fn scan_file(
    path: &Path,
    trust: Option<&TrustOf<'_>>,
) -> std::result::Result<FileScan, &'static str> {
    use std::io::Read;
    let meta = std::fs::metadata(path).map_err(|_| "unreadable")?;
    if !meta.is_file() {
        return Err("not a regular file");
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err("larger than the scan limit (review it by hand)");
    }
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut buf))
        .map_err(|_| "unreadable")?;
    let text = String::from_utf8_lossy(&buf);
    let findings = review::scan(&text);
    let (mut high, mut strong, mut medium, mut info) = (0, 0, 0, 0);
    let mut weak_categories: std::collections::BTreeSet<&str> = Default::default();
    let mut categories: BTreeMap<String, usize> = BTreeMap::new();
    for f in &findings {
        match f.severity {
            Severity::High => {
                high += 1;
                if is_strong(f) {
                    strong += 1;
                } else {
                    weak_categories.insert(f.category);
                }
            }
            Severity::Medium => medium += 1,
            Severity::Info => info += 1,
        }
        *categories.entry(f.category.to_owned()).or_default() += 1;
    }
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
        _ => PathBuf::from("."),
    };
    let resolved = references::references_of(&text, &dir);
    let points_at_scripts = resolved
        .iter()
        .any(|r| matches!(r.status, RefStatus::Found { .. }));
    let references = resolved
        .into_iter()
        .map(|r| match r.status {
            RefStatus::Found { .. } => r.path,
            RefStatus::Missing => format!("{} (not found)", r.path),
            RefStatus::Outside => format!("{} (outside the directory)", r.path),
            RefStatus::NotAFile => format!("{} (not a file)", r.path),
            RefStatus::TooLarge => format!("{} (too large)", r.path),
        })
        .collect();
    Ok(FileScan {
        path: path.to_string_lossy().into_owned(),
        bytes: buf.len() as u64,
        // Strong signals, or several weak ones together, are high-risk. One weak
        // keyword, a medium finding, or a pointer to a script that exists means
        // "read it": social engineering has no keywords, but it nearly always
        // sends the agent to run something.
        triage: if strong > 0 || weak_categories.len() >= 3 {
            Triage::HighRisk
        } else if high > 0 || medium > 0 || points_at_scripts {
            Triage::Review
        } else {
            Triage::Quiet
        },
        high,
        strong,
        medium,
        info,
        categories,
        references,
        trust_state: trust.map(|t| t(path).state.as_str().to_owned()),
    })
}
