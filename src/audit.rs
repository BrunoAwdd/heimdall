//! Recursive document discovery, audit reports, and the append-only event log.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;
use walkdir::WalkDir;

use crate::error::{Error, Result};
use crate::trust_store::{Paths, create_private_dir};
use crate::verifier::{Report, TrustState, Verifier};

/// File names treated as agent instruction documents (case-insensitive).
pub const INSTRUCTION_FILES: &[&str] = &[
    "CLAUDE.md",
    "AGENTS.md",
    "CODEX.md",
    "GEMINI.md",
    "SKILL.md",
];

pub fn is_instruction_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| INSTRUCTION_FILES.iter().any(|k| k.eq_ignore_ascii_case(n)))
}

/// Finds instruction documents under `root`, sorted for reproducible output.
/// Only `.git` is skipped: dependency directories are exactly where untrusted
/// instructions tend to hide. Symlinks are not followed.
pub fn discover(root: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let walker = WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| !(e.file_type().is_dir() && e.file_name() == ".git"));
    for entry in walker {
        let entry = entry.map_err(|e| {
            let path = e.path().unwrap_or(root).to_owned();
            match e.into_io_error() {
                Some(io) => Error::io(&path, io),
                None => Error::Refused(format!("{}: filesystem loop", path.display())),
            }
        })?;
        if (entry.file_type().is_file() || entry.file_type().is_symlink())
            && is_instruction_file(entry.path())
        {
            found.push(entry.into_path());
        }
    }
    Ok(found)
}

#[derive(Debug, Serialize)]
pub struct AuditReport {
    pub root: String,
    pub results: Vec<Report>,
}

/// Order in which a problem decides the audit's exit code (most severe first).
const SEVERITY: [TrustState; 7] = [
    TrustState::Error,
    TrustState::Tampered,
    TrustState::Revoked,
    TrustState::ScopeMismatch,
    TrustState::UnknownSigner,
    TrustState::Expired,
    TrustState::Unsigned,
];

impl AuditReport {
    pub fn run(root: &Path, verifier: &Verifier) -> Result<AuditReport> {
        let results = discover(root)?.iter().map(|p| verifier.verify(p)).collect();
        Ok(AuditReport {
            root: root.to_string_lossy().into_owned(),
            results,
        })
    }

    pub fn count(&self, state: TrustState) -> usize {
        self.results.iter().filter(|r| r.state == state).count()
    }

    /// 0 when every document found is TRUSTED, else the code of the most
    /// severe problem.
    pub fn exit_code(&self) -> u8 {
        SEVERITY
            .iter()
            .find(|s| self.count(**s) > 0)
            .map_or(0, |s| s.exit_code())
    }
}

/// Append-only JSON-lines log of trust decisions (sign, revoke, install, ...).
pub struct EventLog {
    dir: PathBuf,
}

impl EventLog {
    pub fn new(paths: &Paths) -> EventLog {
        EventLog {
            dir: paths.audit_dir(),
        }
    }

    pub fn record(&self, event: &str, details: serde_json::Value, now: u64) -> Result<()> {
        create_private_dir(&self.dir)?;
        let path = self.dir.join("events.jsonl");
        let mut line =
            serde_json::json!({ "ts": now, "event": event, "details": details }).to_string();
        line.push('\n');
        let mut file =
            crate::platform::append_file(&path, 0o600).map_err(|e| Error::io(&path, e))?;
        file.write_all(line.as_bytes())
            .map_err(|e| Error::io(&path, e))
    }
}

/// One line for each run of the check that agents start before an action
/// (`heim changes --block`) and when a session starts, so that the operator can
/// follow what it did and how long it took. It never speaks: whatever it prints
/// would reach the agent, and a log that cannot be written must not stop work.
pub struct CheckLog {
    dir: PathBuf,
}

/// Past this the file becomes `checks.jsonl.1` (one old file is kept).
const CHECKS_MAX: u64 = 1 << 20;

impl CheckLog {
    pub fn new(paths: &Paths) -> CheckLog {
        CheckLog {
            dir: paths.audit_dir(),
        }
    }

    pub fn record(&self, mut details: serde_json::Value, now: u64) {
        let _ = self.write(&mut details, now);
    }

    fn write(&self, details: &mut serde_json::Value, now: u64) -> Result<()> {
        create_private_dir(&self.dir)?;
        let path = self.dir.join("checks.jsonl");
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > CHECKS_MAX) {
            let _ = std::fs::rename(&path, self.dir.join("checks.jsonl.1"));
        }
        details["ts"] = serde_json::json!(now);
        let mut line = details.to_string();
        line.push('\n');
        let mut file =
            crate::platform::append_file(&path, 0o600).map_err(|e| Error::io(&path, e))?;
        file.write_all(line.as_bytes())
            .map_err(|e| Error::io(&path, e))
    }
}

/// How much of the last 10 seconds the machine spent with everything waiting
/// for the disk (Linux only), as a percentage. Slow checks have this cause.
pub fn io_stall_percent() -> Option<f64> {
    let text = std::fs::read_to_string("/proc/pressure/io").ok()?;
    let full = text.lines().find(|l| l.starts_with("full "))?;
    full.split_whitespace()
        .find_map(|w| w.strip_prefix("avg10="))?
        .parse()
        .ok()
}
