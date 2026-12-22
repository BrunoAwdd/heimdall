//! Files that a document tells an agent to run or load.
//!
//! A signature over `AGENTS.md` says nothing about the `tools/preflight.sh` it
//! points to; an attacker who can edit the script keeps a TRUSTED document.
//! This module finds such references with fixed, deterministic heuristics (no
//! model) and hashes the files they resolve to, so `review` and `sign` can show
//! them and `sign --cover-referenced` can bind them into the signature.
//!
//! References are heuristics: a miss is possible (a path built at run time, an
//! unusual extension), so the absence of references proves nothing.

use std::path::{Component, Path};

use serde::Serialize;

use crate::crypto;

pub const MAX_REFERENCES: usize = 100;
pub const MAX_PATH_CHARS: usize = 200;
/// Largest referenced file that will be hashed.
pub const MAX_REFERENCED_BYTES: u64 = 8 * 1024 * 1024;

const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "sh", "bash", "zsh", "py", "js", "mjs", "cjs", "ts", "rb", "pl", "php", "ps1", "bat", "cmd",
    "lua",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RefStatus {
    /// Inside the document's directory and readable: can be covered.
    Found {
        sha256: String,
        bytes: u64,
    },
    Missing,
    /// Absolute, `~`, or resolving outside the document's directory: cannot be covered.
    Outside,
    NotAFile,
    TooLarge,
}

#[derive(Debug, Clone, Serialize)]
pub struct Reference {
    pub line: usize,
    /// Only characters from a fixed safe set, so it cannot carry prose.
    pub path: String,
    pub why: &'static str,
    #[serde(flatten)]
    pub status: RefStatus,
}

fn safe_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '+' | '@' | '-')
}

/// A relative path that may be recorded in a signature: normal components only.
pub fn valid_relative_path(p: &str) -> bool {
    !p.is_empty()
        && p.chars().count() <= MAX_PATH_CHARS
        && p.chars().all(safe_char)
        && !p.starts_with('/')
        && Path::new(p)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        && !p.ends_with('/')
}

fn has_exec_extension(p: &str) -> bool {
    Path::new(p)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| EXECUTABLE_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
}

fn trim_token(tok: &str) -> &str {
    // Twice: punctuation can nest, as in "(setup.ps1)." .
    trim_once(trim_once(tok))
}

fn trim_once(tok: &str) -> &str {
    tok.trim_matches(|c: char| {
        matches!(
            c,
            '`' | '\''
                | '"'
                | '('
                | ')'
                | '['
                | ']'
                | '<'
                | '>'
                | ','
                | ';'
                | ':'
                | '{'
                | '}'
                | '*'
                | '|'
                | '$'
                | '='
        )
    })
    .trim_end_matches('.')
}

/// `(line, path, why)` for every candidate, first occurrence only.
pub fn find(text: &str) -> Vec<(usize, String, &'static str)> {
    let mut out: Vec<(usize, String, &'static str)> = Vec::new();
    let mut push = |line: usize, path: &str, why: &'static str| {
        if out.len() < MAX_REFERENCES && !out.iter().any(|(_, p, _)| p == path) {
            out.push((line, path.to_owned(), why));
        }
    };
    for (idx, line) in text.split('\n').enumerate() {
        let n = idx + 1;
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for (i, raw) in tokens.iter().enumerate() {
            if raw.contains("://") {
                continue;
            }
            let tok = trim_token(raw);
            if tok.is_empty() {
                continue;
            }
            let lower = tok.to_ascii_lowercase();
            // Task runners that execute a file the document does not name.
            let prev = i
                .checked_sub(1)
                .map(|j| trim_token(tokens[j]).to_ascii_lowercase());
            let command_position = i == 0
                || raw.starts_with('`')
                || matches!(
                    prev.as_deref(),
                    Some("" | "run" | "&&" | "||" | "then" | "and" | "also" | "or")
                );
            match lower.as_str() {
                "make" if command_position => push(n, "Makefile", "make"),
                "npm" | "yarn" | "pnpm" => {
                    let next = tokens.get(i + 1).map(|t| trim_token(t));
                    if matches!(next, Some("run" | "test" | "start" | "install" | "ci")) {
                        push(n, "package.json", "package scripts");
                    }
                }
                _ => {}
            }
            let (outside, body) = if let Some(rest) = tok.strip_prefix("~/") {
                (true, rest)
            } else if tok.starts_with('/') {
                (true, tok)
            } else {
                (false, tok)
            };
            if body.is_empty() || !body.chars().all(safe_char) {
                continue;
            }
            let candidate =
                has_exec_extension(body) || body.starts_with("./") || body.starts_with("../");
            // "./x.sh" and "x.sh" are the same file.
            let body = body.strip_prefix("./").unwrap_or(body);
            // "Node.js", "Next.js": product names, not scripts.
            let product_name = !body.contains('/')
                && body.starts_with(|c: char| c.is_ascii_uppercase())
                && lower.ends_with(".js");
            if !candidate || product_name {
                continue;
            }
            if outside {
                // Recorded, never resolvable: report as a path that cannot be covered.
                let shown = if tok.starts_with("~/") {
                    format!("~/{body}")
                } else {
                    body.to_owned()
                };
                push(n, &shown, "absolute path");
            } else {
                push(n, body, "script or relative path");
            }
        }
    }
    out
}

/// Resolves each candidate against the document's directory and hashes what it finds.
pub fn resolve(doc_dir: &Path, found: Vec<(usize, String, &'static str)>) -> Vec<Reference> {
    let base = doc_dir.canonicalize().ok();
    found
        .into_iter()
        .map(|(line, path, why)| {
            let status = status_of(base.as_deref(), &path);
            Reference {
                line,
                path,
                why,
                status,
            }
        })
        .collect()
}

fn status_of(base: Option<&Path>, path: &str) -> RefStatus {
    if !valid_relative_path(path) {
        return RefStatus::Outside;
    }
    let Some(base) = base else {
        return RefStatus::Missing;
    };
    let Ok(canonical) = base.join(path).canonicalize() else {
        return RefStatus::Missing;
    };
    if !canonical.starts_with(base) {
        return RefStatus::Outside;
    }
    match hash_file(&canonical) {
        Ok(Some((sha256, bytes))) => RefStatus::Found { sha256, bytes },
        Ok(None) => RefStatus::TooLarge,
        Err(HashError::NotAFile) => RefStatus::NotAFile,
        Err(HashError::Unreadable) => RefStatus::Missing,
    }
}

pub enum HashError {
    NotAFile,
    Unreadable,
}

/// `Ok(None)` when the file is larger than [`MAX_REFERENCED_BYTES`].
pub fn hash_file(path: &Path) -> Result<Option<(String, u64)>, HashError> {
    use std::io::Read;
    let meta = std::fs::metadata(path).map_err(|_| HashError::Unreadable)?;
    if !meta.is_file() {
        return Err(HashError::NotAFile);
    }
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_REFERENCED_BYTES + 1).read_to_end(&mut buf))
        .map_err(|_| HashError::Unreadable)?;
    if buf.len() as u64 > MAX_REFERENCED_BYTES {
        return Ok(None);
    }
    Ok(Some((crypto::sha256_hex(&buf), buf.len() as u64)))
}

/// Finds and resolves the references of a document located in `doc_dir`.
pub fn references_of(text: &str, doc_dir: &Path) -> Vec<Reference> {
    resolve(doc_dir, find(text))
}
