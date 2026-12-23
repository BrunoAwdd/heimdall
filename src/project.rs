//! `heim install --project`: the policy in one repository, for agents that have
//! no instruction file of the user (Cursor, GitHub Copilot).
//!
//! Each agent gets a file of its own, so that documents somebody signed stay as
//! they are. Whoever works in the repository gets the policy with it.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::policy::{self, Outcome};
use crate::trust_store::write_atomic;

/// Where an agent reads instructions in a repository (vendors' documentation,
/// December 2026).
pub struct Target {
    pub agent: &'static str,
    pub file: &'static str,
    /// What the file has to start with; then all of it is heim's.
    head: Option<&'static str>,
}

pub const TARGETS: [Target; 2] = [
    Target {
        agent: "cursor",
        file: ".cursor/rules/heimdall.mdc",
        head: Some("---\ndescription: Heimdall instruction policy\nalwaysApply: true\n---\n\n"),
    },
    Target {
        agent: "copilot",
        file: ".github/copilot-instructions.md",
        head: None,
    },
];

/// Every target, or the one of this agent.
pub fn select(agent: Option<&str>) -> Result<Vec<&'static Target>> {
    let wanted = |t: &&Target| agent.is_none_or(|a| a == "all" || a == t.agent);
    let found: Vec<&Target> = TARGETS.iter().filter(wanted).collect();
    match found.is_empty() {
        false => Ok(found),
        true => Err(Error::Refused(
            "with --project, --agent is `cursor`, `copilot` or `all`; the other agents have a file for all of your projects (`heim setup`)".into(),
        )),
    }
}

/// The file in the repository. A repository can hold links that lead out of
/// it, and heim writes nothing there.
fn path_in(project: &Path, target: &Target) -> Result<PathBuf> {
    let root = project.canonicalize().map_err(|e| Error::io(project, e))?;
    let mut path = root;
    for part in Path::new(target.file) {
        path.push(part);
        if path.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
            return Err(Error::Refused(format!(
                "{} is a symbolic link; heim does not follow it",
                path.display()
            )));
        }
    }
    Ok(path)
}

pub fn install(project: &Path, target: &Target) -> Result<(PathBuf, Outcome)> {
    let path = path_in(project, target)?;
    let old = policy::read_existing(&path)?;
    let new = match (target.head, &old) {
        (None, _) => policy::apply_block(old.as_deref().unwrap_or_default())?,
        (Some(head), Some(text)) if !text.starts_with(head) => {
            return Err(Error::Refused(format!(
                "{} exists and heim did not write it; move it away first",
                path.display()
            )));
        }
        (Some(head), _) => format!("{head}{}", policy::managed_block()),
    };
    if old.as_ref() == Some(&new) {
        return Ok((path, Outcome::Unchanged));
    }
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder).map_err(|e| Error::io(folder, e))?;
    }
    write_atomic(&path, new.as_bytes(), policy::existing_mode(&path))?;
    Ok((
        path,
        match old {
            Some(_) => Outcome::Updated,
            None => Outcome::Created,
        },
    ))
}

pub fn uninstall(project: &Path, target: &Target) -> Result<(PathBuf, Outcome)> {
    let path = path_in(project, target)?;
    let Some(old) = policy::read_existing(&path)? else {
        return Ok((path, Outcome::NotInstalled));
    };
    let new = policy::strip_block(&old)?;
    if new == old {
        return Ok((path, Outcome::NotInstalled));
    }
    let head = target.head.unwrap_or_default();
    if new.trim() == head.trim() {
        fs::remove_file(&path).map_err(|e| Error::io(&path, e))?;
    } else {
        write_atomic(&path, new.as_bytes(), policy::existing_mode(&path))?;
    }
    Ok((path, Outcome::Removed))
}
