//! Reads a folder of a remote Git repository with the user's own `git`.
//!
//! Heimdall has no network code. This runs only for `heim add`, `update` and
//! `search`. Nothing is checked out: files are read as Git stores them, so no
//! filter, hook, line-ending conversion or symbolic link of the repository or
//! of the user's configuration takes part, and every path is checked before
//! it is written. What arrives is untrusted until its signature verifies.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

use crate::error::{Error, Result};
use crate::platform;
use crate::trust_store::shown_up_to;

const MAX_FILES: usize = 5_000;
const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const PROTOCOLS: [&str; 3] = ["https", "ssh", "file"];
/// Variables that would point `git` at another repository.
const REPOSITORY_VARIABLES: [&str; 6] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFile {
    /// Relative to the folder asked for, with `/`.
    pub path: String,
    pub executable: bool,
    pub bytes: Vec<u8>,
}

/// A repository as of its latest commit, in a temporary folder.
pub struct Repository {
    dir: TempDir,
    pub url: String,
    pub commit: String,
}

fn git() -> Command {
    let mut c = Command::new(platform::resolve_program("git"));
    for v in REPOSITORY_VARIABLES {
        c.env_remove(v);
    }
    c.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LITERAL_PATHSPECS", "1")
        // Also rules out `ext::`, which runs a command.
        .env("GIT_ALLOW_PROTOCOL", PROTOCOLS.join(":"))
        .stdin(Stdio::null());
    c
}

fn not_started(e: std::io::Error) -> Error {
    Error::Refused(if e.kind() == std::io::ErrorKind::NotFound {
        "`git` is not installed; heim uses it to download".into()
    } else {
        format!("cannot run git: {e}")
    })
}

fn run(command: &mut Command, what: &str) -> Result<Vec<u8>> {
    let Output {
        status,
        stdout,
        stderr,
    } = command.output().map_err(not_started)?;
    if status.success() {
        return Ok(stdout);
    }
    // The last line has the reason. It can quote the server, so it is escaped.
    let stderr = String::from_utf8_lossy(&stderr);
    let why = stderr.lines().rfind(|l| !l.trim().is_empty());
    Err(Error::Refused(format!(
        "{what}: {}",
        shown_up_to(why.unwrap_or("git failed"), 200)
    )))
}

pub fn check_url(url: &str) -> Result<()> {
    let known = url
        .split_once("://")
        .is_some_and(|(scheme, rest)| PROTOCOLS.contains(&scheme) && !rest.starts_with('-'));
    if !known || url.chars().any(|c| c.is_control() || c == ' ') {
        return Err(Error::Refused(format!(
            "`{}` is not an https://, ssh:// or file:// repository",
            shown_up_to(url, 80)
        )));
    }
    Ok(())
}

/// What an address given by the operator points to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub url: String,
    pub branch: Option<String>,
    /// A folder in the repository; empty for the whole of it.
    pub folder: String,
}

/// Reads the address of a repository, or of a folder or `SKILL.md` as GitHub
/// shows it in a browser.
pub fn parse_address(text: &str) -> Result<Address> {
    let whole = |url: &str| Address {
        url: url.to_owned(),
        branch: None,
        folder: String::new(),
    };
    check_url(text)?;
    let page = ["https://github.com/", "https://www.github.com/"]
        .iter()
        .find_map(|site| text.strip_prefix(site));
    let Some(page) = page else {
        return Ok(whole(text));
    };
    let page = page.split(['?', '#']).next().unwrap_or(page);
    let parts: Vec<&str> = page.trim_end_matches('/').split('/').collect();
    let bad = || {
        Error::Refused(format!(
            "`{}` is not the address of a repository or of a folder in one",
            shown_up_to(text, 120)
        ))
    };
    let (owner, repo, rest) = match parts.as_slice() {
        [owner, repo, rest @ ..] => (*owner, repo.trim_end_matches(".git"), rest),
        _ => return Err(bad()),
    };
    if !is_plain_name(owner) || !is_plain_name(repo) {
        return Err(bad());
    }
    let mut address = whole(&format!("https://github.com/{owner}/{repo}"));
    match rest {
        [] => {}
        ["tree", branch, folder @ ..] => {
            address.branch = Some((*branch).to_owned());
            address.folder = folder.join("/");
        }
        ["blob", branch, folder @ .., "SKILL.md"] => {
            address.branch = Some((*branch).to_owned());
            address.folder = folder.join("/");
        }
        _ => return Err(bad()),
    }
    if !address.folder.is_empty() && !is_safe_path(&address.folder) {
        return Err(bad());
    }
    Ok(address)
}

/// One plain name: no separators, nothing hidden, nothing Windows reads
/// differently.
pub fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && !name.starts_with(['.', '-'])
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether a path from the repository can be written below a folder and stay
/// there, on any system.
fn is_safe_path(path: &str) -> bool {
    path.len() <= 400
        && !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && !part.ends_with(['.', ' '])
                && !part.eq_ignore_ascii_case(".git")
        })
}

struct Listed {
    path: String,
    executable: bool,
    object: String,
}

impl Repository {
    /// Downloads the latest commit, without file contents where the server
    /// allows that.
    pub fn open(url: &str, branch: Option<&str>) -> Result<Repository> {
        check_url(url)?;
        let dir = tempfile::tempdir().map_err(|e| Error::io(Path::new("temporary folder"), e))?;
        let mut clone = git();
        clone.args(["clone", "--quiet", "--bare", "--depth=1", "--no-tags"]);
        clone.args(["--filter=blob:none", "--template="]);
        if let Some(branch) = branch {
            if branch.starts_with('-') || branch.chars().any(char::is_control) {
                return Err(Error::Refused("invalid branch name".into()));
            }
            clone.arg(format!("--branch={branch}"));
        }
        clone.arg("--").arg(url).arg(dir.path());
        run(&mut clone, &format!("cannot download {url}"))?;
        let mut repository = Repository {
            dir,
            url: url.to_owned(),
            commit: String::new(),
        };
        let mut head = repository.git();
        head.args(["rev-parse", "--verify", "HEAD^{commit}"]);
        let commit = run(&mut head, "cannot read the downloaded repository")?;
        repository.commit = String::from_utf8_lossy(&commit).trim().to_owned();
        Ok(repository)
    }

    fn git(&self) -> Command {
        let mut c = git();
        c.arg("--git-dir").arg(self.dir.path());
        c
    }

    fn list(&self, folder: &str) -> Result<Vec<(String, String, String)>> {
        let mut tree = self.git();
        tree.args(["ls-tree", "-r", "-z", "--full-tree", &self.commit, "--"]);
        if !folder.is_empty() {
            tree.arg(format!("{folder}/"));
        }
        let out = run(&mut tree, "cannot list the repository")?;
        let bad = || Error::Refused("the repository has a file name that is not UTF-8".into());
        let mut found = Vec::new();
        for line in out.split(|b| *b == 0).filter(|l| !l.is_empty()) {
            // `<mode> <type> <object>\t<path>`
            let line = std::str::from_utf8(line).map_err(|_| bad())?;
            let (meta, path) = line.split_once('\t').ok_or_else(bad)?;
            let mut meta = meta.split(' ');
            let (mode, object) = (meta.next(), meta.nth(1));
            let (Some(mode), Some(object)) = (mode, object) else {
                return Err(bad());
            };
            let path = match folder {
                "" => Some(path),
                _ => path
                    .strip_prefix(folder)
                    .and_then(|rest| rest.strip_prefix('/')),
            };
            if let Some(path) = path {
                found.push((mode.to_owned(), object.to_owned(), path.to_owned()));
            }
        }
        Ok(found)
    }

    /// Folders at or below `folder` that hold a `SKILL.md`, and whether they
    /// also hold a file `signature`.
    pub fn skills(&self, folder: &str, signature: &str) -> Result<Vec<(String, bool)>> {
        let paths: Vec<String> = self.list(folder)?.into_iter().map(|f| f.2).collect();
        let join = |a: &str, b: &str| match (a, b) {
            ("", x) | (x, "") => x.to_owned(),
            _ => format!("{a}/{b}"),
        };
        let mut found: Vec<(String, bool)> = paths
            .iter()
            .filter_map(|p| match p.rsplit_once('/') {
                Some((dir, "SKILL.md")) => Some(dir),
                None if p == "SKILL.md" => Some(""),
                _ => None,
            })
            .filter(|dir| dir.is_empty() || is_safe_path(dir))
            .map(|dir| (join(folder, dir), paths.contains(&join(dir, signature))))
            .collect();
        found.sort();
        Ok(found)
    }

    /// The page where a browser shows `folder` at this exact commit, on hosts
    /// where that address is known.
    pub fn page(&self, folder: &str) -> Option<String> {
        self.url
            .starts_with("https://github.com/")
            .then(|| format!("{}/tree/{}/{folder}", self.url, self.commit))
            .map(|page| page.trim_end_matches('/').to_owned())
    }

    /// Names of the folders right below `folder` that hold a file `signature`.
    pub fn signed_folders(&self, folder: &str, signature: &str) -> Result<Vec<String>> {
        let mut names: Vec<String> = self
            .list(folder)?
            .into_iter()
            .filter_map(|(_, _, path)| {
                let (name, file) = path.split_once('/')?;
                (file == signature && is_plain_name(name)).then(|| name.to_owned())
            })
            .collect();
        names.sort();
        Ok(names)
    }

    /// Every file below `folder`. Refuses anything but regular files.
    pub fn read(&self, folder: &str) -> Result<Vec<RemoteFile>> {
        let mut listed = Vec::new();
        for (mode, object, path) in self.list(folder)? {
            let shown = shown_up_to(&path, 80);
            if !is_safe_path(&path) {
                return Err(Error::Refused(format!(
                    "the download has an unsafe path: `{shown}`"
                )));
            }
            let executable = match mode.as_str() {
                "100644" => false,
                "100755" => true,
                _ => {
                    return Err(Error::Refused(format!(
                        "`{shown}` is a symbolic link or a submodule, which heim does not install"
                    )));
                }
            };
            listed.push(Listed {
                path,
                executable,
                object,
            });
        }
        if listed.len() > MAX_FILES {
            return Err(Error::Refused(format!(
                "the folder has more than {MAX_FILES} files"
            )));
        }
        self.contents(listed)
    }

    fn contents(&self, listed: Vec<Listed>) -> Result<Vec<RemoteFile>> {
        let objects: String = listed.iter().map(|f| format!("{}\n", f.object)).collect();
        // Fetches all of them in one request. When the server refuses, or the
        // clone already has them, `cat-file` still gets each one it lacks.
        let mut fetch = self.git();
        fetch.args(["-c", "fetch.negotiationAlgorithm=noop", "fetch", "--quiet"]);
        fetch.args(["--no-tags", "--no-write-fetch-head", "--filter=blob:none"]);
        fetch.args(["--recurse-submodules=no", "--stdin", "origin"]);
        let _ = feed(&mut fetch, objects.as_bytes(), |out| {
            std::io::copy(out, &mut std::io::sink()).map(|_| ())
        });

        let mut files = Vec::with_capacity(listed.len());
        let mut left = MAX_TOTAL_BYTES;
        let mut problem = None;
        let mut cat = self.git();
        cat.args(["cat-file", "--batch"]);
        feed(&mut cat, objects.as_bytes(), |out| {
            let mut out = BufReader::new(out);
            for f in &listed {
                let mut header = String::new();
                out.read_line(&mut header)?;
                // `<object> blob <size>`
                let size = header
                    .trim_end()
                    .strip_prefix(f.object.as_str())
                    .and_then(|r| r.strip_prefix(" blob "))
                    .and_then(|s| s.parse::<u64>().ok());
                let Some(size) = size else {
                    problem = Some(format!("cannot download `{}`", shown_up_to(&f.path, 80)));
                    return Ok(());
                };
                if size > left {
                    problem = Some(format!(
                        "the folder is larger than {} MiB",
                        MAX_TOTAL_BYTES / 1024 / 1024
                    ));
                    return Ok(());
                }
                left -= size;
                let mut bytes = Vec::new();
                out.by_ref().take(size).read_to_end(&mut bytes)?;
                out.read_exact(&mut [0u8; 1])?;
                files.push(RemoteFile {
                    path: f.path.clone(),
                    executable: f.executable,
                    bytes,
                });
            }
            Ok(())
        })?;
        match problem {
            Some(why) => Err(Error::Refused(why)),
            None if files.len() == listed.len() => Ok(files),
            None => Err(Error::Refused("the download is incomplete".into())),
        }
    }
}

/// Runs `command`, writing `input` while `read` consumes its output, so that
/// neither side waits for the other.
fn feed(
    command: &mut Command,
    input: &[u8],
    read: impl FnOnce(&mut dyn Read) -> std::io::Result<()>,
) -> Result<()> {
    let failed = |e: std::io::Error| Error::Refused(format!("git stopped early: {e}"));
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(not_started)?;
    let (stdin, stdout) = (child.stdin.take(), child.stdout.take());
    let outcome = std::thread::scope(|s| {
        s.spawn(move || {
            // An early exit of git shows up on the reading side.
            let _ = stdin.map(|mut i| i.write_all(input));
        });
        let outcome = stdout.map_or(Ok(()), |mut out| read(&mut out));
        // `stdout` is closed here, which also ends a git that is still writing.
        outcome
    });
    let _ = child.wait();
    outcome.map_err(failed)
}

/// Writes `files` below `dir`, which must not exist yet.
pub fn write_folder(dir: &Path, files: &[RemoteFile]) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    for f in files {
        let path = dir.join(&f.path);
        let written = (|| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // Exclusive: two names that this system cannot tell apart.
            let mode = if f.executable { 0o755 } else { 0o644 };
            platform::create_file(&path, mode, true)?.write_all(&f.bytes)
        })();
        written.map_err(|e| Error::io(&path, e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_copied_from_a_browser_are_understood() {
        let parse = |t: &str| parse_address(t).map(|a| (a.url, a.branch, a.folder)).ok();
        let repo = "https://github.com/acme/skills";
        let plain = Some((repo.to_owned(), None, String::new()));
        let folder = |f: &str| Some((repo.to_owned(), Some("main".to_owned()), f.to_owned()));
        for (text, wanted) in [
            (repo.to_owned(), plain.clone()),
            (format!("{repo}/"), plain.clone()),
            (format!("{repo}.git"), plain.clone()),
            (
                "https://www.github.com/acme/skills?tab=readme#x".into(),
                plain,
            ),
            (format!("{repo}/tree/main"), folder("")),
            (format!("{repo}/tree/main/a/pdf/"), folder("a/pdf")),
            (format!("{repo}/blob/main/a/pdf/SKILL.md"), folder("a/pdf")),
            (format!("{repo}/blob/main/README.md"), None),
            (format!("{repo}/tree/main/../x"), None),
            (format!("{repo}/issues"), None),
            ("https://github.com/acme".into(), None),
            ("http://github.com/acme/skills".into(), None),
            (
                "ssh://git@host/x.git".into(),
                Some(("ssh://git@host/x.git".to_owned(), None, String::new())),
            ),
        ] {
            assert_eq!(parse(&text), wanted, "{text}");
        }
    }

    #[test]
    fn only_plain_addresses_and_paths_are_accepted() {
        for ok in ["https://h/x", "ssh://git@h/x", "file:///srv/x"] {
            assert!(check_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://h/x",
            "ext::sh -c id",
            "git@h:x",
            "-u",
            "https://-x",
            "https://h/a b",
            "https://h/\n",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
        for ok in ["SKILL.md", "a/b.py", ".github/x", "a b/c", "ação.md"] {
            assert!(is_safe_path(ok), "{ok}");
        }
        for bad in [
            "../x",
            "a/../b",
            "/x",
            "a//b",
            "",
            ".git/config",
            "a/.GIT/hooks/x",
            "C:x",
            "a\\b",
            "a\nb",
            "a./b",
            "x ",
        ] {
            assert!(!is_safe_path(bad), "{bad}");
        }
        assert!(is_plain_name("cuopt-1.2_x"));
        for bad in ["", ".x", "-x", "a/b", "a.", "a b", "é"] {
            assert!(!is_plain_name(bad), "{bad}");
        }
    }
}
