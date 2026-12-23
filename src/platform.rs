//! The few places where the operating system matters: file permissions and
//! executable detection.
//!
//! On Unix (Linux, macOS) the private key is created with mode 0600 and the
//! trust directories with 0700, and a private key readable by others is refused.
//! Windows has no such mode bits: files in the user profile inherit an ACL that
//! admits only the user, administrators and SYSTEM, and Heimdall relies on that
//! (THREAT-MODEL, "Windows"). The root anchor is the one place where Windows
//! ACLs are read. Nothing else in the crate is platform specific.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// What an anchor file and its folders must satisfy. Only Unix needs the
/// parameters: on Windows the trusted principals are fixed (Administrators,
/// SYSTEM, TrustedInstaller).
#[derive(Debug, Clone)]
pub struct Guard {
    /// The only user that may own the file and its folders (root).
    pub owner: u32,
    /// Folders are checked from the file up to and including this one.
    pub top: PathBuf,
}

/// The fixed location of this machine's anchor and its requirements.
#[cfg(unix)]
pub fn system_anchor() -> io::Result<(PathBuf, Guard)> {
    let guard = Guard {
        owner: 0,
        top: PathBuf::from("/"),
    };
    Ok((PathBuf::from("/etc/heimdall/anchor"), guard))
}

/// Where an administrator puts the settings of Claude Code that users cannot
/// change.
pub fn claude_managed_dir() -> Option<PathBuf> {
    let dir = if cfg!(target_os = "macos") {
        "/Library/Application Support/ClaudeCode"
    } else if cfg!(windows) {
        r"C:\Program Files\ClaudeCode"
    } else {
        "/etc/claude-code"
    };
    Some(PathBuf::from(dir)).filter(|d| d.is_dir())
}

/// Whether only `guard.owner` can change what `path` holds: the file and every
/// folder up to `guard.top` belong to it and are writable by nobody else.
#[cfg(unix)]
pub fn check_protected(path: &Path, guard: &Guard) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let show = |p: &Path, e: io::Error| format!("{}: {e}", p.display());
    let parent = path.parent().ok_or("it has no folder")?;
    // Resolved first, so that symlinked system folders (macOS `/etc`) are
    // judged by where they really lead.
    let parent = fs::canonicalize(parent).map_err(|e| show(parent, e))?;
    let top = fs::canonicalize(&guard.top).map_err(|e| show(&guard.top, e))?;
    let name = path.file_name().ok_or("it has no name")?;
    let file = parent.join(name);

    for (i, item) in std::iter::once(file.as_path())
        .chain(parent.ancestors())
        .enumerate()
    {
        let meta = fs::symlink_metadata(item).map_err(|e| show(item, e))?;
        if meta.file_type().is_symlink() {
            return Err(format!("{} is a symbolic link", item.display()));
        }
        if meta.uid() != guard.owner {
            return Err(format!(
                "{} is owned by user {} and must be owned by user {}",
                item.display(),
                meta.uid(),
                guard.owner
            ));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{} is writable by group or others (mode {:o}); remove that with `chmod go-w`",
                item.display(),
                meta.mode() & 0o777
            ));
        }
        if i > 0 && item == top {
            break;
        }
    }
    Ok(())
}

/// Commands that write `content` to the anchor as root.
#[cfg(unix)]
pub fn anchor_commands(path: &Path, content: &str) -> String {
    let quote = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', r"'\''"));
    let dir = quote(path.parent().unwrap_or(path));
    let file = quote(path);
    format!(
        "sudo mkdir -p {dir}\n\
         sudo chown root {dir}\n\
         sudo chmod 755 {dir}\n\
         sudo rm -f {file}\n\
         sudo tee {file} >/dev/null <<'EOF'\n\
         {content}EOF\n\
         sudo chown root {file}\n\
         sudo chmod 644 {file}\n"
    )
}

#[cfg(windows)]
pub use windows_anchor::{anchor_commands, check_protected, system_anchor};

#[cfg(windows)]
mod windows_anchor;

/// Opens `path` for writing, creating it with `mode` on Unix. `exclusive`
/// refuses to touch an existing file; otherwise it is truncated.
pub fn create_file(path: &Path, mode: u32, exclusive: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true);
    if exclusive {
        options.create_new(true);
    } else {
        options.create(true).truncate(true);
    }
    apply_mode(&mut options, mode);
    options.open(path)
}

/// Opens `path` for appending, creating it with `mode` on Unix.
pub fn append_file(path: &Path, mode: u32) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    apply_mode(&mut options, mode);
    options.open(path)
}

/// Creates `path` and its parents; on Unix only the owner may enter them.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// The permission bits of `path` (`0o777` mask), or `None` where the platform
/// has none.
pub fn mode_of(meta: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// Sets the permission bits; a no-op where the platform has none.
pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Whether `dir/name` is a program the shell would run. On Windows the name is
/// tried with every extension in `PATHEXT`.
pub fn is_program(dir: &Path, name: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(dir.join(name))
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        program_path(dir, name).is_some()
    }
}

/// On Windows, the file `dir/name` + one of the `PATHEXT` extensions.
#[cfg(not(unix))]
pub fn program_path(dir: &Path, name: &str) -> Option<std::path::PathBuf> {
    let exts = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    exts.split(';')
        .filter(|e| !e.is_empty())
        .map(|e| dir.join(format!("{name}{e}")))
        .find(|p| p.is_file())
}

/// Resolves `name` on `PATH` to a full path where that matters (Windows, where
/// `Command` only finds `.exe` and the CLIs are often `.cmd` shims). Elsewhere
/// the name is returned unchanged.
pub fn resolve_program(name: &str) -> std::ffi::OsString {
    #[cfg(not(unix))]
    {
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                if let Some(found) = program_path(&dir, name) {
                    return found.into_os_string();
                }
            }
        }
    }
    name.into()
}

#[cfg(unix)]
fn apply_mode(options: &mut OpenOptions, mode: u32) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(mode);
}

#[cfg(not(unix))]
fn apply_mode(_options: &mut OpenOptions, _mode: u32) {}
