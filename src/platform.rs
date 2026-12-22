//! The few places where the operating system matters: file permissions and
//! executable detection.
//!
//! On Unix (Linux, macOS) the private key is created with mode 0600 and the
//! trust directories with 0700, and a private key readable by others is refused.
//! Windows has no such mode bits: files in the user profile inherit an ACL that
//! admits only the user, administrators and SYSTEM, and Heimdall relies on that
//! (THREAT-MODEL, "Windows"). Nothing else in the crate is platform specific.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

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
