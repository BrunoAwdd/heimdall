//! The root anchor on Windows: its location, who may change it, and the
//! commands that create it.

use std::ffi::{OsString, c_void};
use std::fs;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, INHERIT_ONLY_ACE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

use super::Guard;

/// Administrators, SYSTEM and TrustedInstaller.
const TRUSTED: &[&str] = &[
    "S-1-5-32-544",
    "S-1-5-18",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

/// Rights that let someone change the object, its contents or its protection.
const WRITE_RIGHTS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

const ALLOW: u8 = 0;
/// Deny ACEs in their plain, object, callback and callback-object forms.
const DENY: &[u8] = &[1, 6, 10, 12];

/// `ProgramData` is asked of the system, not read from `%ProgramData%`, which
/// any process can change for its children.
pub fn system_anchor() -> io::Result<(PathBuf, Guard)> {
    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: the folder id is a valid constant and `raw` receives a string
    // that is released below whether or not the call succeeded, as documented.
    let dir = unsafe {
        let status = SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, ptr::null_mut(), &mut raw);
        let dir = (status >= 0 && !raw.is_null()).then(|| from_wide(raw));
        CoTaskMemFree(raw.cast::<c_void>());
        dir
    };
    let dir =
        dir.ok_or_else(|| io::Error::other("Windows did not report the ProgramData folder"))?;
    let path = PathBuf::from(dir).join("heimdall").join("anchor");
    let top = path.parent().map(Path::to_owned).unwrap_or_default();
    Ok((path, Guard { owner: 0, top }))
}

/// Whether only administrators can change the anchor: the file and its own
/// folder. Folders above are Windows' own, and `ProgramData` deliberately lets
/// users create new entries (not replace existing ones).
pub fn check_protected(path: &Path, _guard: &Guard) -> Result<(), String> {
    let parent = path.parent().ok_or("it has no folder")?;
    for item in [path, parent] {
        let meta = fs::symlink_metadata(item).map_err(|e| format!("{}: {e}", item.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("{} is a link or junction", item.display()));
        }
        check_one(item).map_err(|why| format!("{}: {why}", item.display()))?;
    }
    Ok(())
}

fn check_one(path: &Path) -> Result<(), String> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL terminated and outlives the call; the out pointers
    // are valid. `owner` and `dacl` point into `descriptor`, which is freed
    // only after they have been read.
    unsafe {
        let status = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        );
        if status != ERROR_SUCCESS {
            return Err(format!("cannot read its permissions (error {status})"));
        }
        let result = judge(owner, dacl);
        LocalFree(descriptor);
        result
    }
}

/// # Safety
/// `owner` and `dacl` must come from the same live security descriptor.
unsafe fn judge(owner: PSID, dacl: *const ACL) -> Result<(), String> {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let owner = sid_string(owner)?;
        if !TRUSTED.contains(&owner.as_str()) {
            return Err(format!("owned by {owner}, not by Administrators or SYSTEM"));
        }
        if dacl.is_null() {
            return Err("it has no access list, so anyone can change it".into());
        }
        for index in 0..u32::from((*dacl).AceCount) {
            let mut ace: *mut c_void = ptr::null_mut();
            if GetAce(dacl, index, &mut ace) == 0 {
                return Err("cannot read its access list".into());
            }
            let header = &*ace.cast::<ACE_HEADER>();
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 || DENY.contains(&header.AceType)
            {
                continue;
            }
            if header.AceType != ALLOW {
                return Err("its access list has an entry of an unsupported kind".into());
            }
            let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
            if (*allowed).Mask & WRITE_RIGHTS == 0 {
                continue;
            }
            let who = sid_string(ptr::addr_of!((*allowed).SidStart).cast_mut().cast())?;
            if !TRUSTED.contains(&who.as_str()) {
                return Err(format!("{who} may change it"));
            }
        }
    }
    Ok(())
}

/// # Safety
/// `sid` must point to a valid SID.
unsafe fn sid_string(sid: PSID) -> Result<String, String> {
    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is valid (caller); `raw` is freed with `LocalFree`.
    unsafe {
        if sid.is_null() || ConvertSidToStringSidW(sid, &mut raw) == 0 {
            return Err("cannot read who it belongs to".into());
        }
        let text = from_wide(raw).to_string_lossy().into_owned();
        LocalFree(raw.cast::<c_void>());
        Ok(text)
    }
}

/// # Safety
/// `raw` must be a NUL terminated UTF-16 string.
unsafe fn from_wide(raw: *const u16) -> OsString {
    // SAFETY: the caller guarantees the terminator.
    unsafe {
        let mut len = 0;
        while *raw.add(len) != 0 {
            len += 1;
        }
        OsString::from_wide(std::slice::from_raw_parts(raw, len))
    }
}

/// PowerShell commands, for an elevated prompt, that write `content` to the
/// anchor. Existing entries in the access lists are dropped first: the folder
/// may have been created by someone else.
pub fn anchor_commands(path: &Path, content: &str) -> String {
    let quote = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', "''"));
    let dir = quote(path.parent().unwrap_or(path));
    let file = quote(path);
    format!(
        "$dir = {dir}\n\
         $file = {file}\n\
         New-Item -ItemType Directory -Force -Path $dir | Out-Null\n\
         icacls $dir /setowner '*S-1-5-32-544' | Out-Null\n\
         icacls $dir /reset | Out-Null\n\
         icacls $dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null\n\
         Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $file\n\
         Set-Content -Encoding ascii -LiteralPath $file -Value @'\n\
         {content}'@\n\
         icacls $file /setowner '*S-1-5-32-544' | Out-Null\n"
    )
}
