//! Restart Manager queries: which process has a file in use. Used to
//! explain failed cleanings instead of forcing anything. Read-only.
//!
//! The crate denies `unsafe` code as a rule. This module is the scoped
//! exception: the raw FFI lives in the `windows` crate, and here it is
//! reduced to one safe function, `lock_owner`, like the `trash` port
//! does for the Recycle Bin.
#![allow(unsafe_code)]

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::core::PWSTR;
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};

/// Name of the process that keeps `path` open, if the Restart Manager
/// can tell. A path nobody locks returns `None`; failures also return
/// `None`: the caller keeps its plain error message.
pub fn lock_owner(path: &Path) -> Option<String> {
    let mut session = 0u32;
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    unsafe {
        if RmStartSession(&mut session, Some(0), PWSTR(key.as_mut_ptr())) != ERROR_SUCCESS {
            return None;
        }
    }
    let owner = query_lock(session, path);
    unsafe { RmEndSession(session).0 };
    owner
}

/// Registers the file in the session and reads the first locking
/// process. `RmGetList` answers `ERROR_MORE_DATA` when there are more
/// processes than the buffer holds: the first one still arrives.
fn query_lock(session: u32, path: &Path) -> Option<String> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file = [windows::core::PCWSTR::from_raw(wide.as_ptr())];
    let mut process = RM_PROCESS_INFO::default();
    let mut needed = 0u32;
    let mut count = 1u32;
    let mut reasons = 0u32;
    let status: WIN32_ERROR = unsafe {
        let registered = RmRegisterResources(session, Some(&file), None, None);
        if registered != ERROR_SUCCESS {
            return None;
        }
        RmGetList(
            session,
            &mut needed,
            &mut count,
            Some(&mut process),
            &mut reasons,
        )
    };
    if count == 0 || (status != ERROR_SUCCESS && status != ERROR_MORE_DATA) {
        return None;
    }
    let name_len = process
        .strAppName
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(process.strAppName.len());
    let name = String::from_utf16_lossy(&process.strAppName[..name_len]);
    if name.trim().is_empty() {
        return None;
    }
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt;
    use tempfile::TempDir;

    #[test]
    fn free_file_has_no_owner() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("libre.bin");
        fs::write(&path, b"x").unwrap();

        assert!(lock_owner(&path).is_none());
    }

    #[test]
    fn exclusively_opened_file_has_an_owner() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("ocupado.bin");
        fs::write(&path, b"x").unwrap();
        // share_mode(0): no other process may touch the file.
        let _held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();

        let owner = lock_owner(&path);
        assert!(owner.is_some(), "el Restart Manager no informó el dueño");
    }

    #[test]
    fn missing_file_has_no_owner() {
        assert!(lock_owner(Path::new("Z:/no/existe.bin")).is_none());
    }
}
