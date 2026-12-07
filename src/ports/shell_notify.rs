//! Shell change notifications: tell Explorer that the Recycle Bin
//! contents changed, so its view does not show items that are no
//! longer there after a restore.
//!
//! Like the Restart Manager port, this is the scoped `unsafe`
//! exception: the FFI lives in the `windows` crate and the module
//! exposes one safe function.

#![allow(unsafe_code)]

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
use windows::Win32::UI::Shell::{
    ILFree, SHChangeNotify, SHGetFileInfoW, SHGetSpecialFolderLocation, CSIDL_BITBUCKET,
    SHCNE_UPDATEDIR, SHCNE_UPDATEIMAGE, SHCNF_DWORD, SHCNF_IDLIST, SHCNF_PATHW, SHFILEINFOW,
    SHGFI_PIDL, SHGFI_SYSICONINDEX,
};

/// Asks the shell to re-enumerate the Recycle Bin folder the `$I`
/// file lives in. `SHCNE_UPDATEDIR` is the coarsest but most robust
/// notification: the view refreshes wholesale, including the stale
/// rows left behind by moving the `$R` item back.
pub fn notify_recycle_changed(i_file: &Path) {
    let Some(parent) = i_file.parent() else {
        return;
    };
    let wide: Vec<u16> = parent
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        SHChangeNotify(
            SHCNE_UPDATEDIR,
            SHCNF_PATHW,
            Some(PCWSTR::from_raw(wide.as_ptr()).as_ptr().cast()),
            None,
        );
    }
}

/// Asks every shell view to re-enumerate. The Recycle Bin shown in
/// Explorer is a merged virtual folder, so a per-drive UPDATEDIR does
/// not always reach the view the user is looking at; a null-pidl
/// UPDATEDIR refreshes all of them, restored rows included.
pub fn notify_all_views_refreshed() {
    unsafe {
        SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_IDLIST, None, None);
    }
}

/// Refreshes the Recycle Bin icon state (full/empty). The shell only
/// recomputes it on shell-tracked operations; raw `$R`/`$I` moves do
/// not reach it, so the desktop icon stays stale until the bin is
/// opened. The known-good trick: take the bitbucket pidl, ask the
/// system image list for its icon index, and broadcast UPDATEIMAGE.
pub fn notify_bin_icon_changed() {
    unsafe {
        let Ok(pidl) = SHGetSpecialFolderLocation(None, CSIDL_BITBUCKET as i32) else {
            return;
        };
        let mut info: SHFILEINFOW = std::mem::zeroed();
        SHGetFileInfoW(
            PCWSTR::from_raw(pidl.cast()),
            FILE_FLAGS_AND_ATTRIBUTES(0),
            Some(&mut info),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_PIDL | SHGFI_SYSICONINDEX,
        );
        SHChangeNotify(
            SHCNE_UPDATEIMAGE,
            SHCNF_DWORD,
            None,
            Some(info.iIcon as usize as *const core::ffi::c_void),
        );
        ILFree(Some(pidl));
    }
}
