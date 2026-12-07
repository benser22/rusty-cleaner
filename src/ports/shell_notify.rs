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
use windows::Win32::UI::Shell::{SHChangeNotify, SHCNE_UPDATEDIR, SHCNF_PATHW};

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
