//! Spawning console tools without a visible window: the GUI exe has
//! no console of its own, so every child (powershell, schtasks, reg)
//! would flash one for the length of the run without this.

use std::process::Command;

/// Marks the child to start with `CREATE_NO_WINDOW`.
pub fn hidden(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = command;
    }
}
