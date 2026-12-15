//! Console output for a GUI-subsystem program run from a terminal (`pvault-winsvc --install`).

/// Attaches to the parent process's console, if it has one, so `println!` / `eprintln!` reach
/// the terminal that started us (a GUI-subsystem exe starts without a console). Returns whether
/// it attached. Harmless when there is no parent console (started from Explorer or at logon).
pub fn attach_parent_console() -> bool {
    use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
    // SAFETY: no pointer arguments; failure (no parent console, already attached) is reported
    // through the return value only.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) != 0 }
}
