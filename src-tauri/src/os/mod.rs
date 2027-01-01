//! Windows integration (spec §6): clipboard (Phase 4), auto-lock triggers
//! (Phase 5). Auto-type, window-context detection and Windows Hello follow.

pub mod ancestry;
pub mod browsers;
pub mod clipboard;
pub mod memory;
pub mod native_host;
pub mod pipe;
#[cfg(windows)]
#[allow(unsafe_code)] // Win32 FFI; every block carries a SAFETY comment.
mod pipe_security;
pub mod private_dir;
pub mod recycle;
pub mod replace;
pub mod session;
pub mod win_context;
pub mod win_hello;
