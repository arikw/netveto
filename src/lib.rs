//! NetVeto, an interactive firewall for Windows. The rule model (`rules`) is plain Rust and is tested on
//! Linux too; everything that talks to Windows lives in `win`.

pub mod rules;
pub mod png;
pub mod sha256;

#[cfg(windows)]
pub mod win;
