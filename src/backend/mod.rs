//! Backend abstraction. A backend compiles a resolved `Spec` into
//! `(program, argv, inherited fds)`. Nothing else may influence isolation.

use std::ffi::OsString;
use std::fs::File;
use std::path::PathBuf;

use crate::policy::Spec;

#[cfg(target_os = "linux")]
pub mod bwrap;
// LESSON (2026-12): both backend modules are type-checked on every target
// because this single binary compiles them (seatbelt's unit tests also run on
// Linux). Shipping the macOS port without building/testing on Linux broke
// `cargo build` with E0425 (macos_user_process_count / macos_nproc_limit /
// darwin_user_temp_dir referenced from ungated seatbelt.rs code). Rule: any
// macOS-only helper call in seatbelt.rs must sit behind `#[cfg(target_os =
// "macos")]`, and backend changes must pass `cargo build && cargo test` on
// Linux as well as macOS. Keep probe checks symmetric too (linux_batch /
// macos_batch) so new claims are re-proved on both platforms.
pub mod seatbelt;

#[allow(unused_imports)]
pub use seatbelt::SeatbeltBackend;

pub struct Compiled {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// fds that must survive exec (already parked at a fixed number)
    pub inherit: Vec<File>,
    /// Backend-specific differences/degradations that must be shown to the user
    /// (fail-closed: never degrade silently).
    pub notes: Vec<String>,
    /// Actual home mode label when the backend mapped the policy intent to a
    /// different mechanism (e.g. macOS overlay-persist -> dir-persist).
    pub home_label: Option<String>,
    /// Clear the inherited environment before exec (the seatbelt backend passes
    /// its allowlisted environment explicitly through `/usr/bin/env -i`).
    pub clear_env: bool,
    /// Per-run scratch directories that must be removed after the child exits
    /// (macOS has no tmpfs/unmount; ephemeral HOME is wiped on cleanup too).
    pub cleanup: Vec<PathBuf>,
}

impl Compiled {
    /// Remove per-run scratch dirs after the payload exits. Paths only ever come
    /// from the backend's own key state directory.
    pub fn cleanup(&self) {
        for p in &self.cleanup {
            let _ = std::fs::remove_dir_all(p);
        }
    }

    pub fn argv_strings(&self) -> Vec<String> {
        let mut v = vec![self.program.display().to_string()];
        v.extend(self.args.iter().map(|a| a.to_string_lossy().to_string()));
        v
    }
}

/// Things that exist only after launch (proxy sockets, discovered devices).
#[derive(Debug, Default, Clone)]
pub struct Runtime {
    pub dbus_socket: Option<PathBuf>,
}

pub trait Backend {
    #[allow(dead_code)]
    fn name(&self) -> &'static str;
    fn compile(
        &self,
        spec: &Spec,
        dirs: &crate::state::KeyDirs,
        rt: &Runtime,
    ) -> Result<Compiled, String>;
}

/// The backend selected for the current target OS. Linux uses bubblewrap;
/// macOS uses `sandbox-exec` / Seatbelt.
#[cfg(target_os = "linux")]
pub fn current() -> &'static dyn Backend {
    &bwrap::BwrapBackend
}

#[cfg(target_os = "macos")]
pub fn current() -> &'static dyn Backend {
    &seatbelt::SeatbeltBackend
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("boxpi supports two backends: Linux (bubblewrap) and macOS (seatbelt)");
