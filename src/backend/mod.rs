//! Backend abstraction. A backend compiles a resolved `Spec` into
//! `(program, argv, inherited fds)`. Nothing else may influence isolation.

use std::ffi::OsString;
use std::fs::File;
use std::path::PathBuf;

use crate::policy::Spec;

pub mod bwrap;

pub struct Compiled {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// fds that must survive exec (already parked at a fixed number)
    pub inherit: Vec<File>,
}

impl Compiled {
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

/// macOS Seatbelt backend is intentionally not implemented in v1; the trait and
/// the mapping table live in docs/boundary.md §6.5/§12 so the intent stays portable.
#[allow(dead_code)]
pub struct SeatbeltBackend;

impl Backend for SeatbeltBackend {
    fn name(&self) -> &'static str {
        "seatbelt"
    }
    fn compile(
        &self,
        _spec: &Spec,
        _dirs: &crate::state::KeyDirs,
        _rt: &Runtime,
    ) -> Result<Compiled, String> {
        Err(
            "seatbelt backend is not implemented (macOS has no overlay/union mount; mapping: docs/boundary.md §6.5)"
                .into(),
        )
    }
}
