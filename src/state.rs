//! On-disk state: per-key upper/home dirs, the flock that serialises concurrent
//! runs on one persist key, audit logs, and `du` / `forget`.

use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub fn state_root() -> PathBuf {
    match std::env::var_os("XDG_STATE_HOME") {
        Some(x) if !x.is_empty() => PathBuf::from(x).join("boxpi"),
        _ => crate::policy::home_dir().join(".local/state/boxpi"),
    }
}

pub fn key_dir(key: &str) -> PathBuf {
    state_root().join(sanitize(key))
}

pub fn sanitize(key: &str) -> String {
    let mut s: String = key
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
        .take(64)
        .collect();
    if s.is_empty() || s == "." || s == ".." {
        s = "default".to_string();
    }
    s
}

#[derive(Debug, Clone)]
pub struct KeyDirs {
    pub root: PathBuf,
    pub upper: PathBuf,
    pub work: PathBuf,
    pub apphome: PathBuf,
    pub stub: PathBuf,
}

fn mkdir_700(p: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p)
}

/// Create the key's state dirs. `stub` is the 0-byte file used to blank masked files.
pub fn ensure_key_dirs(key: &str) -> io::Result<KeyDirs> {
    let root = key_dir(key);
    mkdir_700(&root)?;
    let upper = root.join("upper");
    let work = root.join("work");
    let apphome = root.join("home");
    for d in [&upper, &work, &apphome] {
        mkdir_700(d)?;
    }
    let stub = state_root().join("empty.stub");
    if !stub.exists() {
        mkdir_700(&state_root())?;
        File::create(&stub)?;
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(KeyDirs { root, upper, work, apphome, stub })
}

/// Exclusive, non-blocking lock per persist key. Concurrent run on one key is a
/// hard error (shared overlay upper is EBUSY at the kernel level anyway).
pub fn lock(key: &str) -> Result<File, String> {
    let root = key_dir(key);
    mkdir_700(&root).map_err(|e| format!("{}: {e}", root.display()))?;
    let path = root.join("lock");
    let f = OpenOptions::new()
        .create(true)
        .write(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(format!(
                "persist key `{key}` is already held by another instance (an overlay upper cannot be shared); \
                 wait for it to exit, or use --ephemeral / --name <other name>"
            ));
        }
        return Err(format!("flock {}: {e}", path.display()));
    }
    Ok(f)
}

fn dir_size(p: &Path) -> u64 {
    let mut total = 0u64;
    let rd = match std::fs::read_dir(p) {
        Ok(r) => r,
        Err(_) => return 0,
    };
    for e in rd.flatten() {
        let md = match std::fs::symlink_metadata(e.path()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.is_dir() {
            total += dir_size(&e.path());
        } else {
            total += md.len();
        }
    }
    total
}

pub fn du() -> io::Result<Vec<(String, u64)>> {
    let root = state_root();
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            if e.path().is_dir() {
                let name = e.file_name().to_string_lossy().to_string();
                out.push((name, dir_size(&e.path())));
            }
        }
    }
    out.sort_by(|a, b| b.1.cmp(&a.1));
    Ok(out)
}

/// Count files an overlay upper accumulated (cheap enough: only written paths).
pub fn upper_files(p: &Path) -> usize {
    let mut n = 0usize;
    let Ok(rd) = std::fs::read_dir(p) else { return 0 };
    for e in rd.flatten() {
        let path = e.path();
        match std::fs::symlink_metadata(&path) {
            Ok(md) if md.is_dir() => n += upper_files(&path),
            Ok(_) => n += 1,
            Err(_) => {}
        }
    }
    n
}

/// Snapshot of regular files under an overlay upper: rel path -> (size, mtime nanos).
/// Used by `learn` on Linux to report only writes from this run.
pub fn upper_snapshot(p: &Path) -> std::collections::BTreeMap<String, (u64, u128)> {
    fn walk(base: &Path, dir: &Path, out: &mut std::collections::BTreeMap<String, (u64, u128)>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let path = e.path();
            let Ok(md) = std::fs::symlink_metadata(&path) else { continue };
            if md.is_dir() {
                walk(base, &path, out);
            } else if md.file_type().is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let mt = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                out.insert(rel, (md.len(), mt));
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(p, p, &mut out);
    out
}

/// Top-N `~/.pi/agent` style buckets for files created/modified between two snapshots.
pub fn upper_top_diff(
    before: &std::collections::BTreeMap<String, (u64, u128)>,
    after: &std::collections::BTreeMap<String, (u64, u128)>,
    n: usize,
) -> Vec<(String, usize)> {
    use std::collections::HashMap;
    let mut map: HashMap<String, usize> = HashMap::new();
    for (rel, meta) in after {
        if before.get(rel) == Some(meta) {
            continue;
        }
        let key: Vec<&str> = rel.split('/').take(2).collect();
        *map.entry(key.join("/")).or_insert(0) += 1;
    }
    let mut v: Vec<(String, usize)> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// Top-N `~/.pi/agent` style buckets inside an upper dir.
pub fn upper_top(p: &Path, n: usize) -> Vec<(String, usize)> {
    use std::collections::HashMap;
    let mut map: HashMap<String, usize> = HashMap::new();
    fn walk(base: &Path, dir: &Path, map: &mut std::collections::HashMap<String, usize>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let path = e.path();
            match std::fs::symlink_metadata(&path) {
                Ok(md) if md.is_dir() => walk(base, &path, map),
                Ok(_) => {
                    let rel = path.strip_prefix(base).unwrap_or(&path);
                    let key: Vec<String> = rel
                        .components()
                        .take(2)
                        .map(|c| c.as_os_str().to_string_lossy().to_string())
                        .collect();
                    *map.entry(key.join("/")).or_insert(0) += 1;
                }
                Err(_) => {}
            }
        }
    }
    walk(p, p, &mut map);
    let mut v: Vec<(String, usize)> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1));
    v.truncate(n);
    v
}

/// Remove a boxpi-owned tree. Overlayfs leaves its workdir entry
/// (`<work>/work`) mode 000, so `remove_dir_all` fails with EACCES after the
/// sandbox exits; chmod directories back to 0700 and retry in that case.
/// Never follow symlinks (remove the link itself).
fn force_remove(p: &Path) -> io::Result<()> {
    let md = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if md.is_dir() {
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
        for e in std::fs::read_dir(p)? {
            force_remove(&e?.path())?;
        }
        match std::fs::remove_dir(p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    } else {
        match std::fs::remove_file(p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Best-effort recursive delete that also handles mode-000 overlay workdirs.
pub fn remove_tree(p: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => force_remove(p),
    }
}

pub fn forget(key: &str) -> io::Result<PathBuf> {
    let d = key_dir(key);
    if d.exists() {
        remove_tree(&d)?;
    }
    Ok(d)
}

#[derive(Serialize)]
pub struct LogEntry<'a> {
    pub ts: u64,
    pub profile: &'a str,
    pub key: &'a str,
    pub home: &'a str,
    pub display: &'a str,
    pub dbus: &'a str,
    pub net: &'a str,
    pub seccomp: &'a str,
    pub cache: &'a str,
    pub degraded: Option<&'a str>,
    pub argv: Vec<String>,
    pub exit_code: Option<i32>,
    pub cwd: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_tree_handles_mode_000_work_dir() {
        let root = std::env::temp_dir().join(format!("boxpi-state-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let inner = root.join("work");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o000)).unwrap();
        remove_tree(&root).unwrap();
        assert!(!root.exists(), "mode-000 overlay work dir should be removable");
    }
}

pub fn write_log(entry: &LogEntry) -> io::Result<PathBuf> {
    let dir = state_root().join("log");
    mkdir_700(&dir)?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("{ts}-{}.json", sanitize(entry.key)));
    std::fs::write(&path, serde_json::to_vec_pretty(entry)?)?;
    prune(&dir, 200);
    Ok(path)
}

fn prune(dir: &Path, keep: usize) {
    let mut files: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
            .collect(),
        Err(_) => return,
    };
    if files.len() <= keep {
        return;
    }
    files.sort();
    let drop_n = files.len() - keep;
    for f in files.into_iter().take(drop_n) {
        let _ = std::fs::remove_file(f);
    }
}
