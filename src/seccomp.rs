//! Hand-rolled classic-BPF seccomp filter. No libseccomp dependency: the program
//! is generated from a table we can read and review, written to an unlinked temp
//! file, and handed to `bwrap --seccomp <fd>`.
//!
//! Semantics:
//!   * `std`    — denies the table below; non-x86_64 syscall ABIs (32-bit payloads,
//!                e.g. multilib games) fall through to ALLOW, and we say so.
//!   * `strict` — same table, and a mismatched arch is killed.

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;

const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ALLOW: u32 = 0x7fff_0000;
const ERRNO_EPERM: u32 = 0x0005_0000 | 1;

const SECCOMP_DATA_NR: u32 = 0;
const SECCOMP_DATA_ARCH: u32 = 4;
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[repr(C)]
struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

fn insn(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
    Insn { code, jt, jf, k }
}

/// Always denied (both modes). x86_64 syscall numbers.
#[cfg(target_arch = "x86_64")]
const DENY_ALWAYS: &[(&str, u32)] = &[
    ("ptrace", 101),
    ("process_vm_readv", 310),
    ("process_vm_writev", 311),
    ("process_madvise", 440),
    ("keyctl", 250),
    ("add_key", 248),
    ("request_key", 249),
    ("name_to_handle_at", 303),
    ("open_by_handle_at", 304),
    ("mount", 165),
    ("mount_setattr", 442),
    ("move_mount", 429),
    ("fsopen", 430),
    ("fsconfig", 431),
    ("fsmount", 432),
    ("open_tree", 428),
    ("bpf", 321),
    ("perf_event_open", 298),
    ("userfaultfd", 323),
    ("kexec_load", 246),
    ("kexec_file_load", 320),
    ("init_module", 175),
    ("finit_module", 313),
    ("delete_module", 176),
    ("reboot", 169),
    ("swapon", 167),
    ("swapoff", 168),
    ("unshare", 272),
    ("setns", 308),
    ("pivot_root", 155),
    ("chroot", 161),
];

#[cfg(target_arch = "x86_64")]
const DENY_STRICT: &[(&str, u32)] = &[
    ("io_uring_setup", 425),
    ("io_uring_enter", 426),
    ("io_uring_register", 427),
];

#[cfg(not(target_arch = "x86_64"))]
compile_error!("boxpi seccomp tables are x86_64-only; add your arch's table before shipping");

/// Build the filter. `strict` adds the io_uring family and kills a mismatched
/// syscall ABI instead of allowing it.
pub fn program(strict: bool) -> Vec<u8> {
    const BPF_JMP_JGE_K: u16 = 0x35;
    let mut p: Vec<Insn> = Vec::new();
    p.push(insn(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARCH));
    p.push(insn(BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCH_X86_64));
    p.push(insn(BPF_RET_K, 0, 0, if strict { RET_KILL_PROCESS } else { RET_ALLOW }));
    p.push(insn(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_NR));
    // nr >= 0x40000000 (x32 ABI) -> kill
    p.push(insn(BPF_JMP_JGE_K, 0, 1, X32_SYSCALL_BIT));
    p.push(insn(BPF_RET_K, 0, 0, RET_KILL_PROCESS));
    let mut deny: Vec<u32> = DENY_ALWAYS.iter().map(|(_, n)| *n).collect();
    if strict {
        deny.extend(DENY_STRICT.iter().map(|(_, n)| *n));
    }
    deny.sort_unstable();
    deny.dedup();
    for n in deny {
        p.push(insn(BPF_JMP_JEQ_K, 0, 1, n));
        p.push(insn(BPF_RET_K, 0, 0, ERRNO_EPERM));
    }
    p.push(insn(BPF_RET_K, 0, 0, RET_ALLOW));

    let mut out = Vec::with_capacity(p.len() * 8);
    for i in p {
        out.extend_from_slice(&i.code.to_ne_bytes());
        out.push(i.jt);
        out.push(i.jf);
        out.extend_from_slice(&i.k.to_ne_bytes());
    }
    out
}

/// Write the filter to an unlinked file and hand back the open fd.
pub fn temp_fd(bytes: &[u8]) -> io::Result<File> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let path = dir.join(format!("boxpi-seccomp-{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)?;
    let _ = std::fs::remove_file(&path);
    f.write_all(bytes)?;
    f.flush()?;
    f.seek(SeekFrom::Start(0))?;
    Ok(f)
}

/// Move `f` to `target` and clear FD_CLOEXEC so the exec'd bwrap inherits it.
pub fn park_fd(f: &File, target: i32) -> io::Result<()> {
    let src = f.as_raw_fd();
    if src != target {
        let rc = unsafe { libc::dup2(src, target) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let rc = unsafe { libc::fcntl(target, libc::F_SETFD, 0) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_is_wellformed() {
        for strict in [false, true] {
            let p = program(strict);
            assert_eq!(p.len() % 8, 0);
            assert!(p.len() > 32);
            // last instruction must be RET ALLOW
            let tail = &p[p.len() - 4..];
            assert_eq!(u32::from_ne_bytes(tail.try_into().unwrap()), RET_ALLOW);
        }
    }
}
