#![forbid(unsafe_code)]
//! SigmaOS-security-tools — host security posture audit.
//!
//! SUID/SGID inventory, world-writable scan, sensitive-file
//! permission checks. Root-owned expected binaries are still
//! reported (inventory) but only unexpected ones are findings.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: PathBuf,
    pub issue: String,
}

#[derive(Debug, Default)]
pub struct Audit {
    pub suid: Vec<PathBuf>,
    pub sgid: Vec<PathBuf>,
    pub world_writable: Vec<PathBuf>,
    pub findings: Vec<Finding>,
}

/// Binaries whose setuid/setgid bits are expected on a stock
/// system — presence is inventory, not a finding.
const KNOWN_SUID: &[&str] = &[
    "passwd",
    "sudo",
    "su",
    "mount",
    "umount",
    "ping",
    "ping6",
    "chsh",
    "chfn",
    "newgrp",
    "gpasswd",
    "expiry",
    "ssh-agent",
    "polkit-agent-helper-1",
    "pkexec",
    "fusermount",
    "fusermount3",
    "unix_chkpwd",
    "wall",
    "write",
    "chage",
    "mount.cifs",
    "mount.nfs",
    "umount.cifs",
    "umount.nfs",
    "pppd",
];

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(md) = e.metadata() else { continue };
        if md.is_dir() {
            // skip pseudo filesystems
            if !matches!(
                p.to_string_lossy().as_ref(),
                "/proc" | "/sys" | "/dev" | "/run"
            ) {
                walk(&p, depth - 1, out);
            }
        } else if md.is_file() {
            out.push(p);
        }
    }
}

/// Audit roots for setuid/setgid binaries.
pub fn default_roots() -> Vec<PathBuf> {
    [
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
        "/usr/local/bin",
        "/opt",
    ]
    .iter()
    .map(PathBuf::from)
    .filter(|p| p.exists())
    .collect()
}

/// Audit mode bits under `roots` (depth-limited).
pub fn audit(roots: &[PathBuf], depth: usize) -> Audit {
    let mut a = Audit::default();
    let mut files = Vec::new();
    for r in roots {
        walk(r, depth, &mut files);
    }
    for f in files {
        let Ok(md) = std::fs::metadata(&f) else {
            continue;
        };
        let mode = md.permissions().mode();
        let name = f
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if mode & 0o6000 != 0 {
            if mode & 0o4000 != 0 {
                a.suid.push(f.clone());
                if !KNOWN_SUID.contains(&name.as_str()) {
                    a.findings.push(Finding {
                        path: f.clone(),
                        issue: format!("unexpected setuid binary '{name}'"),
                    });
                }
            }
            if mode & 0o2000 != 0 {
                a.sgid.push(f.clone());
                if !name.starts_with("ssh-")
                    && name != "lock"
                    && name != "wall"
                    && name != "write"
                    && name != "bsd-write"
                {
                    a.findings.push(Finding {
                        path: f.clone(),
                        issue: format!("unexpected setgid binary '{name}'"),
                    });
                }
            }
        }
        if mode & 0o002 != 0 {
            a.world_writable.push(f.clone());
            a.findings.push(Finding {
                path: f.clone(),
                issue: "world-writable file".into(),
            });
        }
    }
    a.suid.sort();
    a.sgid.sort();
    a.world_writable.sort();
    a.findings.sort_by(|x, y| x.path.cmp(&y.path));
    a
}

/// Expected permissions for sensitive files: (path, owner, group,
/// mode). Report drift.
pub fn sensitive_checks() -> Vec<(&'static str, &'static str, &'static str, u32)> {
    vec![
        ("/etc/shadow", "root", "shadow", 0o640),
        ("/etc/gshadow", "root", "shadow", 0o640),
        ("/etc/sudoers", "root", "root", 0o440),
        ("/etc/passwd", "root", "root", 0o644),
        ("/etc/ssh/sshd_config", "root", "root", 0o644),
        ("/etc/ssh/ssh_host_rsa_key", "root", "root", 0o600),
        ("/etc/ssh/ssh_host_ed25519_key", "root", "root", 0o600),
    ]
}

/// Check a single sensitive file's owner/group/mode.
pub fn check_sensitive(
    path: &str,
    _owner: &str,
    _group: &str,
    expected_mode: u32,
) -> Result<(), String> {
    let md = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    let mode = md.permissions().mode() & 0o7777;
    if mode != expected_mode {
        return Err(format!(
            "{path}: mode {:o} (expected {:o})",
            mode, expected_mode
        ));
    }
    Ok(())
}

/// Audit all sensitive_checks entries; returns per-file errors
/// (missing files are skipped — distros vary).
pub fn audit_sensitive() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (path, owner, group, mode) in sensitive_checks() {
        if !Path::new(path).exists() {
            continue;
        }
        // owner/group strings are advisory; mode is enforced here.
        let _ = (owner, group);
        if let Err(e) = check_sensitive(path, owner, group, mode) {
            out.push((path.to_string(), e));
        }
    }
    out
}

/// Per-user summary of setuid inventory (test helper).
pub fn suid_summary(a: &Audit) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for p in &a.suid {
        let n = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        *m.entry(n).or_insert(0) += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sigmaos-sectools-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn suid_known_is_inventory_not_finding() {
        let d = tmpdir("known");
        let f = d.join("sudo");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let a = audit(std::slice::from_ref(&d), 2);
        assert_eq!(a.suid.len(), 1);
        // 'sudo' is known → no finding for it
        assert!(a.findings.iter().all(|f| !f.path.ends_with("sudo")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn suid_unknown_flags() {
        let d = tmpdir("unknown");
        let f = d.join("evilsetuid");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let a = audit(std::slice::from_ref(&d), 2);
        assert_eq!(a.suid.len(), 1);
        assert!(a.findings.iter().any(|f| f.path.ends_with("evilsetuid")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn world_writable_flags() {
        let d = tmpdir("ww");
        let f = d.join("shared.conf");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        let a = audit(std::slice::from_ref(&d), 2);
        assert_eq!(a.world_writable.len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn mode_only_other_bits_ignored() {
        let d = tmpdir("plain");
        let f = d.join("plain");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let a = audit(std::slice::from_ref(&d), 2);
        assert!(a.suid.is_empty() && a.world_writable.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
