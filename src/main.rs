#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-security-tools — host security audit CLI.
//!
//! Usage:
//!   sigmaos-security-tools audit [dirs...]   # suid/sgid/world-writable
//!   sigmaos-security-tools sensitive         # sensitive-file perm check
//!
//! Default audit roots: /usr/bin /bin /usr/sbin /sbin /usr/local/bin /opt.

use security_tools as lib;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: sigmaos-security-tools <audit|sensitive> [dirs...]");
        return ExitCode::from(2);
    }
    match args[1].as_str() {
        "audit" => {
            let roots: Vec<std::path::PathBuf> = if args.len() > 2 {
                args[2..].iter().map(std::path::PathBuf::from).collect()
            } else {
                lib::default_roots()
            };
            let a = lib::audit(&roots, 8);
            println!("setuid binaries: {}", a.suid.len());
            for p in &a.suid {
                println!("  {}", p.display());
            }
            println!("setgid binaries: {}", a.sgid.len());
            println!("world-writable: {}", a.world_writable.len());
            for f in &a.findings {
                println!("FINDING {}: {}", f.path.display(), f.issue);
            }
            if a.findings.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "sensitive" => {
            let bad = lib::audit_sensitive();
            for (p, e) in &bad {
                println!("FINDING {p}: {e}");
            }
            if bad.is_empty() {
                println!("sensitive files OK");
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!("usage: sigmaos-security-tools <audit|sensitive> [dirs...]");
            ExitCode::from(2)
        }
    }
}
