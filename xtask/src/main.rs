//! Workspace maintenance tasks. Run via `cargo run -p xtask -- <task>`.

mod arch;
mod unsafe_scan;

use std::collections::HashSet;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use arch::{Dep, DepKind};
use cargo_metadata::{DependencyKind, MetadataCommand};

const USAGE: &str = "usage: cargo run -p xtask -- arch-check";

fn main() -> Result<ExitCode, Box<dyn Error>> {
    if std::env::args().nth(1).as_deref() == Some("arch-check") {
        return arch_check();
    }
    eprintln!("{USAGE}");
    Ok(ExitCode::from(2))
}

fn arch_check() -> Result<ExitCode, Box<dyn Error>> {
    let metadata = MetadataCommand::new().exec()?;
    let members: HashSet<_> = metadata.workspace_members.iter().collect();
    let workspace: Vec<_> = metadata
        .packages
        .iter()
        .filter(|package| members.contains(&package.id))
        .collect();
    let names: Vec<String> = workspace.iter().map(|p| p.name.to_string()).collect();

    let mut deps = Vec::new();
    for package in &workspace {
        for dep in &package.dependencies {
            let kind = match dep.kind {
                DependencyKind::Build => DepKind::Build,
                DependencyKind::Development => DepKind::Dev,
                _ => DepKind::Normal,
            };
            deps.push(Dep {
                from: package.name.to_string(),
                to: dep.name.clone(),
                kind,
                to_is_workspace: names.contains(&dep.name),
            });
        }
    }

    let root = metadata.workspace_root.as_std_path();
    let mut files = Vec::new();
    collect_rs(root, &root.join("crates"), &mut files)?;

    let mut failed = false;
    for violation in arch::check(&names, &deps) {
        eprintln!("{violation}");
        failed = true;
    }
    for violation in unsafe_scan::check(&files) {
        eprintln!("{violation}");
        failed = true;
    }
    if failed {
        return Ok(ExitCode::FAILURE);
    }
    println!("architecture ok");
    Ok(ExitCode::SUCCESS)
}

/// Collects every `*.rs` file under `dir` as (path relative to `root`, contents).
fn collect_rs(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, String)>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_rs(root, &path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            out.push((relative, std::fs::read_to_string(&path)?));
        }
    }
    Ok(())
}
