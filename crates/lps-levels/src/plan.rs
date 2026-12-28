//! Turns rules into an allow-list of paths for a sandbox at one level.
//!
//! Landlock only adds rights beneath a path. When a folder is more open than
//! something inside it, the folder's rights are given to each of its entries
//! instead, skipping the more protected one. Entries created later in such a
//! folder get only the rights shared by everything inside it.
use crate::{
    decide::{Label, Rights},
    model::Level,
    rules::Rules,
};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Grant {
    pub path: PathBuf,
    pub rights: Rights,
    pub directory: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Plan {
    pub grants: Vec<Grant>,
    pub warnings: Vec<String>,
}

fn rights_at(level: Level, rules: &Rules, path: &Path) -> Rights {
    Rights::for_label(level, &Label::new(path, rules, None, false))
}

/// A path is usable when it exists and is not reached through a symbolic link.
/// Following a link would hand one folder's rights to whatever it points at.
fn real(path: &Path) -> Option<bool> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() {
        return None;
    }
    match std::fs::canonicalize(path) {
        Ok(canonical) if canonical == path => Some(metadata.is_dir()),
        _ => None,
    }
}

pub fn filesystem(level: Level, rules: &Rules) -> Plan {
    let mut plan = Plan::default();
    for rule in rules.sorted() {
        if let Ok(metadata) = std::fs::symlink_metadata(&rule.path) {
            if metadata.file_type().is_symlink() {
                let target = std::fs::canonicalize(&rule.path).ok();
                let differs = target.as_ref().is_some_and(|t| {
                    rights_at(level, rules, t) != rights_at(level, rules, &rule.path)
                });
                if differs {
                    plan.warnings.push(format!(
                        "{} is a link to {}, so its rule is not used. Write the rule for the real path.",
                        rule.path.display(),
                        target.unwrap().display()
                    ));
                }
            }
        }
    }
    grant(level, rules, Path::new("/"), &mut plan, 0);
    plan
}

fn grant(level: Level, rules: &Rules, path: &Path, plan: &mut Plan, depth: usize) {
    let Some(directory) = real(path) else {
        return;
    };
    let rights = rights_at(level, rules, path);
    if depth > 64 {
        plan.warnings.push(format!(
            "{} is nested too deeply and was left closed.",
            path.display()
        ));
        return;
    }
    let inside: Vec<PathBuf> = rules.inside(path).map(|r| r.path.clone()).collect();
    // Rules inside that would be opened up too far by a grant here.
    let tighter: Vec<Rights> = inside
        .iter()
        .filter(|p| real(p).is_some())
        .map(|p| rights_at(level, rules, p))
        .filter(|r| !r.contains(rights))
        .collect();
    if tighter.is_empty() {
        push(plan, path, rights, directory);
        // Nearest rules inside may still need their own (wider or split) grants.
        for child in nearest(&inside) {
            grant(level, rules, &child, plan, depth + 1);
        }
        return;
    }
    let shared = tighter.iter().fold(rights, |a, b| a.intersect(*b));
    push(plan, path, shared, directory);
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(e) => {
            plan.warnings.push(format!(
                "{} could not be listed ({e}), so only {} is allowed inside it.",
                path.display(),
                shared.describe()
            ));
            return;
        }
    };
    let mut names: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    names.sort();
    for entry in names {
        if inside.iter().any(|r| r.starts_with(&entry)) {
            grant(level, rules, &entry, plan, depth + 1);
        } else if let Some(is_dir) = real(&entry) {
            push(plan, &entry, rights, is_dir);
        }
    }
}

/// Rules inside a folder that have no other rule between them and the folder.
fn nearest(inside: &[PathBuf]) -> Vec<PathBuf> {
    inside
        .iter()
        .filter(|p| !inside.iter().any(|q| q != *p && p.starts_with(q)))
        .cloned()
        .collect()
}

fn push(plan: &mut Plan, path: &Path, rights: Rights, directory: bool) {
    if !rights.is_empty() {
        plan.grants.push(Grant {
            path: path.to_path_buf(),
            rights,
            directory,
        });
    }
}
