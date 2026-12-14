//! Per-file marks kept in extended attributes, so they travel with the file
//! when it is copied with its attributes.
use crate::{
    decide::{Label, MARK_ATTRIBUTE, ORIGIN_ATTRIBUTE},
    model::Level,
    rules::Rules,
};
use anyhow::{Context, Result};
use std::path::Path;

#[cfg(target_os = "linux")]
fn get(path: &Path, name: &str) -> Option<Vec<u8>> {
    xattr::get(path, name).ok().flatten()
}
#[cfg(not(target_os = "linux"))]
fn get(_: &Path, _: &str) -> Option<Vec<u8>> {
    None
}

pub fn mark(path: &Path) -> Option<Level> {
    let value = get(path, MARK_ATTRIBUTE)?;
    // An unreadable mark is treated as the least trusted level, never ignored.
    Some(
        std::str::from_utf8(&value)
            .ok()
            .and_then(|t| Level::parse(t).ok())
            .unwrap_or(Level::UNTRUSTED),
    )
}

pub fn downloaded(path: &Path) -> bool {
    get(path, ORIGIN_ATTRIBUTE).is_some()
}

/// The full label for a path that may exist on disk.
pub fn label(path: &Path, rules: &Rules) -> Label {
    Label::new(path, rules, mark(path), downloaded(path))
}

#[cfg(target_os = "linux")]
pub fn set_mark(path: &Path, level: Level) -> Result<()> {
    xattr::set(path, MARK_ATTRIBUTE, level.number().to_string().as_bytes()).with_context(|| {
        format!(
            "could not mark {} (the file system may not support marks)",
            path.display()
        )
    })
}

#[cfg(target_os = "linux")]
pub fn remove_mark(path: &Path) -> Result<bool> {
    match xattr::remove(path, MARK_ATTRIBUTE) {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENODATA) => Ok(false),
        Err(e) => {
            Err(e).with_context(|| format!("could not remove the mark from {}", path.display()))
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn set_mark(_: &Path, _: Level) -> Result<()> {
    anyhow::bail!("file marks need Linux")
}
#[cfg(not(target_os = "linux"))]
pub fn remove_mark(_: &Path) -> Result<bool> {
    anyhow::bail!("file marks need Linux")
}
