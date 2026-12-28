//! Pin the operator's state directory before creating keys, logs or sockets.
use anyhow::{ensure, Context, Result};
use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
use std::{
    fs::File,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path, PathBuf},
};

pub(super) struct Root(File);

impl Root {
    pub(super) fn open(path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute()
                && path.file_name().is_some()
                && !path.components().any(|c| c == Component::ParentDir),
            "LPS_STATE_DIR must be an absolute directory without parent references"
        );
        // One kernel lookup rejects links in every component. Never chmod a
        // caller-selected directory or make a shared directory into a key store.
        let dir = File::from(
            openat2(
                CWD,
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS,
            )
            .context("open LPS_STATE_DIR (create a private directory first)")?,
        );
        let metadata = dir.metadata()?;
        ensure!(
            metadata.uid() == rustix::process::geteuid().as_raw()
                && metadata.mode() & 0o7777 == 0o700,
            "LPS_STATE_DIR must be owned by the daemon user with mode 0700"
        );
        Ok(Self(dir))
    }

    pub(super) fn path(&self) -> PathBuf {
        // Path-based consumers (Unix sockets, SQLite and the audit writer)
        // keep using this same directory even if its original name changes.
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };

    #[test]
    fn refuses_shared_directories_links_and_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Root::open(&dir).is_err());
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o755);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = tmp.path().join("alias");
        symlink(&dir, &alias).unwrap();
        assert!(Root::open(&alias).is_err());
        assert!(Root::open(&dir.join("../state")).is_err());
        assert!(Root::open(Path::new("state")).is_err());
        assert!(Root::open(Path::new("/")).is_err());
        let nested = dir.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Root::open(&alias.join("nested")).is_err());
    }

    #[test]
    fn replacing_the_directory_name_cannot_redirect_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let root = Root::open(&dir).unwrap();
        let original = tmp.path().join("original");
        fs::rename(&dir, &original).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(root.path().join("probe"), "original").unwrap();
        assert!(original.join("probe").exists());
        assert!(!dir.join("probe").exists());
    }
}
