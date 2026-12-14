//! Landlock and seccomp apply to the calling thread and its children. A fresh
//! thread exercises the policy while the parent retains cleanup privileges.
#![cfg(target_os = "linux")]
use lps_levels::{
    rules::{Origin, Rule},
    Kind, Level, Rules,
};
use std::{fs, path::Path, process::Command};

fn rules(root: &Path) -> Rules {
    let mut rules = Rules::built_in(None);
    for (path, level, kind) in [
        (root.to_path_buf(), 0, Kind::Private),
        (root.join("system.txt"), 0, Kind::System),
        (root.join("work"), 5, Kind::Data),
        (root.join("downloads"), 9, Kind::Data),
    ] {
        rules.insert(Rule {
            path,
            level: Level::new(level).unwrap(),
            kind,
            origin: Origin::BuiltIn,
        });
    }
    rules
}

fn confined_checks(root: &Path) -> bool {
    match lps_levels::enforce::confine(Level::new(5).unwrap(), &rules(root)) {
        Ok(_) => {}
        // Kernels or container profiles without Landlock cannot run this test.
        Err(e) if format!("{e:#}").contains("Landlock") => {
            eprintln!("skipped: {e:#}");
            return false;
        }
        Err(e) => panic!("{e:#}"),
    }
    let check = |ok: bool, what: &str| {
        assert!(ok, "{what}");
    };
    check(
        fs::read_to_string(root.join("system.txt")).is_ok(),
        "read a system file",
    );
    check(
        fs::write(root.join("system.txt"), "x").is_err(),
        "system files stay unchanged",
    );
    check(
        fs::read_to_string(root.join("secret.txt")).is_err(),
        "private level 0 stays unreadable",
    );
    check(
        fs::write(root.join("secret.txt"), "x").is_err(),
        "private level 0 stays unchanged",
    );
    check(
        fs::write(root.join("work/out.txt"), "ok").is_ok(),
        "write at its own level",
    );
    check(
        fs::write(root.join("downloads/out.txt"), "ok").is_ok(),
        "write to a less trusted level",
    );
    check(
        Command::new(root.join("downloads/tool.sh"))
            .status()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied),
        "a level 9 file does not run at level 5",
    );
    check(
        std::net::TcpListener::bind("127.0.0.1:0").is_err(),
        "the dmz zone does not listen",
    );
    true
}

#[test]
fn level_five_is_enforced_by_the_kernel() {
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::write(root.join("system.txt"), "system").unwrap();
    fs::write(root.join("secret.txt"), "secret").unwrap();
    fs::create_dir(root.join("work")).unwrap();
    fs::create_dir(root.join("downloads")).unwrap();
    let tool = root.join("downloads/tool.sh");
    fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    // Prove the executable works before testing the denial.
    assert!(Command::new(&tool).status().unwrap().success());
    let enforced = std::thread::scope(|s| s.spawn(|| confined_checks(&root)).join().unwrap());
    if !enforced {
        return;
    }
    assert_eq!(
        fs::read_to_string(root.join("system.txt")).unwrap(),
        "system"
    );
    assert_eq!(fs::read_to_string(root.join("work/out.txt")).unwrap(), "ok");
    assert_eq!(
        fs::read_to_string(root.join("secret.txt")).unwrap(),
        "secret"
    );
}
