//! Runs real confinement in a child copy of this test binary, so the test
//! process itself stays unrestricted.
#![cfg(target_os = "linux")]
use lps_levels::{
    rules::{Origin, Rule},
    Kind, Level, Rules,
};
use std::{fs, path::Path, process::Command};

const CHILD: &str = "LPS_LEVELS_CHILD_ROOT";

fn rules(root: &Path) -> Rules {
    let mut rules = Rules::built_in(None);
    for (path, level, kind) in [
        (root.to_path_buf(), 0, Kind::Private),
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

fn child(root: &Path) {
    match lps_levels::enforce::confine(Level::new(5).unwrap(), &rules(root)) {
        Ok(_) => {}
        // Kernels or container profiles without Landlock cannot run this test.
        Err(e) if format!("{e:#}").contains("Landlock") => std::process::exit(77),
        Err(e) => panic!("{e:#}"),
    }
    let check = |ok: bool, what: &str| {
        if !ok {
            eprintln!("FAILED: {what}");
            std::process::exit(1);
        }
    };
    check(
        fs::read_to_string("/etc/hostname").is_ok() || !Path::new("/etc/hostname").exists(),
        "read a system file",
    );
    check(
        fs::write("/etc/lps-must-not-exist", "x").is_err(),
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
            .is_err(),
        "a level 9 file does not run at level 5",
    );
    check(
        std::net::TcpListener::bind("127.0.0.1:0").is_err(),
        "the dmz zone does not listen",
    );
    std::process::exit(0);
}

#[test]
fn level_five_is_enforced_by_the_kernel() {
    if let Some(root) = std::env::var_os(CHILD) {
        child(Path::new(&root));
    }
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::write(root.join("secret.txt"), "secret").unwrap();
    fs::create_dir(root.join("work")).unwrap();
    fs::create_dir(root.join("downloads")).unwrap();
    let tool = root.join("downloads/tool.sh");
    fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "level_five_is_enforced_by_the_kernel",
            "--nocapture",
        ])
        .env(CHILD, &root)
        .status()
        .unwrap();
    if status.code() == Some(77) {
        eprintln!("skipped: this kernel has no Landlock support for levels");
        return;
    }
    assert!(status.success(), "confined checks failed: {status}");
    assert_eq!(fs::read_to_string(root.join("work/out.txt")).unwrap(), "ok");
    assert_eq!(
        fs::read_to_string(root.join("secret.txt")).unwrap(),
        "secret"
    );
}
