use lps_levels::{
    decide, plan,
    rules::{self, Origin, Rule},
    Action, Kind, Label, Level, Rules, Zone,
};
use std::path::{Path, PathBuf};

fn level(n: u8) -> Level {
    Level::new(n).unwrap()
}

fn label(rules: &Rules, path: &str) -> Label {
    Label::new(Path::new(path), rules, None, false)
}

#[test]
fn levels_and_zones_line_up_with_firewalld() {
    assert_eq!(Level::parse("public").unwrap(), level(7));
    assert_eq!(Level::parse("zone drop").unwrap(), level(9));
    assert_eq!(Level::parse("Level 3").unwrap(), level(3));
    assert!(Level::parse("10").is_err());
    assert!(Level::parse("nowhere").is_err());
    assert_eq!(Zone::Core.firewalld(), None);
    let names: Vec<_> = Zone::ALL[1..]
        .iter()
        .map(|z| z.firewalld().unwrap())
        .collect();
    assert_eq!(
        names,
        ["trusted", "internal", "home", "work", "dmz", "external", "public", "block", "drop"]
    );
    for (n, zone) in Zone::ALL.iter().enumerate() {
        assert_eq!(zone.level().number() as usize, n);
    }
}

#[test]
fn built_in_rules_protect_system_and_home_and_distrust_downloads() {
    let rules = Rules::built_in(Some(Path::new("/home/ana")));
    let etc = label(&rules, "/etc/passwd");
    assert_eq!((etc.level, etc.kind), (level(0), Kind::System));
    let ssh = label(&rules, "/home/ana/.ssh/id_ed25519");
    assert_eq!((ssh.level, ssh.kind), (level(0), Kind::Private));
    assert_eq!(
        label(&rules, "/home/ana/Downloads/setup.sh").level,
        level(9)
    );
    assert_eq!(label(&rules, "/tmp/x").level, level(8));
    assert_eq!(label(&rules, "/some/new/top").level, level(0));
}

#[test]
fn rules_files_are_plain_and_forgiving() {
    let home = Path::new("/home/ana");
    assert_eq!(
        rules::parse_line("~/Projects  3   # my code", Some(home)).unwrap(),
        Some((PathBuf::from("/home/ana/Projects"), level(3), Kind::Data))
    );
    assert_eq!(
        rules::parse_line("\"/srv/My Files\" public private", None).unwrap(),
        Some((PathBuf::from("/srv/My Files"), level(7), Kind::Private))
    );
    assert_eq!(
        rules::parse_line("   # only a comment", None).unwrap(),
        None
    );
    assert!(rules::parse_line("relative 3", None).is_err());
    assert!(rules::parse_line("/x 3 secret", None).is_err());
    assert_eq!(
        rules::normalize("/a/./b/../c", None).unwrap(),
        PathBuf::from("/a/c")
    );
}

#[test]
fn user_rules_stay_inside_home_and_override_built_ins() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let file = dir.path().join("levels.conf");
    std::fs::write(&file, "~/Downloads 6\n/etc 9\nbroken line here now\n").unwrap();
    let mut rules = Rules::built_in(Some(&home));
    rules.read_file(&file, Some(&home)).unwrap();
    assert_eq!(rules.rule_for(&home.join("Downloads/a")).level, level(6));
    assert_eq!(rules.rule_for(Path::new("/etc/x")).level, level(0));
    assert_eq!(rules.warnings.len(), 2);
}

#[test]
fn update_file_replaces_one_line_and_keeps_comments() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("lps/levels.conf");
    let path = PathBuf::from("/home/ana/Projects");
    assert!(!rules::update_file(&file, &path, Some((level(3), Kind::Data)), None).unwrap());
    assert!(rules::update_file(&file, &path, Some((level(4), Kind::Private)), None).unwrap());
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.starts_with('#'));
    assert_eq!(text.matches("/home/ana/Projects").count(), 1);
    assert!(text.contains("4  private"));
    assert!(rules::update_file(&file, &path, None, None).unwrap());
    assert!(!std::fs::read_to_string(&file).unwrap().contains("Projects"));
}

#[test]
fn decisions_follow_the_level_order() {
    let rules = Rules::built_in(Some(Path::new("/home/ana")));
    let bin = label(&rules, "/usr/bin/ls");
    let key = label(&rules, "/home/ana/.ssh/id_ed25519");
    let download = label(&rules, "/home/ana/Downloads/tool");
    let tmp = label(&rules, "/tmp/scratch");
    for s in 1..=9 {
        let s = level(s);
        assert!(decide(s, Action::Read, &bin).allowed);
        assert!(decide(s, Action::Run, &bin).allowed);
        assert!(
            !decide(s, Action::Write, &bin).allowed,
            "system files stay read-only"
        );
        assert!(!decide(s, Action::Read, &key).allowed, "home stays private");
        assert!(!decide(s, Action::Write, &key).allowed);
        assert!(decide(s, Action::Read, &download).allowed);
        assert!(decide(s, Action::Write, &download).allowed);
        assert_eq!(decide(s, Action::Run, &download).allowed, s == level(9));
        assert_eq!(decide(s, Action::Write, &tmp).allowed, s.number() <= 8);
    }
    assert!(decide(level(0), Action::Write, &bin).allowed);
}

#[test]
fn marks_only_ever_lower_trust() {
    let rules = Rules::built_in(Some(Path::new("/home/ana")));
    let marked = Label::new(Path::new("/tmp/x"), &rules, Some(level(2)), false);
    assert_eq!(marked.level, level(8));
    let marked = Label::new(Path::new("/tmp/x"), &rules, Some(level(9)), false);
    assert_eq!(marked.level, level(9));
    let fetched = Label::new(Path::new("/media/usb/a"), &rules, None, true);
    assert_eq!(fetched.level, level(9));
    assert!(fetched.because().contains("downloaded"));
}

#[test]
fn plan_carves_out_more_protected_paths() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    std::fs::create_dir(root.join("open")).unwrap();
    std::fs::create_dir(root.join("open/secret")).unwrap();
    std::fs::write(root.join("open/notes.txt"), "x").unwrap();
    std::os::unix::fs::symlink(root.join("open/secret"), root.join("open/link")).unwrap();
    let mut rules = Rules::built_in(None);
    for (path, n, kind) in [
        (root.clone(), 6, Kind::Data),
        (root.join("open/secret"), 2, Kind::Private),
    ] {
        rules.insert(Rule {
            path,
            level: level(n),
            kind,
            origin: Origin::BuiltIn,
        });
    }
    let plan = plan::filesystem(level(5), &rules);
    let find = |p: &Path| plan.grants.iter().find(|g| g.path == p);
    // The folder itself only gets what is safe for everything inside it.
    assert!(find(&root).is_none() || find(&root).unwrap().rights.is_empty());
    let notes = find(&root.join("open/notes.txt")).expect("open files are granted");
    assert!(notes.rights.write && notes.rights.read && !notes.rights.run);
    assert!(find(&root.join("open/secret")).is_none());
    assert!(
        find(&root.join("open/link")).is_none(),
        "links are never granted"
    );
    // Nothing granted may reach into the protected folder.
    assert!(plan
        .grants
        .iter()
        .all(|g| !root.join("open/secret").starts_with(&g.path)
            || g.rights.is_empty()
            || g.path == Path::new("/")));
}
