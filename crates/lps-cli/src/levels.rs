//! `lps level`, `lps zone`, `lps explain` and `lps run`: file levels in plain words.
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use lps_levels::{
    decide, marks,
    rules::{self, Origin},
    Action, Kind, Level, Rules, Zone,
};
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub enum LevelCommand {
    /// Show the level of a file or folder and why it has it.
    Show { path: PathBuf },
    /// Give a folder or file a level. Inside your home folder this changes your own
    /// rules; elsewhere it changes the system rules and needs an administrator.
    Set {
        path: PathBuf,
        /// A number from 0 to 9 or a zone name, such as public.
        level: String,
        /// system (never changed by confined programs), private (readable only at
        /// this level or more trusted) or data.
        #[arg(default_value = "data")]
        kind: String,
    },
    /// Remove the rule for a path, so it inherits from its parent again.
    Unset { path: PathBuf },
    /// List every rule in force.
    List,
    /// Mark a single file as less trusted. The mark travels with the file.
    Mark { path: PathBuf, level: String },
    /// Remove a file's mark.
    Unmark { path: PathBuf },
    /// Check what a program at a level may do with a path.
    Check {
        path: PathBuf,
        #[arg(long)]
        level: String,
    },
}

#[derive(Subcommand)]
pub enum ZoneCommand {
    /// List the ten zones and their network rules.
    List,
    /// Show one zone by name or level number.
    Show { zone: String },
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute())
}

fn absolute(path: &Path) -> Result<PathBuf> {
    let text = path.to_string_lossy();
    let joined = if text == "~" || text.starts_with("~/") {
        PathBuf::from(text.into_owned())
    } else if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let normal = rules::normalize(&joined.to_string_lossy(), home().as_deref())?;
    // Follow links so the answer is about the file that would really be opened.
    Ok(std::fs::canonicalize(&normal).unwrap_or(normal))
}

fn load() -> Result<Rules> {
    let rules = Rules::load_default()?;
    for warning in &rules.warnings {
        eprintln!("note: {warning}");
    }
    Ok(rules)
}

fn origin(origin: &Origin) -> String {
    match origin {
        Origin::BuiltIn => "built in".into(),
        Origin::File { file, line } => format!("{} line {line}", file.display()),
    }
}

pub fn level(command: LevelCommand) -> Result<()> {
    match command {
        LevelCommand::Show { path } => {
            let path = absolute(&path)?;
            let label = marks::label(&path, &load()?);
            println!(
                "{} is level {}, a {} path.",
                path.display(),
                label.level,
                label.kind.name()
            );
            println!("{}", label.because());
            println!(
                "Zone {}: {}",
                label.level.zone().name(),
                label.level.zone().summary()
            );
        }
        LevelCommand::Set { path, level, kind } => {
            let path = absolute(&path)?;
            let level = Level::parse(&level)?;
            let kind = Kind::parse(&kind)?;
            let file = rules_file_for(&path);
            let replaced = rules::update_file(&file, &path, Some((level, kind)), home().as_deref())
                .with_context(|| permission_hint(&file))?;
            println!(
                "{} {} is now level {level}, {}. Saved in {}.",
                if replaced { "Changed:" } else { "Added:" },
                path.display(),
                kind.name(),
                file.display()
            );
            if level == Level::CORE && kind != Kind::System && kind != Kind::Private {
                println!("Tip: level 0 paths are usually 'system' or 'private'.");
            }
        }
        LevelCommand::Unset { path } => {
            let path = absolute(&path)?;
            let file = rules_file_for(&path);
            if rules::update_file(&file, &path, None, home().as_deref())
                .with_context(|| permission_hint(&file))?
            {
                println!(
                    "Removed the rule for {} from {}.",
                    path.display(),
                    file.display()
                );
            } else {
                println!(
                    "{} had no rule in {}. Nothing changed.",
                    path.display(),
                    file.display()
                );
            }
            let rule = load()?.rule_for(&path).clone();
            println!(
                "It now follows {}: level {}.",
                rule.path.display(),
                rule.level
            );
        }
        LevelCommand::List => {
            let rules = load()?;
            println!("{:<32} {:<14} {:<8} FROM", "PATH", "LEVEL", "KIND");
            for rule in rules.sorted() {
                println!(
                    "{:<32} {:<14} {:<8} {}",
                    rule.path.display(),
                    rule.level.to_string(),
                    rule.kind.name(),
                    origin(&rule.origin)
                );
            }
        }
        LevelCommand::Mark { path, level } => {
            let path = absolute(&path)?;
            let level = Level::parse(&level)?;
            marks::set_mark(&path, level)?;
            let label = marks::label(&path, &load()?);
            println!("Marked {} as level {level}.", path.display());
            if label.level != level {
                println!(
                    "It stays at level {}, because a mark can only lower trust.",
                    label.level
                );
            }
        }
        LevelCommand::Unmark { path } => {
            let path = absolute(&path)?;
            if marks::remove_mark(&path)? {
                println!("Removed the mark from {}.", path.display());
            } else {
                println!("{} had no mark.", path.display());
            }
        }
        LevelCommand::Check { path, level } => {
            explain(&level, None, &path)?;
        }
    }
    Ok(())
}

fn rules_file_for(path: &Path) -> PathBuf {
    match home() {
        Some(home) if path.starts_with(&home) => rules::user_file(&home),
        _ => rules::system_file(),
    }
}

fn permission_hint(file: &Path) -> String {
    if file == rules::system_file() {
        format!(
            "could not save {}. Paths outside your home folder need an administrator (try sudo)",
            file.display()
        )
    } else {
        format!("could not save {}", file.display())
    }
}

pub fn zone(command: ZoneCommand) -> Result<()> {
    let show = |zone: Zone| {
        println!(
            "Level {} = zone {}{}",
            zone.level().number(),
            zone.name(),
            match zone.firewalld() {
                Some(name) => format!(" (firewalld zone '{name}')"),
                None => " (LPS only, no firewalld twin)".into(),
            }
        );
        println!("  {}", zone.summary());
        println!("  Network: {}.", zone.network_text());
    };
    match command {
        ZoneCommand::List => {
            for zone in Zone::ALL {
                show(zone);
            }
        }
        ZoneCommand::Show { zone } => show(Level::parse(&zone)?.zone()),
    }
    Ok(())
}

/// `lps explain 7 write ~/.bashrc`, or with no action, all three answers.
pub fn explain(level: &str, action: Option<&str>, path: &Path) -> Result<()> {
    let subject = Level::parse(level)?;
    let path = absolute(path)?;
    let label = marks::label(&path, &load()?);
    let actions = match action {
        Some(action) => vec![Action::parse(action)?],
        None => vec![Action::Read, Action::Write, Action::Run],
    };
    println!(
        "{} is level {} ({}). {}",
        path.display(),
        label.level,
        label.kind.name(),
        label.because()
    );
    for action in actions {
        let verdict = decide(subject, action, &label);
        println!(
            "{} A level {} program {} {} it. {}",
            if verdict.allowed { "Yes." } else { "No." },
            subject,
            if verdict.allowed { "may" } else { "may not" },
            action.verb(),
            verdict.reason
        );
    }
    Ok(())
}

/// Confines this process at a level and replaces it with the program.
pub fn run(level: Level, dry_run: bool, command: &[String]) -> Result<()> {
    let Some(program) = command.first() else {
        bail!("say which program to run, for example: lps run --zone public -- firefox");
    };
    if level == Level::CORE {
        bail!("level 0 is not a sandbox. Run the program directly, or pick a level from 1 to 9");
    }
    if let Some(current) = std::env::var("LPS_LEVEL")
        .ok()
        .and_then(|l| Level::parse(&l).ok())
    {
        if level < current {
            bail!(
                "this program already runs at level {current}, so what it starts cannot be more trusted than that"
            );
        }
    }
    let rules = load()?;
    let resolved = find_program(program)?;
    let label = marks::label(&resolved, &rules);
    let verdict = decide(level, Action::Run, &label);
    if !verdict.allowed {
        bail!(
            "{} is level {}, so it cannot run at level {}. {} {}",
            resolved.display(),
            label.level,
            level,
            verdict.reason,
            label.because()
        );
    }
    if dry_run {
        let plan = lps_levels::plan::filesystem(level, &rules);
        println!(
            "Would run {} at level {} (zone {}).",
            resolved.display(),
            level.number(),
            level.zone().name()
        );
        println!("Network: {}.", level.zone().network_text());
        println!("Allowed paths:");
        for grant in &plan.grants {
            println!("  {:<40} {}", grant.path.display(), grant.rights.describe());
        }
        println!("Everything else: no access.");
        for warning in plan.warnings {
            println!("note: {warning}");
        }
        return Ok(());
    }
    run_confined(level, &rules, &resolved, &command[1..])
}

#[cfg(target_os = "linux")]
fn run_confined(level: Level, rules: &Rules, program: &Path, args: &[String]) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let report = lps_levels::enforce::confine(level, rules)?;
    for warning in report.warnings {
        eprintln!("note: {warning}");
    }
    if std::env::var_os("LPS_QUIET").is_none() {
        eprintln!(
            "lps: running {} at level {} (zone {}).",
            program.display(),
            level.number(),
            level.zone().name()
        );
    }
    let error = std::process::Command::new(program)
        .args(args)
        .env("LPS_LEVEL", level.number().to_string())
        .env("LPS_ZONE", level.zone().name())
        .exec();
    Err(error).with_context(|| format!("could not start {}", program.display()))
}

#[cfg(not(target_os = "linux"))]
fn run_confined(_: Level, _: &Rules, _: &Path, _: &[String]) -> Result<()> {
    bail!("lps run needs Linux")
}

fn find_program(program: &str) -> Result<PathBuf> {
    if program.contains('/') {
        return absolute(Path::new(program));
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return absolute(&candidate);
        }
    }
    bail!("could not find '{program}' in PATH")
}
