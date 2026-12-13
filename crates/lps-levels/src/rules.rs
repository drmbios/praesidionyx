//! Human-readable rules: one line per path, like `~/Downloads 9` or `/usr 0 system`.
use crate::model::{Kind, Level};
use anyhow::{bail, Context, Result};
use std::path::{Component, Path, PathBuf};

/// Where a rule came from, so `lps level show` can say why a file has its level.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum Origin {
    BuiltIn,
    File { file: PathBuf, line: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Rule {
    pub path: PathBuf,
    pub level: Level,
    pub kind: Kind,
    pub origin: Origin,
}

/// Built-in defaults. Files can override any of them.
pub const DEFAULTS: &str = "\
# Everything not listed below inherits from its nearest listed parent.
/              0 system
/boot          0 system
/etc           0 system
/usr           0 system
/opt           0 system
/srv           0 system
/var           0 system
/var/lib       0 private
/run           0 system
/proc          0 system
/sys           0 system
/dev           0 system
/root          0 private
/home          0 private
/run/user      0 private
/media         3 data
/mnt           3 data
/tmp           8 data
/var/tmp       8 data
/dev/shm       8 data
/dev/tty       8 data
/dev/pts       8 data
/dev/ptmx      8 data
/dev/null      9 data
/dev/zero      9 data
/dev/full      9 data
/dev/random    9 data
/dev/urandom   9 data
~/Downloads    9 data
";

pub fn system_file() -> PathBuf {
    PathBuf::from("/etc/lps/levels.conf")
}
pub fn user_file(home: &Path) -> PathBuf {
    home.join(".config/lps/levels.conf")
}

/// Expands `~`, removes `.` and `..`, and refuses relative paths.
pub fn normalize(text: &str, home: Option<&Path>) -> Result<PathBuf> {
    let expanded = if text == "~" || text.starts_with("~/") {
        let home = home.context("'~' needs a home folder, and none is known")?;
        home.join(text.trim_start_matches('~').trim_start_matches('/'))
    } else {
        PathBuf::from(text)
    };
    if !expanded.is_absolute() {
        bail!("'{text}' must start with / or ~/");
    }
    let mut out = PathBuf::from("/");
    for part in expanded.components() {
        match part {
            Component::Normal(name) => out.push(name),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Splits a line into words, keeping "double quoted" paths with spaces together.
fn words(line: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c == '#' {
            break;
        } else if c == '"' {
            chars.next();
            let mut word = String::new();
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some(c) => word.push(c),
                    None => bail!("a quote is not closed"),
                }
            }
            out.push(word);
        } else {
            let mut word = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() || c == '#' {
                    break;
                }
                word.push(c);
                chars.next();
            }
            out.push(word);
        }
    }
    Ok(out)
}

/// Parses `<path> <level or zone> [system|private|data]`.
pub fn parse_line(line: &str, home: Option<&Path>) -> Result<Option<(PathBuf, Level, Kind)>> {
    let words = words(line)?;
    match words.as_slice() {
        [] => Ok(None),
        [path, level] => Ok(Some((
            normalize(path, home)?,
            Level::parse(level)?,
            Kind::Data,
        ))),
        [path, level, kind] => Ok(Some((
            normalize(path, home)?,
            Level::parse(level)?,
            Kind::parse(kind)?,
        ))),
        _ => bail!("expected: <path> <level> [system|private|data]"),
    }
}

pub fn format_line(path: &Path, level: Level, kind: Kind) -> String {
    let text = path.to_string_lossy();
    let path = if text.contains(char::is_whitespace) {
        format!("\"{text}\"")
    } else {
        text.into_owned()
    };
    format!("{path:<30} {:<2} {}", level.number(), kind.name())
}

#[derive(Debug, Clone, Default)]
pub struct Rules {
    pub rules: Vec<Rule>,
    pub home: Option<PathBuf>,
    /// Lines that were skipped, in plain words.
    pub warnings: Vec<String>,
}

impl Rules {
    pub fn built_in(home: Option<&Path>) -> Self {
        let mut rules = Rules {
            home: home.map(Path::to_path_buf),
            ..Default::default()
        };
        for line in DEFAULTS.lines() {
            match parse_line(line, home) {
                Ok(Some((path, level, kind))) => rules.insert(Rule {
                    path,
                    level,
                    kind,
                    origin: Origin::BuiltIn,
                }),
                Ok(None) => {}
                // Only `~` lines fail, when there is no home folder.
                Err(_) => {}
            }
        }
        rules
    }

    /// Built-in rules, then the system file, then the user's own file.
    pub fn load(home: Option<&Path>, system: &Path, user: Option<&Path>) -> Result<Self> {
        let mut rules = Rules::built_in(home);
        rules.read_file(system, None)?;
        if let (Some(user), Some(home)) = (user, home) {
            rules.read_file(user, Some(home))?;
        }
        Ok(rules)
    }

    /// Loads the standard files for the current user.
    pub fn load_default() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|h| h.is_absolute());
        let user = home.as_deref().map(user_file);
        Rules::load(home.as_deref(), &system_file(), user.as_deref())
    }

    /// Reads a rules file if it exists. With `limit_to`, only paths inside it count.
    pub fn read_file(&mut self, file: &Path, limit_to: Option<&Path>) -> Result<()> {
        let text = match std::fs::read_to_string(file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| format!("could not read {}", file.display())),
        };
        let home = self.home.clone();
        for (index, line) in text.lines().enumerate() {
            let number = index + 1;
            match parse_line(line, home.as_deref()) {
                Ok(None) => {}
                Ok(Some((path, level, kind))) => {
                    if let Some(limit) = limit_to {
                        if !path.starts_with(limit) {
                            self.warnings.push(format!(
                                "{} line {number}: skipped, because your own rules may only cover paths inside {}",
                                file.display(),
                                limit.display()
                            ));
                            continue;
                        }
                    }
                    self.insert(Rule {
                        path,
                        level,
                        kind,
                        origin: Origin::File {
                            file: file.to_path_buf(),
                            line: number,
                        },
                    });
                }
                Err(e) => self
                    .warnings
                    .push(format!("{} line {number}: skipped, {e}", file.display())),
            }
        }
        Ok(())
    }

    /// A later rule for the same path replaces the earlier one.
    pub fn insert(&mut self, rule: Rule) {
        self.rules.retain(|r| r.path != rule.path);
        self.rules.push(rule);
    }

    /// The rule that decides a path: the one for the path itself or its nearest parent.
    pub fn rule_for(&self, path: &Path) -> &Rule {
        self.rules
            .iter()
            .filter(|r| path.starts_with(&r.path))
            .max_by_key(|r| r.path.components().count())
            .expect("the built-in rules always cover /")
    }

    /// Rules strictly inside `path`.
    pub fn inside<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = &'a Rule> + 'a {
        self.rules
            .iter()
            .filter(move |r| r.path != path && r.path.starts_with(path))
    }

    pub fn sorted(&self) -> Vec<&Rule> {
        let mut rules: Vec<&Rule> = self.rules.iter().collect();
        rules.sort_by(|a, b| a.path.cmp(&b.path));
        rules
    }
}

/// Rewrites a rules file: replaces or removes the line for `path`, keeping comments.
pub fn update_file(
    file: &Path,
    path: &Path,
    new: Option<(Level, Kind)>,
    home: Option<&Path>,
) -> Result<bool> {
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("could not read {}", file.display())),
    };
    let mut found = false;
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Ok(Some((existing, _, _))) = parse_line(line, home) {
            if existing == path {
                found = true;
                continue;
            }
        }
        lines.push(line.to_owned());
    }
    if lines.is_empty() {
        lines.push(
            "# Local Prevention System levels: <path> <level 0-9 or zone> [system|private|data]"
                .into(),
        );
    }
    if let Some((level, kind)) = new {
        lines.push(format_line(path, level, kind));
    }
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    let mut out = lines.join("\n");
    out.push('\n');
    let temporary = file.with_extension("conf.new");
    std::fs::write(&temporary, out)
        .with_context(|| format!("could not write {}", temporary.display()))?;
    std::fs::rename(&temporary, file)
        .with_context(|| format!("could not replace {}", file.display()))?;
    Ok(found)
}
