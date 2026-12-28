//! Labels for paths and the decisions taken on them, with plain-language reasons.
use crate::{
    model::{Action, Kind, Level},
    rules::{Origin, Rule, Rules},
};
use std::path::{Path, PathBuf};

/// Extended attribute that lowers a single file's trust: `user.lps.level`.
pub const MARK_ATTRIBUTE: &str = "user.lps.level";
/// Browsers and download tools set this attribute on files they fetch.
pub const ORIGIN_ATTRIBUTE: &str = "user.xdg.origin.url";

#[derive(Debug, Clone, serde::Serialize)]
pub struct Label {
    pub path: PathBuf,
    pub level: Level,
    pub kind: Kind,
    pub rule: Rule,
    /// Level from the file's own mark, when it has one.
    pub mark: Option<Level>,
    /// True when the file carries a download origin.
    pub downloaded: bool,
}

impl Label {
    /// Combines the rule with a file's marks. Marks can only lower trust.
    pub fn new(path: &Path, rules: &Rules, mark: Option<Level>, downloaded: bool) -> Label {
        let rule = rules.rule_for(path).clone();
        let mut level = rule.level;
        if let Some(mark) = mark {
            level = level.max(mark);
        }
        if downloaded {
            level = Level::UNTRUSTED;
        }
        Label {
            path: path.to_path_buf(),
            level,
            kind: rule.kind,
            rule,
            mark,
            downloaded,
        }
    }

    /// One or two sentences on why the path has this level.
    pub fn because(&self) -> String {
        let source = match &self.rule.origin {
            Origin::BuiltIn => "a built-in rule".to_owned(),
            Origin::File { file, line } => format!("{} line {line}", file.display()),
        };
        let mut text = if self.rule.path == self.path {
            format!("It is listed at level {} by {source}.", self.rule.level)
        } else {
            format!(
                "It is inside {}, which is level {} by {source}.",
                self.rule.path.display(),
                self.rule.level
            )
        };
        if self.downloaded {
            text.push_str(
                " It was downloaded from the internet, so it is treated as level 9 (drop).",
            );
        } else if let Some(mark) = self.mark {
            if mark > self.rule.level {
                text.push_str(&format!(" The file itself is marked level {mark}."));
            } else {
                text.push_str(&format!(
                    " The file is marked level {mark}, but a mark can only lower trust, so the rule wins."
                ));
            }
        }
        text
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Verdict {
    pub allowed: bool,
    pub reason: String,
}

fn verdict(allowed: bool, reason: String) -> Verdict {
    Verdict { allowed, reason }
}

/// The whole policy. A program at `subject` tries `action` on a file labelled `object`.
///
/// - Read: private files only by programs at their level or more trusted.
/// - Change: only files at the program's level or less trusted, never system files.
/// - Run: only files at the program's level or more trusted, so an untrusted file
///   never runs with more rights than it has.
pub fn decide(subject: Level, action: Action, object: &Label) -> Verdict {
    let s = subject.number();
    let o = object.level.number();
    if s == 0 {
        return verdict(
            true,
            "Level 0 is not a sandbox: it is you and the system itself.".into(),
        );
    }
    let read = if object.kind == Kind::Private && s > o {
        verdict(
            false,
            format!(
                "Private files at level {o} can only be read by programs at level {o} or more trusted (a lower number)."
            ),
        )
    } else {
        verdict(
            true,
            format!(
                "Level {s} programs may read {} files at level {o}.",
                object.kind.name()
            ),
        )
    };
    match action {
        Action::Read => read,
        Action::Write if object.kind == Kind::System => verdict(
            false,
            "System files are never changed by confined programs.".into(),
        ),
        Action::Write if o < s => verdict(
            false,
            format!(
                "A level {s} program may only change files at level {s} to 9, and this file is more trusted."
            ),
        ),
        Action::Write => verdict(
            true,
            format!("Level {s} programs may change files at level {s} to 9."),
        ),
        Action::Run if !read.allowed => read,
        Action::Run if o > s => verdict(
            false,
            format!(
                "A level {s} program may only run files at level 0 to {s}, so a less trusted file cannot borrow its rights."
            ),
        ),
        Action::Run => verdict(
            true,
            format!("Level {s} programs may run files at level 0 to {s}."),
        ),
    }
}

/// The three answers for a label, used to build the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct Rights {
    pub read: bool,
    pub write: bool,
    pub run: bool,
}

impl Rights {
    pub fn for_label(subject: Level, label: &Label) -> Rights {
        Rights {
            read: decide(subject, Action::Read, label).allowed,
            write: decide(subject, Action::Write, label).allowed,
            run: decide(subject, Action::Run, label).allowed,
        }
    }
    pub fn contains(self, other: Rights) -> bool {
        (self.read || !other.read) && (self.write || !other.write) && (self.run || !other.run)
    }
    pub fn intersect(self, other: Rights) -> Rights {
        Rights {
            read: self.read && other.read,
            write: self.write && other.write,
            run: self.run && other.run,
        }
    }
    pub fn is_empty(self) -> bool {
        !(self.read || self.write || self.run)
    }
    pub fn describe(self) -> String {
        let mut parts = Vec::new();
        if self.read {
            parts.push("read");
        }
        if self.write {
            parts.push("change");
        }
        if self.run {
            parts.push("run");
        }
        if parts.is_empty() {
            "no access".into()
        } else {
            parts.join(", ")
        }
    }
}
