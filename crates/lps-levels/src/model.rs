//! Levels, zones and file kinds. Lower numbers are more trusted.
use anyhow::{bail, Result};
use std::fmt;

/// A trust level from 0 (most protected) to 9 (untrusted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct Level(u8);

impl Level {
    pub const CORE: Level = Level(0);
    pub const UNTRUSTED: Level = Level(9);
    pub const ALL: [Level; 10] = [
        Level(0),
        Level(1),
        Level(2),
        Level(3),
        Level(4),
        Level(5),
        Level(6),
        Level(7),
        Level(8),
        Level(9),
    ];
    pub fn new(value: u8) -> Result<Self> {
        if value > 9 {
            bail!("levels go from 0 to 9, and {value} is outside that range");
        }
        Ok(Level(value))
    }
    pub fn number(self) -> u8 {
        self.0
    }
    pub fn zone(self) -> Zone {
        Zone::ALL[self.0 as usize]
    }
    /// Accepts "7", "level 7", "public" or "zone public".
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim().to_ascii_lowercase();
        let text = text
            .strip_prefix("level")
            .or_else(|| text.strip_prefix("zone"))
            .unwrap_or(&text)
            .trim();
        if let Ok(number) = text.parse::<u8>() {
            return Level::new(number);
        }
        match Zone::ALL.iter().find(|z| z.name() == text) {
            Some(zone) => Ok(zone.level()),
            None => bail!(
                "'{text}' is not a level. Use a number from 0 to 9 or a zone name: {}",
                Zone::ALL.map(|z| z.name()).join(", ")
            ),
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.0, self.zone().name())
    }
}

/// Zones follow the firewalld zones, ordered from most to least trusted.
/// Level 0 has no firewalld twin: it is the protected core of the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Zone {
    Core,
    Trusted,
    Internal,
    Home,
    Work,
    Dmz,
    External,
    Public,
    Block,
    Drop,
}

/// What programs running in a zone may do on the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    /// No limits.
    Open,
    /// Any TCP connection and listening, but no raw or packet sockets.
    Normal,
    /// Outgoing TCP to any port; no listening.
    OutgoingOnly,
    /// Outgoing TCP to the listed ports only; no listening.
    Ports(&'static [u16]),
    /// No network sockets at all. Local Unix sockets still work.
    None,
}

impl Zone {
    pub const ALL: [Zone; 10] = [
        Zone::Core,
        Zone::Trusted,
        Zone::Internal,
        Zone::Home,
        Zone::Work,
        Zone::Dmz,
        Zone::External,
        Zone::Public,
        Zone::Block,
        Zone::Drop,
    ];
    pub fn level(self) -> Level {
        Level(Zone::ALL.iter().position(|z| *z == self).unwrap() as u8)
    }
    pub fn name(self) -> &'static str {
        match self {
            Zone::Core => "core",
            Zone::Trusted => "trusted",
            Zone::Internal => "internal",
            Zone::Home => "home",
            Zone::Work => "work",
            Zone::Dmz => "dmz",
            Zone::External => "external",
            Zone::Public => "public",
            Zone::Block => "block",
            Zone::Drop => "drop",
        }
    }
    /// The matching firewalld zone, if there is one.
    pub fn firewalld(self) -> Option<&'static str> {
        match self {
            Zone::Core => None,
            other => Some(other.name()),
        }
    }
    pub fn summary(self) -> &'static str {
        match self {
            Zone::Core => "System and home files. Only you and the system itself change them; confined programs never write here.",
            Zone::Trusted => "Programs and files you trust fully. No network limits.",
            Zone::Internal => "Your own tools on a private network. Any TCP connection; no raw sockets.",
            Zone::Home => "Everyday programs at home. Any TCP connection; no raw sockets.",
            Zone::Work => "Work programs. They may connect out, but may not accept connections.",
            Zone::Dmz => "Services you expose with care. Outgoing web, mail, SSH and DNS ports only.",
            Zone::External => "Programs facing the internet. Outgoing web and DNS ports only.",
            Zone::Public => "Programs you do not know well, such as a browser on a public network. Outgoing HTTPS and DNS only.",
            Zone::Block => "Files and programs that must stay off the network. No network sockets.",
            Zone::Drop => "Untrusted files, such as downloads. No network, no signals or abstract sockets outside the sandbox.",
        }
    }
    pub fn network(self) -> Network {
        match self {
            Zone::Core | Zone::Trusted => Network::Open,
            Zone::Internal | Zone::Home => Network::Normal,
            Zone::Work => Network::OutgoingOnly,
            Zone::Dmz => Network::Ports(&[22, 25, 53, 80, 443, 465, 587, 853, 993]),
            Zone::External => Network::Ports(&[53, 80, 443, 853]),
            Zone::Public => Network::Ports(&[53, 443, 853]),
            Zone::Block | Zone::Drop => Network::None,
        }
    }
    pub fn network_text(self) -> String {
        match self.network() {
            Network::Open => "no network limits".into(),
            Network::Normal => "any TCP connection in or out, no raw or packet sockets".into(),
            Network::OutgoingOnly => "outgoing TCP to any port, no listening".into(),
            Network::Ports(ports) => format!(
                "outgoing TCP to ports {} only, no listening",
                ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Network::None => "no network at all".into(),
        }
    }
}

/// What a path holds. It decides who may read or change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Operating system files: readable and runnable, never writable by confined programs.
    System,
    /// Personal files: readable only by programs at the same level or more trusted.
    Private,
    /// Ordinary files.
    Data,
}

impl Kind {
    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "system" => Ok(Kind::System),
            "private" => Ok(Kind::Private),
            "data" | "" => Ok(Kind::Data),
            other => bail!("'{other}' is not a kind. Use system, private or data"),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Kind::System => "system",
            Kind::Private => "private",
            Kind::Data => "data",
        }
    }
}

/// What a program tries to do with a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Read,
    Write,
    Run,
}

impl Action {
    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "read" | "open" | "list" => Ok(Action::Read),
            "write" | "change" | "create" | "delete" => Ok(Action::Write),
            "run" | "execute" | "exec" => Ok(Action::Run),
            other => bail!("'{other}' is not an action. Use read, write or run"),
        }
    }
    pub fn verb(self) -> &'static str {
        match self {
            Action::Read => "read",
            Action::Write => "change",
            Action::Run => "run",
        }
    }
}
