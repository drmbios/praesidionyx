#![forbid(unsafe_code)]
//! Local Prevention System file levels and zones.
//!
//! Every path has a level from 0 to 9. Level 0 holds system and home files and is
//! never changed by a confined program; level 9 holds untrusted files such as
//! downloads. A program runs at a level too, and that level is also a zone whose
//! network rules follow the firewalld zone of the same name.
pub mod decide;
#[cfg(target_os = "linux")]
pub mod enforce;
pub mod marks;
pub mod model;
pub mod plan;
pub mod rules;

pub use decide::{decide, Label, Rights, Verdict};
pub use model::{Action, Kind, Level, Network, Zone};
pub use rules::{Rule, Rules};
