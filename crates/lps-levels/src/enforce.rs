//! Applies a level to the current process with Landlock and seccomp, then runs a program.
//! Restrictions can only be added, never removed, and they pass to every child.
use crate::{
    decide::Rights,
    model::{Level, Network},
    plan::{self, Plan},
    rules::Rules,
};
use anyhow::{bail, ensure, Context, Result};
use landlock::{
    Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope, ABI,
};
use libseccomp::{ScmpAction, ScmpArgCompare, ScmpCompareOp, ScmpFilterContext, ScmpSyscall};

/// What was put in place, in plain words.
#[derive(Debug, Default, serde::Serialize)]
pub struct Report {
    pub lines: Vec<String>,
    pub warnings: Vec<String>,
}

fn access(rights: Rights, directory: bool) -> BitFlags<AccessFs> {
    let abi = ABI::V5;
    let mut access = BitFlags::<AccessFs>::EMPTY;
    if rights.read {
        access |= AccessFs::ReadFile | AccessFs::ReadDir;
    }
    if rights.write {
        access |= AccessFs::from_write(abi) & !(AccessFs::MakeChar | AccessFs::MakeBlock);
        access |= AccessFs::Truncate | AccessFs::IoctlDev | AccessFs::Refer;
    }
    if rights.run {
        access |= AccessFs::Execute;
    }
    if !directory {
        access &= AccessFs::from_file(abi);
    }
    access
}

fn landlock(level: Level, plan: &Plan, report: &mut Report) -> Result<()> {
    let zone = level.zone();
    // Truncate (ABI 3, Linux 6.2) is required: without it a confined program
    // could empty a protected file without opening it.
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V3))
        .context("file levels need Landlock from Linux 6.2 or newer, and this kernel does not provide it")?
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(ABI::V5))?;
    match zone.network() {
        Network::Open | Network::Normal => {}
        Network::OutgoingOnly => {
            ruleset = ruleset
                .set_compatibility(CompatLevel::HardRequirement)
                .handle_access(AccessNet::BindTcp)
                .context("this zone's network limits need Landlock from Linux 6.7 or newer")?
        }
        Network::Ports(_) => {
            ruleset = ruleset
                .set_compatibility(CompatLevel::HardRequirement)
                .handle_access(AccessNet::from_all(ABI::V4))
                .context("this zone's network limits need Landlock from Linux 6.7 or newer")?
        }
        // seccomp below removes network sockets entirely; this is a second layer.
        Network::None => {
            ruleset = ruleset
                .set_compatibility(CompatLevel::BestEffort)
                .handle_access(AccessNet::from_all(ABI::V4))?
        }
    }
    if level.number() >= 5 {
        ruleset = ruleset
            .set_compatibility(CompatLevel::BestEffort)
            .scope(Scope::from_all(ABI::V6))?;
    }
    let mut created = ruleset
        .set_compatibility(CompatLevel::BestEffort)
        .create()?;
    let mut count = 0;
    for grant in &plan.grants {
        match PathFd::new(&grant.path) {
            Ok(fd) => {
                created = created
                    .add_rule(PathBeneath::new(fd, access(grant.rights, grant.directory)))?;
                count += 1;
            }
            Err(_) => report.warnings.push(format!(
                "{} could not be opened, so it stays closed.",
                grant.path.display()
            )),
        }
    }
    if let Network::Ports(ports) = zone.network() {
        for port in ports {
            created = created.add_rule(NetPort::new(*port, AccessNet::ConnectTcp))?;
        }
    }
    let status = created.restrict_self()?;
    ensure!(
        status.ruleset != RulesetStatus::NotEnforced,
        "Landlock did not enforce the file rules, so nothing was run"
    );
    ensure!(
        status.no_new_privs,
        "the program could still gain privileges, so nothing was run"
    );
    report.lines.push(format!(
        "File access is limited by {count} Landlock rules ({}).",
        if status.ruleset == RulesetStatus::FullyEnforced {
            "fully enforced"
        } else {
            "partly enforced: this kernel lacks some newer checks, such as device controls or scopes"
        }
    ));
    Ok(())
}

fn errno(code: i32) -> ScmpAction {
    ScmpAction::Errno(code)
}

fn seccomp(level: Level, report: &mut Report) -> Result<()> {
    let mut filter = ScmpFilterContext::new(ScmpAction::Allow)?;
    filter.set_ctl_nnp(true)?;
    let ioctl = ScmpSyscall::from_name("ioctl")?;
    // Typing into the terminal of whoever started the program is never allowed.
    // The request constants have different integer types on different C libraries.
    #[allow(clippy::unnecessary_cast)]
    for request in [libc::TIOCSTI as u64, libc::TIOCLINUX as u64] {
        filter.add_rule_conditional(
            errno(libc::EPERM),
            ioctl,
            &[ScmpArgCompare::new(
                1,
                ScmpCompareOp::MaskedEqual(0xffff_ffff),
                request,
            )],
        )?;
    }
    let socket = ScmpSyscall::from_name("socket")?;
    let socketpair = ScmpSyscall::from_name("socketpair")?;
    match level.zone().network() {
        Network::Open => {}
        Network::None => {
            for call in [socket, socketpair] {
                filter.add_rule_conditional(
                    errno(libc::EAFNOSUPPORT),
                    call,
                    &[ScmpArgCompare::new(
                        0,
                        ScmpCompareOp::NotEqual,
                        libc::AF_UNIX as u64,
                    )],
                )?;
            }
            report
                .lines
                .push("Network sockets are blocked; only local Unix sockets work.".into());
        }
        _ => {
            filter.add_rule_conditional(
                errno(libc::EPERM),
                socket,
                &[ScmpArgCompare::new(
                    1,
                    ScmpCompareOp::MaskedEqual(0xf),
                    libc::SOCK_RAW as u64,
                )],
            )?;
            filter.add_rule_conditional(
                errno(libc::EPERM),
                socket,
                &[ScmpArgCompare::new(
                    0,
                    ScmpCompareOp::Equal,
                    libc::AF_PACKET as u64,
                )],
            )?;
            report
                .lines
                .push("Raw and packet sockets are blocked.".into());
        }
    }
    if level.number() >= 5 {
        // New namespaces would open more of the kernel to an untrusted program.
        let flags = libc::CLONE_NEWUSER
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWNET
            | libc::CLONE_NEWPID
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWCGROUP;
        for name in ["unshare", "clone"] {
            let call = ScmpSyscall::from_name(name)?;
            for bit in (0..32).map(|b| 1i32 << b).filter(|b| flags & b != 0) {
                filter.add_rule_conditional(
                    errno(libc::EPERM),
                    call,
                    &[ScmpArgCompare::new(
                        0,
                        ScmpCompareOp::MaskedEqual(bit as u64),
                        bit as u64,
                    )],
                )?;
            }
        }
        // clone3 passes its flags in memory, which seccomp cannot read. The C
        // library falls back to clone when clone3 reports that it is missing.
        filter.add_rule(errno(libc::ENOSYS), ScmpSyscall::from_name("clone3")?)?;
        filter.add_rule(errno(libc::EPERM), ScmpSyscall::from_name("setns")?)?;
        report.lines.push("New namespaces are blocked.".into());
    }
    filter.load()?;
    Ok(())
}

/// Confines this process at `level`. Call it from a single thread, right before exec.
pub fn confine(level: Level, rules: &Rules) -> Result<Report> {
    if level == Level::CORE {
        bail!("level 0 is not a sandbox. Run the program directly, or pick a level from 1 to 9");
    }
    let plan = plan::filesystem(level, rules);
    let mut report = Report {
        warnings: plan.warnings.clone(),
        ..Default::default()
    };
    landlock(level, &plan, &mut report)?;
    seccomp(level, &mut report)?;
    report
        .lines
        .push(format!("Network: {}.", level.zone().network_text()));
    Ok(report)
}
