//! Renders the core's results as the CLI's output (plan 14.3).

use std::fmt::Arguments;
use std::io::{self, Write};
use std::process::ExitCode;

use git_amaga_core::partition::DEFAULT;
use git_amaga_core::{
    Diffs, Error, GpgKey, Imported, KeyAdded, KeyReport, Level, Outcome, PartitionList, PublicKey,
    Rotation, StatusReport, UserList, Warning,
};

// `println!` panics when the reader has gone away (`git amaga status | head`); the command has
// already done its work, so its exit code must not change.
macro_rules! out {
    ($($arg:tt)*) => {
        print_line(format_args!($($arg)*))
    };
}

fn print_line(line: Arguments) -> Result<(), Error> {
    match writeln!(io::stdout(), "{line}") {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
    }
}

pub(crate) fn print_keygen(public: &str) -> Result<(), Error> {
    out!("{public}")?;
    print_join_line(public);
    Ok(())
}

pub(crate) fn print_script(script: &str) -> Result<(), Error> {
    out!("{}", script.trim_end())
}

fn print_warnings(warnings: &[Warning]) {
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
}

pub(crate) fn print_outcome(verb: &str, outcome: Outcome) -> Result<(), Error> {
    print_warnings(&outcome.warnings);
    for path in &outcome.changed {
        out!("{verb} {path}")?;
    }
    Ok(())
}

pub(crate) fn print_diffs(diffs: &Diffs) -> Result<(), Error> {
    print_warnings(&diffs.warnings);
    for secret in &diffs.changed {
        match &secret.unified {
            Some(diff) => out!("{}", diff.trim_end_matches('\n'))?,
            None => out!("{}: binary contents differ", secret.path)?,
        }
    }
    Ok(())
}

pub(crate) fn print_imported(imported: Imported) -> Result<(), Error> {
    print_warnings(&imported.warnings);
    for (name, key) in &imported.members {
        out!("{name}: GPG key {} \"{}\"", key.fpr, key.uid)?;
    }
    for path in &imported.changed {
        out!("imported {path}")?;
    }
    Ok(())
}

pub(crate) fn print_initialized(name: &str, gpg: Option<GpgKey>) -> Result<(), Error> {
    print_gpg_key(name, gpg)?;
    out!("initialized with member {name}")
}

pub(crate) fn print_user_added(
    name: &str,
    partitions: &[String],
    gpg: Option<GpgKey>,
) -> Result<(), Error> {
    print_gpg_key(name, gpg)?;
    match partitions {
        [] => out!("added {name} to {DEFAULT}"),
        partitions => out!("added {name} to {}", partitions.join(", ")),
    }
}

pub(crate) fn print_key_added(name: &str, added: KeyAdded) -> Result<(), Error> {
    print_warnings(&added.warnings);
    print_gpg_key(name, added.gpg)?;
    match added.partitions.as_slice() {
        [] => out!("added a key for {name}"),
        partitions => out!("added a key for {name} to {}", partitions.join(", ")),
    }
}

pub(crate) fn print_partition_created(name: &str, members: &[String]) -> Result<(), Error> {
    out!("created partition {name}: {}", members.join(", "))
}

pub(crate) fn print_partition_members_added(name: &str, members: &[String]) -> Result<(), Error> {
    out!("added {} to partition {name}", members.join(", "))
}

fn print_gpg_key(name: &str, key: Option<GpgKey>) -> Result<(), Error> {
    if let Some(key) = key {
        out!("{name}: GPG key {} \"{}\"", key.fpr, key.uid)?;
    }
    Ok(())
}

fn describe_key(key: &PublicKey) -> String {
    match key {
        PublicKey::Age(key) => format!("age {key}"),
        PublicKey::Gpg { fpr, uid } => format!("gpg {fpr} \"{uid}\""),
    }
}

pub(crate) fn print_users(list: &UserList) -> Result<(), Error> {
    print_warnings(&list.warnings);
    for user in &list.users {
        let you = if user.you { " (you)" } else { "" };
        let partitions = match user.partitions.as_slice() {
            [] => "no partition".to_string(),
            partitions => partitions.join(", "),
        };
        out!("{}{you}: {partitions}", user.name)?;
        for key in &user.keys {
            out!("  {}", describe_key(key))?;
        }
    }
    Ok(())
}

pub(crate) fn print_keys(report: &KeyReport) -> Result<(), Error> {
    print_warnings(&report.warnings);
    out!("on this computer:")?;
    if report.local.is_empty() {
        out!("  none; `git-amaga keygen` creates one")?;
    }
    for own in &report.local {
        let mut line = describe_key(&own.key);
        if let Some(path) = &own.path {
            line.push_str(&format!(" ({path})"));
        }
        if own.unusable {
            line.push_str(" (revoked, expired or disabled)");
        }
        match (&own.user, &report.enrolled) {
            (Some(user), _) => out!("  {line}: {user} (you)")?,
            (None, Some(_)) => out!("  {line}: not in this repository")?,
            (None, None) => out!("  {line}")?,
        }
    }
    let Some(enrolled) = &report.enrolled else {
        return out!("no git-amaga repository here");
    };
    out!("in this repository:")?;
    for key in enrolled {
        let here = if key.local { ": on this computer" } else { "" };
        out!("  {} {}{here}", key.user, describe_key(&key.key))?;
    }
    if !enrolled.iter().any(|key| key.local) {
        print_join_hint(report);
    }
    Ok(())
}

// What someone who is not a member yet sends to one.
fn print_join_hint(report: &KeyReport) {
    let mut gpg = None;
    for own in report.local.iter().filter(|own| !own.unusable) {
        match &own.key {
            PublicKey::Age(key) => return print_join_line(key),
            PublicKey::Gpg { fpr, .. } => gpg = gpg.or(Some(fpr)),
        }
    }
    if let Some(fpr) = gpg {
        eprintln!(
            "to join this repository, send a member the output of: gpg --armor --export --export-options export-minimal {fpr}"
        );
    }
}

fn print_join_line(key: &str) {
    eprintln!("to join a repository, send this to a member: git-amaga user add <name> {key}");
    eprintln!("if you are already a member: git-amaga user add-key <name> {key}");
}

pub(crate) fn print_partitions(list: &PartitionList) -> Result<(), Error> {
    print_warnings(&list.warnings);
    for partition in &list.partitions {
        out!("{}: {}", partition.name, partition.members.join(", "))?;
        for path in &partition.secrets {
            out!("  {path}")?;
        }
    }
    Ok(())
}

pub(crate) fn print_rotation(rotation: &Rotation) -> Result<(), Error> {
    print_warnings(&rotation.warnings);
    for item in &rotation.written {
        if item.exposed_to.is_empty() {
            out!("re-encrypted {}", item.path)?;
        } else {
            out!(
                "re-encrypted {} (NEEDS ROTATION: exposed to {})",
                item.path,
                item.exposed_to.join(", ")
            )?;
        }
    }
    Ok(())
}

// Exits 1 when any secret is at `Level::Error`.
pub(crate) fn print_status(report: &StatusReport) -> Result<ExitCode, Error> {
    print_warnings(&report.warnings);
    out!("members: {}", report.members)?;
    for (name, members) in &report.partitions {
        out!("partition {name}: {}", members.join(", "))?;
    }
    for secret in &report.secrets {
        let label = match secret.level {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Ok => "ok",
        };
        let partition = match secret.partition.as_str() {
            "" | DEFAULT => String::new(),
            p => format!(" ({p})"),
        };
        let path = &secret.path;
        out!("{label} {path}{partition}: {}", secret.messages.join("; "))?;
    }
    match report.error_count() {
        0 => Ok(ExitCode::SUCCESS),
        n => {
            eprintln!("error: status found problems with {n} secret(s)");
            Ok(ExitCode::FAILURE)
        }
    }
}
