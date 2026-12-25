use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::audit::Event;
use crate::context::{Context, write_epoch};
use crate::epoch::Epoch;
use crate::files::{ensure_ignored, read_plaintext, read_repo_file, write_repo_file};
use crate::keyring::{GpgKey, ResolvedKeys};
use crate::outcome::{Outcome, Warning};
use crate::selection::secret_paths_for;
use crate::{Error, audit, git, identity, keyring, mode, partition, paths, secret, users};

const GITATTRIBUTES_LINES: [&str; 4] = [
    "*.amaga binary",
    ".amaga/epochs/* binary",
    ".amaga/audit.jsonl merge=union",
    ".gitignore merge=union",
];

// Tells someone who finds `.amaga/` what it is and how to join.
const README: &str = include_str!("amaga_readme.md");

/// `git-amaga keygen [PATH]` (plan 7).
pub fn cmd_keygen(dir: &Path, path: Option<&Path>) -> Result<age::x25519::Recipient, Error> {
    let (_path, public) = identity::keygen(dir, path)?;
    Ok(public)
}

/// `git-amaga init <name> [KEY…]` (plan 7): returns the member's GPG key, if any.
pub fn cmd_init(dir: &Path, name: &str, keys: &[String]) -> Result<Option<GpgKey>, Error> {
    if !users::valid_name(name) {
        return Err(Error::InvalidMemberName(name.to_string()));
    }

    let root = git::toplevel(dir)?;
    let amaga_dir = root.join(".amaga");
    if amaga_dir.exists() {
        return Err(Error::AlreadyInitialized);
    }

    let resolved = if keys.is_empty() {
        let identity_path = identity::configured_identity_path(dir)?.ok_or(Error::NoIdentity)?;
        let identities = identity::load_identity_file(&identity_path)?;
        if identities.is_empty() {
            return Err(Error::NoIdentity);
        }
        ResolvedKeys {
            age_keys: identities.iter().map(|i| i.to_public()).collect(),
            gpg: None,
        }
    } else {
        keyring::resolve(dir, keys)?
    };

    // Idempotent steps first: a failure here must not leave a half-initialized `.amaga/` that a
    // retry would refuse with AlreadyInitialized.
    paths::ensure_lines_present(&root.join(".gitattributes"), &GITATTRIBUTES_LINES)?;
    paths::ensure_gitignore_line(&root.join(".gitignore"), "*.amaga-tmp")?;

    let users_dir = amaga_dir.join("users");
    fs::create_dir_all(&users_dir).map_err(|source| Error::IoPath {
        path: users_dir.display().to_string(),
        source,
    })?;
    users::write_keys(&users_dir, name, &resolved)?;
    write_repo_file(&root, ".amaga/README.md", README.as_bytes(), None)?;

    let members = users::Members::from([(name.to_string(), users::member_from_keys(&resolved))]);
    let first_epoch = Epoch::generate(users::recipients(&members));
    write_epoch(&root, &members, &first_epoch)?;
    let listed = BTreeSet::from([name.to_string()]);
    partition::write_members(&root, partition::DEFAULT, &listed)?;
    partition::write_pointer(&root, partition::DEFAULT, &first_epoch.id())?;

    let gpg_info = resolved
        .gpg
        .as_ref()
        .map(|k| (k.fpr.as_str(), k.uid.as_str()));
    audit::append(
        &amaga_dir.join("audit.jsonl"),
        name,
        &Event {
            event: "init",
            gpg_fpr: gpg_info.map(|(fpr, _)| fpr),
            gpg_uid: gpg_info.map(|(_, uid)| uid),
            ..Default::default()
        },
    )?;

    Ok(resolved.gpg)
}

/// `git-amaga add [--force] [--partition <p>] <path>…` (plan 7): `partition`, else the
/// `amaga-partition` attribute of each path, else `default`.
pub fn cmd_add(
    dir: &Path,
    force: bool,
    partition: Option<&str>,
    args: &[String],
) -> Result<Outcome, Error> {
    let mut ctx = Context::load(dir)?;
    let mut outcome = Outcome::default();

    // Every path and partition is checked before anything is written (plan 5.7, 7).
    let mut seen = BTreeSet::new();
    let mut chosen = Vec::new();
    for arg in args {
        let sp = paths::resolve_arg(&ctx.prefix, arg)?;
        if !seen.insert(sp.ciphertext.clone()) {
            continue;
        }
        let partition = match partition {
            Some(p) => p.to_string(),
            None => partition::attribute(&ctx.root, &sp.plaintext)?
                .unwrap_or_else(|| partition::DEFAULT.to_string()),
        };
        ctx.require_member(&partition)?;
        ctx.require_up_to_date(&partition)?;
        let meta =
            fs::symlink_metadata(ctx.root.join(&sp.plaintext)).map_err(|source| Error::IoPath {
                path: sp.plaintext.clone(),
                source,
            })?;
        if !meta.is_file() {
            return Err(Error::NotARegularFile(sp.plaintext));
        }
        if git::is_tracked(&ctx.root, &sp.plaintext)? {
            return Err(Error::PlaintextTracked(sp.plaintext));
        }
        if ctx.root.join(&sp.ciphertext).exists() {
            return Err(Error::CiphertextExists(sp.ciphertext));
        }
        if git::path_in_history(&ctx.root, &sp.plaintext)? {
            outcome
                .warnings
                .push(Warning::PlaintextInHistory(sp.plaintext.clone()));
        }
        if git::path_in_history(&ctx.root, &sp.ciphertext)? {
            if !force {
                return Err(Error::CiphertextInHistory(sp.ciphertext));
            }
            outcome
                .warnings
                .push(Warning::ExposureHistoryDropped(sp.ciphertext.clone()));
        }
        chosen.push((sp, partition));
    }

    for (sp, partition) in chosen {
        ensure_ignored(&ctx.root, &sp.plaintext)?;
        let body = read_repo_file(&ctx.root, &sp.plaintext)?;
        let header = secret::next_header(None, false, &ctx.current_epoch(&partition)?.members);
        let ciphertext = ctx.encrypt(&partition, &header, &body)?;
        write_repo_file(&ctx.root, &sp.ciphertext, &ciphertext, None)?;
        ctx.set_base(&sp.plaintext, &body)?;
        ctx.audit("secret.added", &sp.plaintext)?;
        outcome.changed.push(sp.ciphertext);
    }
    Ok(outcome)
}

/// `git-amaga seal [--force] [<path>…]` (plan 7).
pub fn cmd_seal(dir: &Path, force: bool, args: &[String]) -> Result<Outcome, Error> {
    let mut ctx = Context::load(dir)?;
    let mut outcome = Outcome::default();

    let selected = secret_paths_for(&ctx, args, true, &mut outcome.warnings)?;
    ctx.require_secrets_up_to_date(&selected)?;
    // Every state is checked before anything is written, so one refusal changes nothing.
    let mut chosen = Vec::new();
    for sp in selected {
        let ciphertext = read_repo_file(&ctx.root, &sp.ciphertext)?;
        let old = ctx.decrypt(&sp.ciphertext, &ciphertext)?;
        let local = read_plaintext(&ctx.root, &sp.plaintext)?;
        let base = ctx.base.get(&sp.plaintext).copied();
        let state = secret::plaintext_state(local.as_deref(), &old.body, base);
        if matches!(
            state,
            secret::PlaintextState::Outdated | secret::PlaintextState::Conflict
        ) {
            if !force {
                return Err(Error::SealRefused(sp.plaintext, state));
            }
            if !old.header.exposed_to.is_empty() {
                outcome.warnings.push(Warning::ExposureCleared {
                    plaintext: sp.plaintext.clone(),
                    members: old.header.exposed_to.len(),
                });
            }
        }
        chosen.push((sp, old, local, state));
    }

    for (sp, old, local, state) in chosen {
        ensure_ignored(&ctx.root, &sp.plaintext)?;
        let Some(local) = local else {
            continue;
        };
        if state == secret::PlaintextState::InSync {
            ctx.set_base(&sp.plaintext, &old.body)?;
            continue;
        }

        let new_header = secret::next_header(
            Some((&old.header, &old.epoch.members)),
            true,
            &ctx.current_epoch(&old.partition)?.members,
        );
        let new_ciphertext = ctx.encrypt(&old.partition, &new_header, &local)?;
        write_repo_file(&ctx.root, &sp.ciphertext, &new_ciphertext, None)?;
        ctx.set_base(&sp.plaintext, &local)?;
        ctx.audit("secret.updated", &sp.plaintext)?;
        outcome.changed.push(sp.ciphertext);
    }
    Ok(outcome)
}

/// `git-amaga open [--force] [<path>…]` (plan 7).
pub fn cmd_open(dir: &Path, force: bool, args: &[String]) -> Result<Outcome, Error> {
    let mut ctx = Context::load(dir)?;
    let mut outcome = Outcome::default();

    let secrets = secret_paths_for(&ctx, args, false, &mut outcome.warnings)?;
    // Every attribute is checked before anything is written (ADR-0019).
    let plaintexts: Vec<&str> = secrets.iter().map(|sp| sp.plaintext.as_str()).collect();
    let attributes = mode::attributes(&ctx.root, &plaintexts)?;
    // So is every state: one refusal opens nothing.
    let mut chosen = Vec::new();
    for (sp, attribute) in secrets.into_iter().zip(attributes) {
        let ciphertext = read_repo_file(&ctx.root, &sp.ciphertext)?;
        let body = ctx.decrypt(&sp.ciphertext, &ciphertext)?.body;
        if git::is_tracked(&ctx.root, &sp.plaintext)? {
            return Err(Error::PlaintextTracked(sp.plaintext));
        }
        let local = read_plaintext(&ctx.root, &sp.plaintext)?;
        let base = ctx.base.get(&sp.plaintext).copied();
        let state = secret::plaintext_state(local.as_deref(), &body, base);
        if !force
            && matches!(
                state,
                secret::PlaintextState::Modified | secret::PlaintextState::Conflict
            )
        {
            return Err(Error::OpenRefused(sp.plaintext, state));
        }
        chosen.push((sp, attribute, body, state));
    }

    for (sp, attribute, body, state) in chosen {
        ensure_ignored(&ctx.root, &sp.plaintext)?;
        if state == secret::PlaintextState::InSync {
            ctx.set_base(&sp.plaintext, &body)?;
            continue;
        }

        let file_mode = mode::choose(attribute, mode::existing(&ctx.root, &sp.plaintext)?);
        write_repo_file(&ctx.root, &sp.plaintext, &body, Some(file_mode))?;
        ctx.set_base(&sp.plaintext, &body)?;
        outcome.changed.push(sp.plaintext);
    }
    Ok(outcome)
}

/// `git-amaga close [<path>…]` (plan 7).
pub fn cmd_close(dir: &Path, args: &[String]) -> Result<Outcome, Error> {
    let mut ctx = Context::load(dir)?;
    let mut outcome = Outcome::default();

    // Every state is checked before anything is deleted, so one refusal closes nothing.
    let mut chosen = Vec::new();
    for sp in secret_paths_for(&ctx, args, true, &mut outcome.warnings)? {
        let Some(local) = read_plaintext(&ctx.root, &sp.plaintext)? else {
            continue;
        };
        let ciphertext = read_repo_file(&ctx.root, &sp.ciphertext)?;
        let body = ctx.decrypt(&sp.ciphertext, &ciphertext)?.body;
        let base = ctx.base.get(&sp.plaintext).copied();
        let state = secret::plaintext_state(Some(&local), &body, base);
        if state != secret::PlaintextState::InSync {
            return Err(Error::CloseRefused(sp.plaintext, state));
        }
        chosen.push(sp);
    }

    for sp in chosen {
        fs::remove_file(ctx.root.join(&sp.plaintext)).map_err(|source| Error::IoPath {
            path: sp.plaintext.clone(),
            source,
        })?;
        ctx.drop_base(&sp.plaintext)?;
        outcome.changed.push(sp.plaintext);
    }
    Ok(outcome)
}
