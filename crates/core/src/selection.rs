//! Which managed secrets a command acts on (plan 7).

use std::collections::BTreeSet;
use std::path::Path;

use crate::context::Context;
use crate::files::read_repo_file;
use crate::outcome::Warning;
use crate::{Error, git, paths, secret};

// An explicit arg is a secret, which must have a `.amaga`, or a folder: every secret in it, chosen
// like no args. A secret named twice counts once. No args: every existing managed secret in a
// partition that lists the actor, skipping invalid listed paths with a `Skipped` warning.
pub(crate) fn secret_paths_for(
    ctx: &Context,
    args: &[String],
    existing_plaintext_only: bool,
    warnings: &mut Vec<Warning>,
) -> Result<Vec<paths::SecretPath>, Error> {
    if args.is_empty() {
        return secrets_in(ctx, "", existing_plaintext_only, warnings);
    }
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    for arg in args {
        let named = match folder(ctx, arg)? {
            Some(folder) => secrets_in(ctx, &folder, existing_plaintext_only, warnings)?,
            None => {
                let sp = paths::resolve_arg(&ctx.prefix, arg)?;
                if !ctx.root.join(&sp.ciphertext).exists() {
                    return Err(Error::NotManagedSecret(sp.plaintext));
                }
                vec![sp]
            }
        };
        found.extend(
            named
                .into_iter()
                .filter(|sp| seen.insert(sp.ciphertext.clone())),
        );
    }
    Ok(found)
}

// The folder `arg` names, as a prefix ending in `/` (empty for the root), if it is one.
fn folder(ctx: &Context, arg: &str) -> Result<Option<String>, Error> {
    let path = paths::repo_relative(&ctx.prefix, arg)?;
    if path.is_empty() {
        return Ok(Some(path));
    }
    if !ctx.root.join(&path).is_dir() {
        return Ok(None);
    }
    let folder = format!("{path}/");
    let has_secrets = git::managed_secrets(&ctx.root)?.iter().any(|entry| {
        entry
            .as_ref()
            .unwrap_or_else(|lossy| lossy)
            .starts_with(&folder)
    });
    match has_secrets {
        true => Ok(Some(folder)),
        false => Err(Error::NoSecretsInFolder(path)),
    }
}

// The secrets under `folder` in the partitions that list the actor.
fn secrets_in(
    ctx: &Context,
    folder: &str,
    existing_plaintext_only: bool,
    warnings: &mut Vec<Warning>,
) -> Result<Vec<paths::SecretPath>, Error> {
    let mut found = all_secret_paths(&ctx.root, folder, existing_plaintext_only, warnings)?;
    found.retain(|sp| !in_other_partition(ctx, sp));
    Ok(found)
}

// Every existing managed secret under `folder` (empty: the repository), whichever partition it is
// in (`status` lists them all).
pub(crate) fn all_secret_paths(
    root: &Path,
    folder: &str,
    existing_plaintext_only: bool,
    warnings: &mut Vec<Warning>,
) -> Result<Vec<paths::SecretPath>, Error> {
    let mut found = Vec::new();
    for entry in git::managed_secrets(root)? {
        let ciphertext = match entry {
            Ok(path) => path,
            Err(path) if !path.starts_with(folder) => continue,
            Err(path) => {
                let error = Error::PathNotUtf8(path.clone());
                warnings.push(Warning::Skipped { path, error });
                continue;
            }
        };
        if !ciphertext.starts_with(folder) || !root.join(&ciphertext).exists() {
            continue;
        }
        match paths::resolve_arg("", &ciphertext) {
            Ok(sp) if !existing_plaintext_only || root.join(&sp.plaintext).exists() => {
                found.push(sp)
            }
            Ok(_) => {}
            Err(error) => warnings.push(Warning::Skipped {
                path: ciphertext,
                error,
            }),
        }
    }
    Ok(found)
}

// A secret whose label names an existing partition that does not list the actor. An unreadable
// or unknown label is not left out, so the command reports it.
fn in_other_partition(ctx: &Context, sp: &paths::SecretPath) -> bool {
    read_repo_file(&ctx.root, &sp.ciphertext)
        .and_then(|bytes| secret::label_of(&sp.ciphertext, &bytes))
        .and_then(|label| ctx.in_partition(&label))
        .is_ok_and(|member| !member)
}
