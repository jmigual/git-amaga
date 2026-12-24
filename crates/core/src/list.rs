//! `user list` and `partition list` (plan 7, ADR-0020). They read only the committed files, so
//! they work for someone who is not a member and never decrypt.

use std::path::Path;

use crate::context::load_membership;
use crate::files::read_repo_file;
use crate::outcome::{PartitionInfo, PartitionList, PublicKey, User, UserList, Warning};
use crate::selection::all_secret_paths;
use crate::users::{Member, Members};
use crate::{Error, git, gpg, identity, partition, paths, secret};

/// `git-amaga user list` (plan 7): every member, their keys and partitions.
pub fn cmd_user_list(dir: &Path) -> Result<UserList, Error> {
    let (members, partitions) = load_membership(&git::toplevel(dir)?, None)?;
    let mut warnings = partition::unknown_members(&partitions, &members);
    let you = you(dir, &members, &mut warnings)?;
    let users = members
        .iter()
        .map(|(name, member)| User {
            name: name.clone(),
            you: you.as_ref() == Some(name),
            keys: public_keys(member),
            partitions: (partitions.iter())
                .filter(|(_, partition)| partition.members.contains(name))
                .map(|(p, _)| p.clone())
                .collect(),
        })
        .collect();
    Ok(UserList { users, warnings })
}

// The member whose key is on this computer. A gpg failure is a warning: the list is still right.
fn you(
    dir: &Path,
    members: &Members,
    warnings: &mut Vec<Warning>,
) -> Result<Option<String>, Error> {
    let identities = identity::load_configured(dir)?.map_or_else(Vec::new, |(_, ids)| ids);
    match identity::find_actor(members, &identities, gpg::held_fingerprints) {
        Ok((name, _)) => Ok(Some(name)),
        Err(Error::NotAMember(_)) => Ok(None),
        Err(e) => {
            warnings.push(Warning::GpgKeyringUnavailable(e));
            Ok(None)
        }
    }
}

fn public_keys(member: &Member) -> Vec<PublicKey> {
    let gpg = member.asc.as_ref().map(|asc| PublicKey::Gpg {
        fpr: asc.primary_fpr(),
        uid: asc.first_user_id(),
    });
    (member.age_keys.iter())
        .map(|key| PublicKey::Age(key.to_string()))
        .chain(gpg)
        .collect()
}

/// `git-amaga partition list` (plan 7): every partition, its members and its secrets. A label
/// needs no key to be read.
pub fn cmd_partition_list(dir: &Path) -> Result<PartitionList, Error> {
    let root = git::toplevel(dir)?;
    let (members, partitions) = load_membership(&root, None)?;
    let prefix = git::show_prefix(dir)?;
    let mut warnings = partition::unknown_members(&partitions, &members);
    let mut found: Vec<PartitionInfo> = partitions
        .iter()
        .map(|(name, partition)| PartitionInfo {
            name: name.clone(),
            members: partition.members.iter().cloned().collect(),
            secrets: Vec::new(),
        })
        .collect();
    for sp in all_secret_paths(&root, "", false, &mut warnings)? {
        let label = read_repo_file(&root, &sp.ciphertext)
            .and_then(|bytes| secret::label_of(&sp.ciphertext, &bytes));
        let path = paths::relative_to(&prefix, &sp.ciphertext);
        let error = match label {
            Ok(label) => match found.iter_mut().find(|p| p.name == label) {
                Some(partition) => {
                    partition.secrets.push(path);
                    continue;
                }
                None => Error::UnknownPartition(label),
            },
            Err(e) => e,
        };
        warnings.push(Warning::Skipped { path, error });
    }
    Ok(PartitionList {
        partitions: found,
        warnings,
    })
}
