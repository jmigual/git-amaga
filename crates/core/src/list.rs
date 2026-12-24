//! `user list`, `partition list` and `keys` (plan 7, ADR-0020). They read only the committed files
//! and list the local keys, so they work for someone who is not a member and never decrypt.

use std::path::Path;

use crate::context::load_membership;
use crate::files::read_repo_file;
use crate::outcome::{
    EnrolledKey, KeyReport, LocalKey, PartitionInfo, PartitionList, PublicKey, User, UserList,
    Warning,
};
use crate::selection::all_secret_paths;
use crate::users::{Member, Members};
use crate::{Error, git, gpg, identity, keyring, partition, paths, secret, users};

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

/// `git-amaga keys` (plan 7): the keys on this computer and the keys in the repository, matched.
/// Works outside a repository too.
pub fn cmd_keys(dir: &Path) -> Result<KeyReport, Error> {
    let mut warnings = Vec::new();
    let mut local = Vec::new();
    if let Some((path, identities)) = identity::load_configured(dir)? {
        local.extend(identities.iter().map(|identity| LocalKey {
            key: PublicKey::Age(identity.to_public().to_string()),
            path: Some(path.display().to_string()),
            unusable: false,
            user: None,
        }));
    }
    match keyring::secret_keys() {
        Ok(keys) => local.extend(keys.into_iter().map(|key| LocalKey {
            key: PublicKey::Gpg {
                fpr: key.fpr,
                uid: key.uid,
            },
            path: None,
            unusable: key.unusable,
            user: None,
        })),
        // gpg is optional (ADR-0002).
        Err(Error::GpgNotFound) => {}
        Err(e) => warnings.push(Warning::GpgKeyringUnavailable(e)),
    }

    let members = match git::toplevel(dir).and_then(|root| users::load(&root.join(".amaga/users")))
    {
        Ok(members) => Some(members),
        Err(Error::NotAGitRepo | Error::NotInitialized) => None,
        Err(e) => return Err(e),
    };
    let enrolled = members.map(|members| {
        let mut enrolled = Vec::new();
        for (user, member) in &members {
            for key in public_keys(member) {
                let mut found = false;
                for own in local.iter_mut().filter(|own| same_key(&own.key, &key)) {
                    own.user = Some(user.clone());
                    found = true;
                }
                enrolled.push(EnrolledKey {
                    user: user.clone(),
                    key,
                    local: found,
                });
            }
        }
        enrolled
    });
    Ok(KeyReport {
        local,
        enrolled,
        warnings,
    })
}

// The user ID is only a label: a key can gain one after it was added.
fn same_key(a: &PublicKey, b: &PublicKey) -> bool {
    match (a, b) {
        (PublicKey::Gpg { fpr: a, .. }, PublicKey::Gpg { fpr: b, .. }) => a == b,
        _ => a == b,
    }
}
