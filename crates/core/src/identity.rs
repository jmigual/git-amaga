//! age identity loading and `keygen` (plan 5.5).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret;
use age::x25519;

use crate::error::Error;
use crate::git;
use crate::paths;
use crate::users;

/// `~/.config/git-amaga/identity.txt` (plan 5.5).
pub fn default_identity_path() -> Result<PathBuf, Error> {
    let home = std::env::home_dir().ok_or(Error::NoHomeDir)?;
    Ok(default_identity_path_under(&home))
}

fn default_identity_path_under(home: &Path) -> PathBuf {
    home.join(".config").join("git-amaga").join("identity.txt")
}

/// `amaga.identity` from git config (any scope), else the default path if that file exists.
pub fn configured_identity_path(dir: &Path) -> Result<Option<PathBuf>, Error> {
    let configured = git::config_get_path(dir, "amaga.identity")?;
    let default = default_identity_path()?;
    // A relative configured path is relative to `dir`.
    Ok(resolve_configured_identity_path(configured, &default).map(|path| dir.join(path)))
}

fn resolve_configured_identity_path(
    configured: Option<String>,
    default_path: &Path,
) -> Option<PathBuf> {
    if let Some(path) = configured {
        return Some(PathBuf::from(path));
    }
    default_path.is_file().then(|| default_path.to_path_buf())
}

/// The configured identity file and its identities; `None` if there is none.
pub(crate) fn load_configured(
    dir: &Path,
) -> Result<Option<(PathBuf, Vec<x25519::Identity>)>, Error> {
    let Some(path) = configured_identity_path(dir)? else {
        return Ok(None);
    };
    let identities = load_identity_file(&path)?;
    Ok(Some((path, identities)))
}

/// Parses every `AGE-SECRET-KEY-1…` line; strips `\r` (autocrlf), skips blanks and `#` comments.
pub fn load_identity_file(path: &Path) -> Result<Vec<x25519::Identity>, Error> {
    let contents = fs::read_to_string(path).map_err(|source| Error::IoPath {
        path: path.display().to_string(),
        source,
    })?;
    contents
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .enumerate()
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(i, line)| {
            line.parse::<x25519::Identity>()
                .map_err(|_| Error::IdentityParse {
                    path: path.display().to_string(),
                    line: i + 1,
                })
        })
        .collect()
}

/// Writes a new identity to `path` (default path if `None`; a relative `path` resolves against
/// `dir`), refusing to overwrite, and sets the global `amaga.identity` if unset.
pub fn keygen(dir: &Path, path: Option<&Path>) -> Result<(PathBuf, x25519::Recipient), Error> {
    // Read first: an unusable `dir` must fail before anything is written.
    let configured = git::config_get_global(dir, "amaga.identity")?;
    let (path, public) = write_identity(dir, path)?;

    if configured.is_none() {
        git::config_set_global(dir, "amaga.identity", &path.to_string_lossy())?;
    }

    Ok((path, public))
}

// Split from `keygen` so tests run without touching git config.
fn write_identity(dir: &Path, path: Option<&Path>) -> Result<(PathBuf, x25519::Recipient), Error> {
    let path = match path {
        Some(p) => dir.join(p),
        None => default_identity_path()?,
    };
    // Lexical absolutization (not `canonicalize`, plan section 7): `amaga.identity` must resolve
    // the same way regardless of the cwd a later command runs from. This reads the cwd only for
    // a relative `dir`, which is itself relative to it.
    let path = std::path::absolute(&path).map_err(|source| Error::IoPath {
        path: path.display().to_string(),
        source,
    })?;
    if path.exists() {
        return Err(Error::IdentityExists(path.display().to_string()));
    }

    let identity = x25519::Identity::generate();
    let public = identity.to_public();
    let contents = format!(
        "# public key: {public}\n{}\n",
        identity.to_string().expose_secret()
    );
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| Error::IoPath {
            path: parent.display().to_string(),
            source,
        })?;
    }
    paths::atomic_write(&path, contents.as_bytes(), Some(0o600)).map_err(|source| {
        Error::IoPath {
            path: path.display().to_string(),
            source,
        }
    })?;

    Ok((path, public))
}

/// The member whose age key matches an identity, else the first member holding a GPG key
/// (plan 5.5).
/// Also returns the held GPG subkey fingerprints (empty, without probing gpg, on an age match).
/// `held` lists the primary fingerprints of the local secret keys and is called at most once; it
/// is injected so tests need no real gpg.
pub fn find_actor(
    members: &users::Members,
    age_identities: &[x25519::Identity],
    held: impl FnOnce() -> std::io::Result<HashSet<String>>,
) -> Result<(String, Vec<String>), Error> {
    let age_publics: Vec<String> = age_identities
        .iter()
        .map(|id| id.to_public().to_string())
        .collect();
    for (name, member) in members {
        if member
            .age_keys
            .iter()
            .any(|k| age_publics.contains(&k.to_string()))
        {
            return Ok((name.clone(), Vec::new()));
        }
    }

    let mut gpg_absent = false;
    let mut probe_error = None;
    let mut held_fprs = HashSet::new();
    if members.values().any(|m| m.asc.is_some()) {
        match held() {
            Ok(fprs) => held_fprs = fprs,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => gpg_absent = true,
            Err(e) => probe_error = Some(e),
        }
    }
    let mut first_held = None;
    let mut gpg_fprs = Vec::new();
    for (name, member) in members {
        let Some(asc) = &member.asc else { continue };
        if held_fprs.contains(&asc.primary_fpr()) {
            first_held.get_or_insert(name);
            gpg_fprs.extend(asc.subkey_fprs());
        }
    }

    match (first_held, probe_error) {
        (Some(name), _) => Ok((name.clone(), gpg_fprs)),
        // Report why gpg failed rather than a misleading "not a member".
        (None, Some(e)) => Err(Error::Io(e)),
        (None, None) => Err(Error::NotAMember(member_summary(members, gpg_absent))),
    }
}

pub(crate) fn member_summary(members: &users::Members, gpg_absent: bool) -> String {
    let descriptions: Vec<String> = members
        .iter()
        .map(|(name, member)| {
            let mut kinds = Vec::new();
            if !member.age_keys.is_empty() {
                kinds.push("age");
            }
            if member.asc.is_some() {
                kinds.push("gpg");
            }
            format!("{name} ({})", kinds.join(", "))
        })
        // `BTreeMap`: already sorted by name.
        .collect();
    let mut summary = descriptions.join(", ");
    if gpg_absent {
        summary.push_str("; gpg not found on PATH");
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_actor_matches_age_before_probing_gpg() {
        let identity = x25519::Identity::generate();
        let asc =
            crate::gpg::validate(include_str!("../tests/fixtures/valid_cv25519.asc")).unwrap();
        let mut members = users::Members::new();
        members.insert(
            "alice".to_string(),
            users::Member {
                age_keys: vec![identity.to_public()],
                asc: Some(asc),
            },
        );

        let (actor, gpg_fprs) = find_actor(&members, std::slice::from_ref(&identity), || {
            panic!("gpg should not be probed when an age identity matches")
        })
        .unwrap();
        assert_eq!(actor, "alice");
        assert!(gpg_fprs.is_empty());
    }

    #[test]
    fn find_actor_falls_back_to_held_gpg_member() {
        let asc =
            crate::gpg::validate(include_str!("../tests/fixtures/valid_cv25519.asc")).unwrap();
        let held = asc.primary_fpr();
        let mut members = users::Members::new();
        members.insert(
            "bob".to_string(),
            users::Member {
                age_keys: Vec::new(),
                asc: Some(asc),
            },
        );

        let (actor, _) = find_actor(&members, &[], || Ok(HashSet::from([held]))).unwrap();
        assert_eq!(actor, "bob");
    }

    #[test]
    fn find_actor_returns_every_subkey_fpr_of_held_gpg_members_only() {
        let held = crate::gpg::validate(include_str!("../tests/fixtures/two_subkeys.asc")).unwrap();
        let held_primary = held.primary_fpr();
        let all_subkeys = held.subkey_fprs();
        assert!(all_subkeys.len() > 1);
        let other = crate::gpg::validate(include_str!("../tests/fixtures/valid_rsa.asc")).unwrap();
        let mut members = users::Members::new();
        members.insert(
            "alice".to_string(),
            users::Member {
                age_keys: Vec::new(),
                asc: Some(held),
            },
        );
        members.insert(
            "bob".to_string(),
            users::Member {
                age_keys: Vec::new(),
                asc: Some(other),
            },
        );

        let (actor, mut fprs) =
            find_actor(&members, &[], || Ok(HashSet::from([held_primary]))).unwrap();
        fprs.sort();
        let mut expected = all_subkeys;
        expected.sort();
        assert_eq!(actor, "alice");
        assert_eq!(fprs, expected);
    }

    #[test]
    fn find_actor_lists_the_gpg_keyring_once_for_all_members() {
        let mut members = users::Members::new();
        for (name, fixture) in [
            ("alice", include_str!("../tests/fixtures/valid_cv25519.asc")),
            ("bob", include_str!("../tests/fixtures/valid_rsa.asc")),
        ] {
            members.insert(
                name.to_string(),
                users::Member {
                    age_keys: Vec::new(),
                    asc: Some(crate::gpg::validate(fixture).unwrap()),
                },
            );
        }

        let calls = std::cell::Cell::new(0);
        let result = find_actor(&members, &[], || {
            calls.set(calls.get() + 1);
            Ok(HashSet::new())
        });
        assert!(matches!(result, Err(Error::NotAMember(_))));
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn find_actor_errors_and_lists_members_when_nothing_matches() {
        let member_key = x25519::Identity::generate().to_public();
        let mut members = users::Members::new();
        members.insert(
            "alice".to_string(),
            users::Member {
                age_keys: vec![member_key],
                asc: None,
            },
        );

        let err = find_actor(&members, &[], || Ok(HashSet::new())).unwrap_err();
        match err {
            Error::NotAMember(summary) => assert!(summary.contains("alice")),
            other => panic!("expected NotAMember, got {other:?}"),
        }
    }

    #[test]
    fn resolve_configured_identity_path_prefers_configured_value() {
        let resolved = resolve_configured_identity_path(
            Some("/configured/identity.txt".to_string()),
            Path::new("/default/identity.txt"),
        );
        assert_eq!(resolved, Some(PathBuf::from("/configured/identity.txt")));
    }

    #[test]
    fn resolve_configured_identity_path_falls_back_to_existing_default() {
        let dir = tempfile::tempdir().unwrap();
        let default_path = dir.path().join("identity.txt");
        fs::write(&default_path, "placeholder").unwrap();

        assert_eq!(
            resolve_configured_identity_path(None, &default_path),
            Some(default_path)
        );
    }

    #[test]
    fn resolve_configured_identity_path_is_none_when_default_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let default_path = dir.path().join("identity.txt");

        assert_eq!(resolve_configured_identity_path(None, &default_path), None);
    }

    #[test]
    fn find_actor_surfaces_a_gpg_probe_failure_instead_of_not_a_member() {
        let asc =
            crate::gpg::validate(include_str!("../tests/fixtures/valid_cv25519.asc")).unwrap();
        let mut members = users::Members::new();
        members.insert(
            "bob".to_string(),
            users::Member {
                age_keys: Vec::new(),
                asc: Some(asc),
            },
        );

        let err = find_actor(&members, &[], || {
            Err(std::io::Error::other("gpg: No agent running"))
        })
        .unwrap_err();
        match err {
            Error::Io(e) => assert!(e.to_string().contains("No agent running")),
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[test]
    fn find_actor_reports_gpg_absent_in_the_member_summary() {
        let asc =
            crate::gpg::validate(include_str!("../tests/fixtures/valid_cv25519.asc")).unwrap();
        let mut members = users::Members::new();
        members.insert(
            "bob".to_string(),
            users::Member {
                age_keys: Vec::new(),
                asc: Some(asc),
            },
        );

        let err = find_actor(&members, &[], || {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        })
        .unwrap_err();
        match err {
            Error::NotAMember(summary) => assert!(summary.contains("gpg not found on PATH")),
            other => panic!("expected NotAMember, got {other:?}"),
        }
    }

    #[test]
    fn default_identity_path_under_joins_config_subdir() {
        let path = default_identity_path_under(Path::new("/home/alice"));
        assert_eq!(
            path,
            Path::new("/home/alice/.config/git-amaga/identity.txt")
        );
    }

    #[test]
    fn load_identity_file_parses_and_strips_cr_and_comments() {
        let dir = tempfile::tempdir().unwrap();
        let identity = x25519::Identity::generate();
        let secret_string = identity.to_string();
        let secret = secret_string.expose_secret();
        let path = dir.path().join("identity.txt");
        fs::write(&path, format!("# comment\r\n\r\n{secret}\r\n")).unwrap();

        let loaded = load_identity_file(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            loaded[0].to_public().to_string(),
            identity.to_public().to_string()
        );
    }

    #[test]
    fn load_identity_file_rejects_invalid_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.txt");
        fs::write(&path, "not an identity\n").unwrap();

        let err = load_identity_file(&path).err().unwrap();
        match &err {
            Error::IdentityParse { line, .. } => assert_eq!(*line, 1),
            other => panic!("expected IdentityParse, got {other:?}"),
        }
        // The line is never echoed: it may be secret key material (plan 5.5).
        assert!(!err.to_string().contains("not an identity"));
    }

    #[test]
    fn write_identity_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.txt");
        fs::write(&path, "existing").unwrap();

        let err = write_identity(dir.path(), Some(&path)).unwrap_err();
        assert!(matches!(err, Error::IdentityExists(_)));
    }

    #[test]
    fn write_identity_names_the_directory_it_cannot_create() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, "").unwrap();

        let err = write_identity(dir.path(), Some(&blocker.join("identity.txt"))).unwrap_err();
        assert!(matches!(err, Error::IoPath { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn write_identity_creates_file_with_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.txt");

        let (written_path, public) = write_identity(dir.path(), Some(&path)).unwrap();
        assert_eq!(written_path, path);

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.starts_with(&format!("# public key: {public}\n")));
        assert!(contents.contains("AGE-SECRET-KEY-1"));
    }
}
