mod common;

use common::{OutputExt, Repo, repo_with_alice};

#[test]
fn keygen_writes_identity_refuses_overwrite_and_sets_global_identity() {
    let repo = Repo::new();
    let identity_path = repo.path().join("identity.txt");

    let keygen = repo.run(&["keygen", identity_path.to_str().unwrap()]);
    keygen.assert_success();
    let public_key = String::from_utf8_lossy(&keygen.stdout).trim().to_string();
    assert!(public_key.starts_with("age1"), "got {public_key:?}");
    assert!(identity_path.is_file());
    for stream in [&keygen.stdout, &keygen.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains("AGE-SECRET-KEY"));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&identity_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Refuses to overwrite.
    repo.run(&["keygen", identity_path.to_str().unwrap()])
        .assert_failure();

    // Sets amaga.identity globally, since it was unset.
    let configured = repo.git(&["config", "--global", "--get", "amaga.identity"]);
    configured.assert_success();
    assert_eq!(
        String::from_utf8_lossy(&configured.stdout).trim(),
        identity_path.to_str().unwrap()
    );
}

#[test]
fn keygen_with_relative_path_stores_absolute_identity() {
    let repo = Repo::new();

    repo.run(&["keygen", "id.txt"]).assert_success();

    let configured = repo.git(&["config", "--global", "--get", "amaga.identity"]);
    configured.assert_success();
    let stored = String::from_utf8_lossy(&configured.stdout)
        .trim()
        .to_string();
    assert!(
        std::path::Path::new(&stored).is_absolute(),
        "expected an absolute path, got {stored:?}"
    );
    assert!(std::path::Path::new(&stored).is_file());
}

#[test]
fn keygen_without_a_path_writes_the_default_identity_under_home() {
    let repo = Repo::new();

    repo.run(&["keygen"]).assert_success();

    let default = repo.home().join(".config/git-amaga/identity.txt");
    assert!(default.is_file(), "expected {default:?}");
}

#[test]
fn keygen_does_not_overwrite_an_already_configured_global_identity() {
    let repo = Repo::new();
    repo.git(&[
        "config",
        "--global",
        "amaga.identity",
        "/preexisting/identity.txt",
    ])
    .assert_success();

    repo.run(&["keygen", "other.txt"]).assert_success();

    let configured = repo.git(&["config", "--global", "--get", "amaga.identity"]);
    configured.assert_success();
    assert_eq!(
        String::from_utf8_lossy(&configured.stdout).trim(),
        "/preexisting/identity.txt"
    );
}

/// Test 1 (plan section 11): `keygen` then `init` with no `KEY` creates the member file from the
/// configured identity, the `.gitattributes`/`.gitignore` lines, and the `init` audit event.
#[test]
fn keygen_then_init_creates_state() {
    let repo = Repo::new();
    let identity_path = repo.path().join("identity.txt");

    let keygen = repo.run(&["keygen", identity_path.to_str().unwrap()]);
    keygen.assert_success();
    let public_key = String::from_utf8_lossy(&keygen.stdout).trim().to_string();

    repo.run(&["init", "alice"]).assert_success();

    let user_file = repo.path().join(".amaga/users/alice.txt");
    assert!(user_file.is_file());
    assert_eq!(
        std::fs::read_to_string(&user_file).unwrap().trim(),
        public_key
    );

    let readme = std::fs::read_to_string(repo.path().join(".amaga/README.md")).unwrap();
    assert!(readme.contains("git amaga keygen"));

    let gitattributes = std::fs::read_to_string(repo.path().join(".gitattributes")).unwrap();
    assert!(gitattributes.contains("*.amaga binary"));
    assert!(gitattributes.contains(".amaga/audit.jsonl merge=union"));
    assert!(gitattributes.contains(".gitignore merge=union"));
    assert!(gitattributes.contains(".amaga/epochs/* binary"));

    let epoch_id = common::current_epoch_id(&repo, "default");
    assert!(
        repo.path()
            .join(format!(".amaga/epochs/{epoch_id}.age"))
            .is_file()
    );
    let identity = common::load_identity(&identity_path);
    let epoch = common::current_epoch(&repo, &identity);
    assert_eq!(
        epoch.members["alice"].iter().collect::<Vec<_>>(),
        [&public_key]
    );

    let gitignore = std::fs::read_to_string(repo.path().join(".gitignore")).unwrap();
    assert!(gitignore.contains("# BEGIN git-amaga"));
    assert!(gitignore.contains("*.amaga-tmp"));

    let audit = std::fs::read_to_string(repo.path().join(".amaga/audit.jsonl")).unwrap();
    assert!(audit.contains("\"actor\":\"alice\""));
    assert!(audit.contains("\"event\":\"init\""));

    // Refuses to run again once `.amaga/` exists.
    repo.run(&["init", "bob"]).assert_failure();
}

/// Regression for the bug where `keygen` stored a relative path in `amaga.identity`: a later
/// command run from a different working directory would resolve it against the wrong cwd.
#[test]
fn keygen_then_init_from_a_different_directory_succeeds() {
    let repo = Repo::new();
    let keygen_dir = repo.path().join("keygen-here");
    std::fs::create_dir(&keygen_dir).unwrap();

    repo.run_in(&keygen_dir, &["keygen", "id.txt"])
        .assert_success();
    assert!(keygen_dir.join("id.txt").is_file());

    let init_dir = repo.path().join("init-from-here");
    std::fs::create_dir(&init_dir).unwrap();
    repo.run_in(&init_dir, &["init", "alice"]).assert_success();

    assert!(repo.path().join(".amaga/users/alice.txt").is_file());
}

#[test]
fn init_with_empty_identity_file_fails_and_creates_nothing() {
    let repo = Repo::new();
    let identity_path = repo.path().join("identity.txt");
    std::fs::write(&identity_path, "# no keys here\n\n").unwrap();
    repo.git(&[
        "config",
        "--global",
        "amaga.identity",
        identity_path.to_str().unwrap(),
    ])
    .assert_success();

    let init = repo.run(&["init", "alice"]);
    init.assert_failure();
    assert!(
        String::from_utf8_lossy(&init.stderr).contains("keygen"),
        "expected the NoIdentity hint to mention keygen, got {:?}",
        String::from_utf8_lossy(&init.stderr)
    );

    assert!(!repo.path().join(".amaga").exists());
}

/// Regression: `init` used to create `.amaga/users/<name>.txt` before updating
/// `.gitattributes`/`.gitignore`, so a failure in either of those (for example an unreadable
/// `.gitignore`) left a half-initialized `.amaga/` that a retry would then refuse with
/// AlreadyInitialized.
#[cfg(unix)]
#[test]
fn init_fails_on_unreadable_gitignore_and_creates_nothing() {
    use std::os::unix::fs::PermissionsExt;

    let repo = Repo::new();
    let gitignore_path = repo.path().join(".gitignore");
    std::fs::write(&gitignore_path, "*.log\n").unwrap();
    std::fs::set_permissions(&gitignore_path, std::fs::Permissions::from_mode(0o000)).unwrap();

    if std::fs::read(&gitignore_path).is_ok() {
        std::fs::set_permissions(&gitignore_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        println!(
            "skipping init_fails_on_unreadable_gitignore_and_creates_nothing: running as root"
        );
        return;
    }

    repo.run(&["keygen", "id.txt"]).assert_success();

    repo.run(&["init", "alice"]).assert_failure();

    std::fs::set_permissions(&gitignore_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!repo.path().join(".amaga").exists());
}

/// Test 70: an ElGamal-only GPG key is refused before `init` writes anything, so a retry works.
#[test]
fn init_with_elgamal_only_key_fails_and_creates_nothing() {
    let repo = Repo::new();
    let keygen = repo.run(&["keygen", "id.txt"]);
    keygen.assert_success();
    let age_key = String::from_utf8_lossy(&keygen.stdout).trim().to_string();
    let asc_path = repo.path().join("elgamal.asc");
    std::fs::write(
        &asc_path,
        include_str!("../../core/tests/fixtures/elgamal_only.asc"),
    )
    .unwrap();
    std::fs::write(repo.path().join(".gitattributes"), "*.txt text\n").unwrap();
    std::fs::write(repo.path().join(".gitignore"), "*.log\n").unwrap();

    repo.run(&["init", "alice", &age_key, asc_path.to_str().unwrap()])
        .assert_failure();

    assert!(!repo.path().join(".amaga").exists());
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".gitattributes")).unwrap(),
        "*.txt text\n"
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".gitignore")).unwrap(),
        "*.log\n"
    );

    repo.run(&["init", "alice", &age_key]).assert_success();
}

#[test]
fn init_deduplicates_a_key_given_twice() {
    let repo = Repo::new();
    let keygen = repo.run(&["keygen", "id.txt"]);
    keygen.assert_success();
    let public_key = String::from_utf8_lossy(&keygen.stdout).trim().to_string();

    repo.run(&["init", "alice", &public_key, &public_key])
        .assert_success();

    let user_file = repo.path().join(".amaga/users/alice.txt");
    let contents = std::fs::read_to_string(&user_file).unwrap();
    assert_eq!(contents.lines().count(), 1);
    assert_eq!(contents.trim(), public_key);
}

/// Overwrites `secret.env.amaga` with a fresh encryption of `body` to the current epoch, standing
/// in for a teammate's push. Returns the new ciphertext.
fn rotate_ciphertext(repo: &Repo, body: &[u8]) -> Vec<u8> {
    let header = git_amaga_core::secret::next_header(
        None,
        false,
        &git_amaga_core::secret::Recipients::new(),
    );
    let ciphertext = common::encrypt_to_current_epoch(repo, &header, body);
    std::fs::write(repo.path().join("secret.env.amaga"), &ciphertext).unwrap();
    ciphertext
}

/// Test 2: NUL, CRLF and a missing trailing newline round-trip exactly.
#[test]
fn roundtrip_text_and_binary_exact_bytes() {
    let (repo, _identity_path) = repo_with_alice();

    let body: &[u8] = b"line1\r\nline2\x00binary\r\nno trailing newline";
    std::fs::write(repo.path().join("secret.env"), body).unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    std::fs::remove_file(repo.path().join("secret.env")).unwrap();
    repo.run(&["open", "secret.env"]).assert_success();

    assert_eq!(std::fs::read(repo.path().join("secret.env")).unwrap(), body);
}

/// `unlock`, `lock` and `shred` are aliases of `open`, `seal` and `close`.
#[test]
fn unlock_lock_and_shred_aliases() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    let sealed = std::fs::read(repo.path().join("secret.env.amaga")).unwrap();

    std::fs::write(repo.path().join("secret.env"), b"v2").unwrap();
    repo.run(&["lock"]).assert_success();
    assert_ne!(
        std::fs::read(repo.path().join("secret.env.amaga")).unwrap(),
        sealed
    );

    repo.run(&["shred"]).assert_success();
    assert!(!repo.path().join("secret.env").exists());
    repo.run(&["unlock"]).assert_success();
    assert_eq!(
        std::fs::read(repo.path().join("secret.env")).unwrap(),
        b"v2"
    );
}

/// Test 3: `add` refuses tracked plaintext and prints the `git rm --cached` remediation.
#[test]
fn add_refuses_tracked_plaintext() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"hello").unwrap();
    repo.git(&["add", "secret.env"]).assert_success();

    let add = repo.run(&["add", "secret.env"]);
    add.assert_failure();
    let stderr = String::from_utf8_lossy(&add.stderr);
    assert!(stderr.contains("git rm --cached"), "got {stderr:?}");
    assert!(!repo.path().join("secret.env.amaga").exists());
}

/// `add` checks every path before writing: a bad path later in the list adds nothing.
#[test]
fn add_refuses_a_later_bad_path_before_writing_any() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    std::fs::write(repo.path().join("b.env"), b"b").unwrap();
    repo.git(&["add", "b.env"]).assert_success();

    repo.run(&["add", "a.env", "b.env"]).assert_failure();
    assert!(!repo.path().join("a.env.amaga").exists());
}

/// `add` given the same path twice adds it once.
#[test]
fn add_ignores_a_repeated_path() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    repo.run(&["add", "a.env", "a.env"]).assert_success();
    assert!(repo.path().join("a.env.amaga").exists());
}

/// Test 4: `add` makes the plaintext ignored.
#[test]
fn add_makes_plaintext_ignored() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"hello").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    repo.git(&["check-ignore", "-q", "secret.env"])
        .assert_success();
}

/// Test 5: sealing unchanged plaintext leaves the ciphertext bytes identical.
#[test]
fn seal_unchanged_is_noop() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"hello").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    let before = std::fs::read(repo.path().join("secret.env.amaga")).unwrap();
    repo.run(&["seal", "secret.env"]).assert_success();
    let after = std::fs::read(repo.path().join("secret.env.amaga")).unwrap();
    assert_eq!(before, after);
}

/// Test 6 (change 7): `seal` must not overwrite a rotated ciphertext with stale plaintext.
#[test]
fn seal_refuses_outdated_plaintext_after_pull() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    let pulled = rotate_ciphertext(&repo, b"v2-from-teammate");
    let cipher_path = repo.path().join("secret.env.amaga");
    assert_status_error(&repo, "outdated");

    let seal = repo.run(&["seal", "secret.env"]);
    seal.assert_failure();
    assert_eq!(
        std::fs::read(&cipher_path).unwrap(),
        pulled,
        "seal must not overwrite the rotated ciphertext without --force"
    );

    repo.run(&["seal", "--force", "secret.env"])
        .assert_success();
    assert_ne!(
        std::fs::read(&cipher_path).unwrap(),
        pulled,
        "seal --force must write the local (stale) plaintext back"
    );
}

/// `seal --force` fails on `b.env` after it has read the changed plaintext of `a.env`; that
/// plaintext must not reach the output.
#[test]
fn failed_seal_force_keeps_plaintext_out_of_output() {
    let (repo, _identity_path) = repo_with_alice();
    for name in ["a.env", "b.env"] {
        std::fs::write(repo.path().join(name), b"v1").unwrap();
        repo.run(&["add", name]).assert_success();
    }
    std::fs::write(repo.path().join("a.env"), b"TOPSECRET-PLAINTEXT").unwrap();
    // Keep the age header (label and stanzas) readable and break the payload.
    let broken = repo.path().join("b.env.amaga");
    let mut bytes = std::fs::read(&broken).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&broken, bytes).unwrap();

    let seal = repo.run(&["seal", "--force", "a.env", "b.env"]);

    seal.assert_failure();
    for stream in [&seal.stdout, &seal.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains("TOPSECRET-PLAINTEXT"));
    }
}

/// Test 7: `open` replaces unmodified plaintext after the ciphertext changed.
#[test]
fn open_updates_outdated_unmodified_plaintext() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    rotate_ciphertext(&repo, b"v2");

    repo.run(&["open", "secret.env"]).assert_success();
    assert_eq!(
        std::fs::read(repo.path().join("secret.env")).unwrap(),
        b"v2"
    );
    assert!(status_stdout(&repo).contains("ok secret.env.amaga: in sync"));
}

/// Test 8: `open` refuses to discard local edits without `--force`.
#[test]
fn open_refuses_local_edits() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    std::fs::write(repo.path().join("secret.env"), b"locally edited").unwrap();
    assert_status_error(&repo, "local edits");

    repo.run(&["open", "secret.env"]).assert_failure();
    assert_eq!(
        std::fs::read(repo.path().join("secret.env")).unwrap(),
        b"locally edited"
    );

    repo.run(&["open", "--force", "secret.env"])
        .assert_success();
    assert_eq!(
        std::fs::read(repo.path().join("secret.env")).unwrap(),
        b"v1"
    );
}

/// Test 9: `close` refuses to delete unsealed plaintext.
#[test]
fn close_refuses_unsealed() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    std::fs::write(repo.path().join("secret.env"), b"edited, not sealed").unwrap();
    assert_status_error(&repo, "local edits");

    repo.run(&["close", "secret.env"]).assert_failure();
    assert!(repo.path().join("secret.env").exists());

    repo.run(&["seal", "secret.env"]).assert_success();
    repo.run(&["close", "secret.env"]).assert_success();
    assert!(!repo.path().join("secret.env").exists());
    assert!(status_stdout(&repo).contains("ok secret.env.amaga: closed"));
}

/// Test 11: a corrupted ciphertext fails, names the file and writes no plaintext.
#[test]
fn tampered_ciphertext_fails_and_writes_nothing() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"hello").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    std::fs::remove_file(repo.path().join("secret.env")).unwrap();

    let cipher_path = repo.path().join("secret.env.amaga");
    let mut bytes = std::fs::read(&cipher_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&cipher_path, &bytes).unwrap();

    let open = repo.run(&["open", "secret.env"]);
    open.assert_failure();
    assert!(String::from_utf8_lossy(&open.stderr).contains("secret.env.amaga"));
    assert!(!repo.path().join("secret.env").exists());
}

/// Test 21: `open` on a `git mv`-ed secret ignores the new plaintext path.
#[test]
fn renamed_secret_plaintext_stays_ignored() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("a.env"), b"v1").unwrap();
    repo.run(&["add", "a.env"]).assert_success();
    repo.git(&[
        "add",
        ".gitattributes",
        ".gitignore",
        ".amaga",
        "a.env.amaga",
    ])
    .assert_success();
    repo.git(&["commit", "-m", "add a.env"]).assert_success();

    repo.git(&["mv", "a.env.amaga", "b.env.amaga"])
        .assert_success();

    repo.run(&["open", "b.env"]).assert_success();
    repo.git(&["check-ignore", "-q", "b.env"]).assert_success();
}

/// Test 23: re-adding a secret whose ciphertext is in history needs `--force`.
#[test]
fn readd_deleted_secret_requires_force() {
    let (repo, identity_path) = repo_with_alice();

    let mut exposed_to = git_amaga_core::secret::Recipients::new();
    exposed_to.insert(
        "charlie".to_string(),
        std::collections::BTreeSet::from(["age1charliestalekey".to_string()]),
    );
    let header = git_amaga_core::secret::Header {
        v: git_amaga_core::secret::VERSION,
        exposed_to,
    };
    let body: &[u8] = b"v1";
    let original = common::encrypt_to_current_epoch(&repo, &header, body);
    let cipher_path = repo.path().join("secret.env.amaga");
    std::fs::write(&cipher_path, &original).unwrap();
    repo.git(&[
        "add",
        ".gitattributes",
        ".gitignore",
        ".amaga",
        "secret.env.amaga",
    ])
    .assert_success();
    repo.git(&["commit", "-m", "synthetic exposed secret"])
        .assert_success();

    std::fs::remove_file(&cipher_path).unwrap();
    repo.git(&["add", "secret.env.amaga"]).assert_success();
    repo.git(&["commit", "-m", "remove secret"])
        .assert_success();

    std::fs::write(repo.path().join("secret.env"), body).unwrap();
    repo.run(&["add", "secret.env"]).assert_failure();
    assert!(!cipher_path.exists());

    let forced = repo.run(&["add", "--force", "secret.env"]);
    forced.assert_success();
    assert!(
        String::from_utf8_lossy(&forced.stderr).contains("exposure history is dropped"),
        "got {:?}",
        String::from_utf8_lossy(&forced.stderr)
    );
    let (forced_header, _) = common::decrypt_file(&repo, &identity_path, "secret.env.amaga");
    assert!(
        forced_header.exposed_to.is_empty(),
        "add --force drops exposure history"
    );

    repo.git(&["checkout", "HEAD~1", "--", "secret.env.amaga"])
        .assert_success();
    repo.run(&["seal", "secret.env"]).assert_success();
    let (restored_header, _) = common::decrypt_file(&repo, &identity_path, "secret.env.amaga");
    assert_eq!(
        restored_header.exposed_to.len(),
        1,
        "seal on an unchanged restore must keep exposed_to"
    );
}

/// `seal` also runs the ensure-ignored step (plan 5.4).
#[test]
fn seal_makes_renamed_plaintext_ignored() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("a.env"), b"v1").unwrap();
    repo.run(&["add", "a.env"]).assert_success();
    repo.git(&["add", ".gitattributes", ".amaga", "a.env.amaga"])
        .assert_success();
    repo.git(&["commit", "-m", "add a.env"]).assert_success();
    repo.git(&["mv", "a.env.amaga", "b.env.amaga"])
        .assert_success();

    std::fs::write(repo.path().join("b.env"), b"v1").unwrap();
    repo.run(&["seal", "b.env"]).assert_success();
    repo.git(&["check-ignore", "-q", "b.env"]).assert_success();
}

/// `add` refuses an existing `<path>.amaga`, even with `--force`.
#[test]
fn add_refuses_existing_ciphertext() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    let before = std::fs::read(repo.path().join("secret.env.amaga")).unwrap();

    std::fs::write(repo.path().join("secret.env"), b"v2").unwrap();
    repo.run(&["add", "secret.env"]).assert_failure();
    repo.run(&["add", "--force", "secret.env"]).assert_failure();
    assert_eq!(
        std::fs::read(repo.path().join("secret.env.amaga")).unwrap(),
        before
    );
}

/// `seal --force` of an `Outdated` file warns when it clears `exposed_to`.
#[test]
fn seal_force_warns_when_clearing_exposed_to() {
    let (repo, identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    let mut header = git_amaga_core::secret::next_header(
        None,
        false,
        &git_amaga_core::secret::Recipients::new(),
    );
    header.exposed_to.insert(
        "charlie".to_string(),
        std::collections::BTreeSet::from(["age1charliestalekey".to_string()]),
    );
    let pulled = common::encrypt_to_current_epoch(&repo, &header, b"v2-rotated");
    let cipher_path = repo.path().join("secret.env.amaga");
    std::fs::write(&cipher_path, &pulled).unwrap();

    repo.run(&["seal", "secret.env"]).assert_failure();
    assert_eq!(std::fs::read(&cipher_path).unwrap(), pulled);

    let forced = repo.run(&["seal", "--force", "secret.env"]);
    forced.assert_success();
    assert!(
        String::from_utf8_lossy(&forced.stderr).contains("NEEDS ROTATION"),
        "got {:?}",
        String::from_utf8_lossy(&forced.stderr)
    );
    let (sealed_header, body) = common::decrypt_file(&repo, &identity_path, "secret.env.amaga");
    assert!(sealed_header.exposed_to.is_empty());
    assert_eq!(body, b"v1");
}

/// `open` writes plaintext with mode 0600.
#[cfg(unix)]
#[test]
fn open_writes_plaintext_with_mode_0600() {
    use std::os::unix::fs::PermissionsExt;
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"hello").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    std::fs::remove_file(repo.path().join("secret.env")).unwrap();

    repo.run(&["open", "secret.env"]).assert_success();
    let mode = std::fs::metadata(repo.path().join("secret.env"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[cfg(unix)]
fn mode_of(repo: &Repo, path: &str) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(repo.path().join(path))
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

#[cfg(unix)]
fn set_mode(repo: &Repo, path: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        repo.path().join(path),
        std::fs::Permissions::from_mode(mode),
    )
    .unwrap();
}

#[cfg(unix)]
fn append_attribute(repo: &Repo, line: &str) {
    let attributes = repo.path().join(".gitattributes");
    let original = std::fs::read_to_string(&attributes).unwrap();
    std::fs::write(&attributes, format!("{original}{line}\n")).unwrap();
}

/// Test 72: `open` keeps the mode of a plaintext it replaces (ADR-0019).
#[cfg(unix)]
#[test]
fn open_keeps_the_mode_of_a_plaintext_it_replaces() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    set_mode(&repo, "secret.env", 0o640);

    rotate_ciphertext(&repo, b"v2");
    repo.run(&["open", "secret.env"]).assert_success();

    assert_eq!(
        std::fs::read(repo.path().join("secret.env")).unwrap(),
        b"v2"
    );
    assert_eq!(mode_of(&repo, "secret.env"), 0o640);
}

/// Test 73: the `amaga-mode` attribute sets the mode of a new plaintext and wins over the mode
/// of one `open` replaces (ADR-0019).
#[cfg(unix)]
#[test]
fn open_applies_the_amaga_mode_attribute() {
    let (repo, _identity_path) = repo_with_alice();
    append_attribute(&repo, "*.env amaga-mode=0644");
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    std::fs::remove_file(repo.path().join("secret.env")).unwrap();

    repo.run(&["open", "secret.env"]).assert_success();
    assert_eq!(mode_of(&repo, "secret.env"), 0o644);

    set_mode(&repo, "secret.env", 0o600);
    rotate_ciphertext(&repo, b"v2");
    repo.run(&["open", "secret.env"]).assert_success();
    assert_eq!(mode_of(&repo, "secret.env"), 0o644);
}

/// Test 74: an `amaga-mode` that is not owner read-write with at most read for the rest is
/// refused before `open` writes any plaintext (ADR-0019).
#[test]
fn open_refuses_an_invalid_amaga_mode_and_writes_nothing() {
    let (repo, _identity_path) = repo_with_alice();
    for name in ["a.env", "b.key"] {
        std::fs::write(repo.path().join(name), name).unwrap();
        repo.run(&["add", name]).assert_success();
        std::fs::remove_file(repo.path().join(name)).unwrap();
    }
    let attributes = repo.path().join(".gitattributes");
    let original = std::fs::read_to_string(&attributes).unwrap();

    for attr in [
        "amaga-mode",
        "-amaga-mode",
        "amaga-mode=",
        "amaga-mode=0755",
        "amaga-mode=0666",
        "amaga-mode=0400",
    ] {
        std::fs::write(&attributes, format!("{original}*.key {attr}\n")).unwrap();
        let open = repo.run(&["open"]);
        open.assert_failure();
        let stderr = String::from_utf8_lossy(&open.stderr);
        assert!(stderr.contains("amaga-mode"), "{attr}: {stderr}");
        for name in ["a.env", "b.key"] {
            assert!(!repo.path().join(name).exists(), "{attr}: {name}");
        }
    }
}

/// Test 75: the exact mode survives a restrictive umask (ADR-0019).
#[cfg(unix)]
#[test]
fn open_sets_the_amaga_mode_whatever_the_umask() {
    let (repo, _identity_path) = repo_with_alice();
    append_attribute(&repo, "*.env amaga-mode=0644");
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    std::fs::remove_file(repo.path().join("secret.env")).unwrap();

    let binary = env!("CARGO_BIN_EXE_git-amaga");
    repo.run_tool(
        "sh",
        &["-c", "umask 077; exec \"$0\" open secret.env", binary],
        &[],
    )
    .assert_success();

    assert_eq!(mode_of(&repo, "secret.env"), 0o644);
}

/// An unreadable plaintext is an error, not an absent one that `open` overwrites.
#[cfg(unix)]
#[test]
fn open_does_not_overwrite_unreadable_plaintext() {
    use std::os::unix::fs::PermissionsExt;
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    let plaintext = repo.path().join("secret.env");
    std::fs::write(&plaintext, b"locally edited").unwrap();
    std::fs::set_permissions(&plaintext, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&plaintext).is_ok() {
        println!("skipping open_does_not_overwrite_unreadable_plaintext: permissions not enforced");
        return;
    }

    repo.run(&["open", "secret.env"]).assert_failure();
    std::fs::set_permissions(&plaintext, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::read(&plaintext).unwrap(), b"locally edited");
}

/// A repository where `<name>.amaga` is unmerged: both branches added it, and `name` (its
/// plaintext) exists.
fn repo_with_unmerged_secret(name: &str) -> Repo {
    let (repo, _identity_path) = repo_with_alice();
    repo.git(&["add", ".gitattributes", ".gitignore", ".amaga"])
        .assert_success();
    repo.git(&["commit", "-m", "init"]).assert_success();
    let base_branch = String::from_utf8(repo.git(&["rev-parse", "--abbrev-ref", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    let ciphertext = format!("{name}.amaga");

    repo.git(&["checkout", "-b", "other"]).assert_success();
    std::fs::write(repo.path().join(name), b"from other").unwrap();
    repo.run(&["add", name]).assert_success();
    repo.git(&["add", ".gitignore", &ciphertext])
        .assert_success();
    repo.git(&["commit", "-m", "other adds the secret"])
        .assert_success();

    repo.git(&["checkout", &base_branch]).assert_success();
    std::fs::write(repo.path().join(name), b"from main").unwrap();
    // `other` already holds the ciphertext in history, so a plain `add` would refuse.
    repo.run(&["add", "--force", name]).assert_success();
    repo.git(&["add", ".gitignore", &ciphertext])
        .assert_success();
    repo.git(&["commit", "-m", "main adds the secret"])
        .assert_success();
    repo.git(&["merge", "other"]).assert_failure();
    assert!(
        !repo
            .git(&["ls-files", "-u", "--", "*.amaga"])
            .stdout
            .is_empty(),
        "merge should leave {ciphertext} unmerged"
    );
    repo
}

/// `add`, `seal`, `open` and `close` refuse while a `*.amaga` is unmerged.
#[test]
fn commands_refuse_during_amaga_merge_conflict() {
    let repo = repo_with_unmerged_secret("a.env");

    std::fs::write(repo.path().join("b.env"), b"b").unwrap();
    repo.run(&["add", "b.env"]).assert_failure();
    assert!(!repo.path().join("b.env.amaga").exists());
    repo.run(&["seal"]).assert_failure();
    repo.run(&["open"]).assert_failure();
    repo.run(&["close"]).assert_failure();
    assert!(repo.path().join("a.env").exists());

    // `status` still runs and lists the unmerged file instead of refusing.
    let status = repo.run(&["status"]);
    assert_eq!(status.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        stdout.contains("ERROR a.env.amaga: unmerged"),
        "got {stdout:?}"
    );
}

/// `add` and a sealed edit append `secret.added` / `secret.updated`; a no-op seal does not.
#[test]
fn add_and_seal_append_audit_events() {
    let (repo, _identity_path) = repo_with_alice();
    let audit_path = repo.path().join(".amaga/audit.jsonl");

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    repo.run(&["seal", "secret.env"]).assert_success();
    std::fs::write(repo.path().join("secret.env"), b"v2").unwrap();
    repo.run(&["seal", "secret.env"]).assert_success();

    let audit = std::fs::read_to_string(&audit_path).unwrap();
    let lines: Vec<&str> = audit.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "init, secret.added, secret.updated: {audit}"
    );
    assert!(lines[1].contains("\"event\":\"secret.added\""));
    assert!(lines[1].contains("\"path\":\"secret.env\""));
    assert!(lines[1].contains("\"actor\":\"alice\""));
    assert!(lines[2].contains("\"event\":\"secret.updated\""));
    assert!(lines[2].contains("\"path\":\"secret.env\""));
}

/// Test 24: a `core.autocrlf=true` clone opens; the `*.amaga binary` attribute must win over a
/// pre-existing `* text eol=crlf`.
#[test]
fn autocrlf_clone_opens() {
    let repo = Repo::new();
    std::fs::write(repo.path().join(".gitattributes"), "* text eol=crlf\n").unwrap();
    let identity_path = repo.path().join("identity.txt");
    repo.run(&["keygen", identity_path.to_str().unwrap()])
        .assert_success();
    repo.run(&["init", "alice"]).assert_success();
    repo.git(&["config", "core.autocrlf", "true"])
        .assert_success();

    std::fs::write(repo.path().join("secret.env"), b"hello").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    repo.git(&[
        "add",
        ".gitattributes",
        ".gitignore",
        ".amaga",
        "secret.env.amaga",
    ])
    .assert_success();
    repo.git(&["commit", "-m", "add secret"]).assert_success();

    let clone_parent = tempfile::tempdir().unwrap();
    let clone_dir = clone_parent.path().join("clone");
    repo.git_in(
        clone_parent.path(),
        &[
            "clone",
            "-c",
            "core.autocrlf=true",
            repo.path().to_str().unwrap(),
            clone_dir.to_str().unwrap(),
        ],
    )
    .assert_success();

    repo.run_in(&clone_dir, &["open", "secret.env"])
        .assert_success();
    assert_eq!(
        std::fs::read(clone_dir.join("secret.env")).unwrap(),
        b"hello"
    );
}

/// Test 27: `NotAMember` names every member.
#[test]
fn no_identity_error_lists_members() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(
        repo.path().join(".amaga/users/bob.asc"),
        include_str!("../../core/tests/fixtures/valid_cv25519.asc"),
    )
    .unwrap();
    repo.git(&["config", "--global", "--unset", "amaga.identity"])
        .assert_success();

    std::fs::write(repo.path().join("secret.env"), b"hello").unwrap();
    let add = repo.run(&["add", "secret.env"]);
    add.assert_failure();
    let stderr = String::from_utf8_lossy(&add.stderr);
    assert!(stderr.contains("alice"), "got {stderr:?}");
    assert!(stderr.contains("bob"), "got {stderr:?}");
    assert!(stderr.contains("not a member"), "got {stderr:?}");
}

/// `seal` and `open` without paths act on every secret.
#[test]
fn seal_and_open_with_no_paths_act_on_every_secret() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("a.env"), b"a1").unwrap();
    std::fs::write(repo.path().join("b.env"), b"b1").unwrap();
    repo.run(&["add", "a.env"]).assert_success();
    repo.run(&["add", "b.env"]).assert_success();

    std::fs::write(repo.path().join("a.env"), b"a2").unwrap();
    std::fs::write(repo.path().join("b.env"), b"b2").unwrap();
    repo.run(&["seal"]).assert_success();

    std::fs::remove_file(repo.path().join("a.env")).unwrap();
    std::fs::remove_file(repo.path().join("b.env")).unwrap();
    repo.run(&["open"]).assert_success();

    assert_eq!(std::fs::read(repo.path().join("a.env")).unwrap(), b"a2");
    assert_eq!(std::fs::read(repo.path().join("b.env")).unwrap(), b"b2");
}

/// Test 28 (gpg): a GPG-only member can `add` and `open`.
#[test]
fn init_with_gpg_key_file() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("init_with_gpg_key_file") else {
        return;
    };
    let fpr = gpg_home.generate_key("Valid <valid@example.invalid>");

    let key_path = repo.path().join("alice.asc");
    std::fs::write(&key_path, gpg_home.export_minimal(&fpr)).unwrap();
    repo.run(&["init", "alice", key_path.to_str().unwrap()])
        .assert_success();
    assert!(repo.path().join(".amaga/users/alice.asc").is_file());

    std::fs::write(repo.path().join("secret.env"), b"hello").unwrap();
    repo.run_with_env(&["add", "secret.env"], &gpg_home.env())
        .assert_success();

    std::fs::remove_file(repo.path().join("secret.env")).unwrap();
    repo.run_with_env(&["open", "secret.env"], &gpg_home.env())
        .assert_success();
    assert_eq!(
        std::fs::read(repo.path().join("secret.env")).unwrap(),
        b"hello"
    );
}

/// Test 29 (gpg): an age member seals without gpg on PATH; the GPG member then opens.
#[cfg(unix)]
#[test]
fn age_member_seals_for_gpg_member_without_gpg() {
    let (repo, _identity_path) = repo_with_alice();
    let Some(gpg_home) = common::GpgHome::new("age_member_seals_for_gpg_member_without_gpg") else {
        return;
    };
    gpg_home.import_secret_key(include_str!(
        "../../core/tests/fixtures/valid_cv25519.secret.asc"
    ));

    // bob: a GPG member, added by writing the file directly.
    std::fs::write(
        repo.path().join(".amaga/users/bob.asc"),
        include_str!("../../core/tests/fixtures/valid_cv25519.asc"),
    )
    .unwrap();
    common::join_default(&repo, "bob");
    // bob reads secrets only once an epoch is wrapped to him.
    repo.run(&["rotate"]).assert_success();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    let bin_dir = tempfile::tempdir().unwrap();
    let git_path = common::find_on_path("git");
    std::os::unix::fs::symlink(&git_path, bin_dir.path().join("git")).unwrap();

    std::fs::write(repo.path().join("secret.env"), b"v2").unwrap();
    repo.run_with_env(
        &["seal", "secret.env"],
        &[("PATH", bin_dir.path().as_os_str())],
    )
    .assert_success();

    // bob opens with gpg: an empty global config means bob has no age identity configured.
    std::fs::remove_file(repo.path().join("secret.env")).unwrap();
    let empty_global = repo.path().join("bob-gitconfig");
    std::fs::write(&empty_global, "").unwrap();
    let mut env = gpg_home.env();
    env.push(("GIT_CONFIG_GLOBAL", empty_global.as_os_str()));
    repo.run_with_env(&["open", "secret.env"], &env)
        .assert_success();
    assert_eq!(
        std::fs::read(repo.path().join("secret.env")).unwrap(),
        b"v2"
    );
}

/// Test 32 (gpg): a gpg failure names the member and writes nothing.
#[test]
fn gpg_decrypt_failure_writes_nothing() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("gpg_decrypt_failure_writes_nothing") else {
        return;
    };
    let fpr = gpg_home.generate_key("Valid <valid@example.invalid>");

    let key_path = repo.path().join("alice.asc");
    let armored = gpg_home.export_minimal(&fpr);
    std::fs::write(&key_path, &armored).unwrap();
    repo.run(&["init", "alice", key_path.to_str().unwrap()])
        .assert_success();

    std::fs::write(repo.path().join("secret.env"), b"hello").unwrap();
    repo.run_with_env(&["add", "secret.env"], &gpg_home.env())
        .assert_success();
    std::fs::remove_file(repo.path().join("secret.env")).unwrap();

    let asc = git_amaga_core::gpg::validate(&armored).unwrap();
    gpg_home.delete_secret_key(&asc.fpr);

    let open = repo.run_with_env(&["open", "secret.env"], &gpg_home.env());
    open.assert_failure();
    let stderr = String::from_utf8_lossy(&open.stderr);
    assert!(stderr.contains("gpg decryption failed"), "got {stderr:?}");
    assert!(stderr.contains(".amaga/epochs/"), "got {stderr:?}");
    assert!(stderr.contains("member alice"), "got {stderr:?}");
    assert!(!repo.path().join("secret.env").exists());
}

/// Test 33 (gpg): a unique email resolves to exactly that key, not the `malice@` substring match.
#[test]
fn init_gpg_key_by_unique_email() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("init_gpg_key_by_unique_email") else {
        return;
    };
    let alice = gpg_home.generate_key("Alice <alice@example.invalid>");
    gpg_home.generate_key("Malice <malice@example.invalid>");

    let init = repo.run_with_env(&["init", "alice", "alice@example.invalid"], &gpg_home.env());
    init.assert_success();

    let stored = std::fs::read_to_string(repo.path().join(".amaga/users/alice.asc")).unwrap();
    assert_eq!(stored, gpg_home.export_minimal(&alice));
    assert_eq!(
        git_amaga_core::gpg::validate(&stored)
            .unwrap()
            .primary_fpr(),
        alice
    );
    let stdout = String::from_utf8_lossy(&init.stdout);
    assert!(stdout.contains(&alice), "got {stdout:?}");
    assert!(
        stdout.contains("Alice <alice@example.invalid>"),
        "got {stdout:?}"
    );
    let audit = std::fs::read_to_string(repo.path().join(".amaga/audit.jsonl")).unwrap();
    assert!(
        audit.contains(&format!("\"gpg_fpr\":\"{alice}\"")),
        "got {audit:?}"
    );
    assert!(
        audit.contains("\"gpg_uid\":\"Alice <alice@example.invalid>\""),
        "got {audit:?}"
    );
}

/// Test 34 (gpg): two keys with one email are refused and listed; nothing is written.
#[test]
fn gpg_lookup_refuses_ambiguous_email() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("gpg_lookup_refuses_ambiguous_email") else {
        return;
    };
    let one = gpg_home.generate_key("Alice One <dup@example.invalid>");
    let two = gpg_home.generate_key("Alice Two <dup@example.invalid>");

    let init = repo.run_with_env(&["init", "alice", "dup@example.invalid"], &gpg_home.env());

    init.assert_failure();
    let stderr = String::from_utf8_lossy(&init.stderr);
    assert!(
        stderr.contains(&one) && stderr.contains(&two),
        "got {stderr:?}"
    );
    assert!(!repo.path().join(".amaga").exists());
}

/// A revoked key cannot be added, so it does not make a shared email ambiguous.
#[test]
fn gpg_lookup_skips_a_revoked_key_under_the_same_email() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("gpg_lookup_skips_a_revoked_key") else {
        return;
    };
    let old = gpg_home.generate_key("Alice Old <dup@example.invalid>");
    gpg_home.revoke_key(&old);
    let new = gpg_home.generate_key("Alice New <dup@example.invalid>");

    repo.run_with_env(&["init", "alice", "dup@example.invalid"], &gpg_home.env())
        .assert_success();

    let stored = std::fs::read_to_string(repo.path().join(".amaga/users/alice.asc")).unwrap();
    assert_eq!(
        git_amaga_core::gpg::validate(&stored)
            .unwrap()
            .primary_fpr(),
        new
    );
}

/// A revoked-only match is reported as such, not as a plain miss.
#[test]
fn gpg_lookup_reports_when_only_a_revoked_key_matches() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("gpg_lookup_reports_only_revoked") else {
        return;
    };
    let old = gpg_home.generate_key("Alice Old <old@example.invalid>");
    gpg_home.revoke_key(&old);

    let init = repo.run_with_env(&["init", "alice", "old@example.invalid"], &gpg_home.env());

    init.assert_failure();
    let stderr = String::from_utf8_lossy(&init.stderr);
    assert!(
        stderr.contains("only revoked, expired or disabled"),
        "got {stderr:?}"
    );
    assert!(!repo.path().join(".amaga").exists());
}

/// A mistyped `.asc` path says the file is missing, not just that the keyring has no match.
#[test]
fn missing_asc_file_says_the_file_does_not_exist() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("missing_asc_file_says_the_file_does_not_exist")
    else {
        return;
    };
    gpg_home.generate_key("Alice <alice@example.invalid>");

    let init = repo.run_with_env(&["init", "alice", "alcie.asc"], &gpg_home.env());

    init.assert_failure();
    let stderr = String::from_utf8_lossy(&init.stderr);
    assert!(stderr.contains("not an existing file"), "got {stderr:?}");
    assert!(!repo.path().join(".amaga").exists());
}

/// Test 35 (gpg): an unknown key is reported as not in the keyring; nothing is written.
#[test]
fn gpg_lookup_unknown_key_errors() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("gpg_lookup_unknown_key_errors") else {
        return;
    };
    gpg_home.generate_key("Alice <alice@example.invalid>");

    let init = repo.run_with_env(&["init", "bob", "bob@example.invalid"], &gpg_home.env());

    init.assert_failure();
    let stderr = String::from_utf8_lossy(&init.stderr);
    assert!(
        stderr.contains("not in your local gpg keyring"),
        "got {stderr:?}"
    );
    assert!(!repo.path().join(".amaga").exists());
}

/// Test 36 (gpg): a third-party certification in the keyring is left out of the stored key.
#[test]
fn gpg_lookup_exports_minimal() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("gpg_lookup_exports_minimal") else {
        return;
    };
    let alice = gpg_home.generate_key("Alice <alice@example.invalid>");
    let signer = gpg_home.generate_key("Signer <signer@example.invalid>");
    gpg_home.certify(&signer, &alice);

    repo.run_with_env(&["init", "alice", &alice], &gpg_home.env())
        .assert_success();

    let stored = std::fs::read_to_string(repo.path().join(".amaga/users/alice.asc")).unwrap();
    git_amaga_core::gpg::validate(&stored).expect("stored key passes verify_bindings");
}

/// Test 37: keygen's stdout is the bare public key; the `user add` line goes to stderr.
#[test]
fn keygen_prints_user_add_line() {
    let repo = Repo::new();
    let identity_path = repo.path().join("identity.txt");

    let keygen = repo.run(&["keygen", identity_path.to_str().unwrap()]);

    keygen.assert_success();
    let key = String::from_utf8_lossy(&keygen.stdout).trim().to_string();
    assert!(key.starts_with("age1") && !key.contains(' '), "got {key:?}");
    let stderr = String::from_utf8_lossy(&keygen.stderr);
    assert!(
        stderr.contains(&format!("git-amaga user add <name> {key}")),
        "got {stderr:?}"
    );
}

/// Test 38 (Unix): with no gpg on PATH, a keyring lookup fails with the gpg-not-found error.
#[cfg(unix)]
#[test]
fn gpg_lookup_without_gpg_errors() {
    let repo = Repo::new();
    let bin_dir = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(common::find_on_path("git"), bin_dir.path().join("git")).unwrap();

    let init = repo.run_with_env(
        &["init", "alice", "alice@example.invalid"],
        &[("PATH", bin_dir.path().as_os_str())],
    );

    init.assert_failure();
    let stderr = String::from_utf8_lossy(&init.stderr);
    assert!(stderr.contains("gpg not found on PATH"), "got {stderr:?}");
    assert!(!repo.path().join(".amaga").exists());
}

fn base_file(repo: &Repo) -> String {
    std::fs::read_to_string(repo.path().join(".git/amaga-base")).unwrap_or_default()
}

/// Two edits sealed in a row need no `--force`: `seal` records the new base.
#[test]
fn seal_after_seal_needs_no_force() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    std::fs::write(repo.path().join("secret.env"), b"v2").unwrap();
    repo.run(&["seal", "secret.env"]).assert_success();
    std::fs::write(repo.path().join("secret.env"), b"v3").unwrap();
    repo.run(&["seal", "secret.env"]).assert_success();
}

/// An in-sync `seal` restores a lost base entry, so a later edit is `Modified`, not `Conflict`.
#[test]
fn insync_seal_restores_a_lost_base() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    std::fs::remove_file(repo.path().join(".git/amaga-base")).unwrap();

    repo.run(&["seal", "secret.env"]).assert_success();
    std::fs::write(repo.path().join("secret.env"), b"v2").unwrap();
    repo.run(&["seal", "secret.env"]).assert_success();
}

/// `add` refuses a symlink and creates no ciphertext.
#[cfg(unix)]
#[test]
fn add_refuses_symlink() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("target.txt"), b"x").unwrap();
    std::os::unix::fs::symlink("target.txt", repo.path().join("secret.env")).unwrap();

    repo.run(&["add", "secret.env"]).assert_failure();
    assert!(!repo.path().join("secret.env.amaga").exists());
}

/// `add` warns when the plaintext path was committed once, then untracked.
#[test]
fn add_warns_when_plaintext_is_in_history() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.git(&["add", "secret.env"]).assert_success();
    repo.git(&["commit", "-m", "oops"]).assert_success();
    repo.git(&["rm", "--cached", "-q", "secret.env"])
        .assert_success();
    repo.git(&["commit", "-m", "untrack"]).assert_success();

    let add = repo.run(&["add", "secret.env"]);
    add.assert_success();
    assert!(String::from_utf8_lossy(&add.stderr).contains("appears in git history"));
    assert!(repo.path().join("secret.env.amaga").exists());
}

/// `seal`, `open` and `close` of `<path>` without a `<path>.amaga` point at `add`, not a raw I/O
/// error.
#[test]
fn explicit_path_without_ciphertext_says_use_add() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("README.md"), b"hi").unwrap();
    for command in ["seal", "open", "close"] {
        let out = repo.run(&[command, "README.md"]);
        out.assert_failure();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("not a managed secret"),
            "{command}: got {stderr:?}"
        );
    }
}

/// `seal` of a file that is not a secret fails before touching `.gitignore`.
#[test]
fn seal_unmanaged_file_does_not_touch_gitignore() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("README.md"), b"hi").unwrap();
    repo.run(&["seal", "README.md"]).assert_failure();

    let gitignore = std::fs::read_to_string(repo.path().join(".gitignore")).unwrap();
    assert!(!gitignore.contains("README"), "got {gitignore:?}");
}

/// A path starting with `:` is a literal path, not pathspec magic: `x.env` being ignored and
/// having `x.env.amaga` in history must not leak onto `:x.env`.
#[cfg(unix)]
#[test]
fn add_treats_a_leading_colon_as_a_literal_path() {
    let (repo, _identity_path) = repo_with_alice();
    let gitignore = repo.path().join(".gitignore");
    let mut contents = std::fs::read_to_string(&gitignore).unwrap();
    contents.push_str("/x.env\n");
    std::fs::write(&gitignore, contents).unwrap();
    std::fs::write(repo.path().join("x.env.amaga"), b"old").unwrap();
    repo.git(&["add", "x.env.amaga"]).assert_success();
    repo.git(&["commit", "-m", "old"]).assert_success();
    repo.git(&["rm", "-q", "x.env.amaga"]).assert_success();
    repo.git(&["commit", "-m", "gone"]).assert_success();

    std::fs::write(repo.path().join(":x.env"), b"v1").unwrap();
    repo.run(&["add", ":x.env"]).assert_success();

    repo.git(&["check-ignore", "-q", "--no-index", "--", "./:x.env"])
        .assert_success();
}

/// A tracked `:x.env` is found even though `x.env` is not tracked.
#[cfg(unix)]
#[test]
fn add_refuses_tracked_plaintext_with_a_leading_colon() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join(":x.env"), b"v1").unwrap();
    repo.git(&["add", "--", "./:x.env"]).assert_success();

    repo.run(&["add", ":x.env"]).assert_failure();
    assert!(!repo.path().join(":x.env.amaga").exists());
}

/// Glob characters are literal: a tracked `abc.env`, also in history, does not make `add a*.env`
/// refuse or warn.
#[cfg(unix)]
#[test]
fn add_treats_glob_characters_as_literal() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("abc.env"), b"tracked").unwrap();
    repo.git(&["add", "abc.env"]).assert_success();
    repo.git(&["commit", "-m", "abc"]).assert_success();

    std::fs::write(repo.path().join("a*.env"), b"v1").unwrap();
    let add = repo.run(&["add", "a*.env"]);
    add.assert_success();
    let stderr = String::from_utf8_lossy(&add.stderr);
    assert!(!stderr.contains("git history"), "got {stderr:?}");
    assert!(repo.path().join("a*.env.amaga").exists());
}

/// Without paths, listed `*.amaga` files that are not valid secret paths are skipped.
#[test]
fn commands_without_paths_skip_invalid_managed_paths() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    let ciphertext = std::fs::read(repo.path().join("secret.env.amaga")).unwrap();
    std::fs::write(repo.path().join("secret.env.amaga.amaga"), &ciphertext).unwrap();
    std::fs::create_dir(repo.path().join("foo")).unwrap();
    std::fs::write(repo.path().join("foo/.amaga"), &ciphertext).unwrap();

    let skipped = "warning: skipping 'secret.env.amaga.amaga'";
    for args in [&["open", "--force"][..], &["seal"], &["status"]] {
        let output = repo.run(args);
        output.assert_success();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(skipped), "{args:?} got {stderr:?}");
    }

    assert_eq!(
        std::fs::read(repo.path().join("secret.env.amaga")).unwrap(),
        ciphertext
    );
    let gitignore = std::fs::read_to_string(repo.path().join(".gitignore")).unwrap();
    assert!(!gitignore.contains("foo"), "got {gitignore:?}");
    assert!(!gitignore.contains("secret.env.amaga"), "got {gitignore:?}");
}

/// An in-sync `open` restores a lost base entry.
#[test]
fn insync_open_restores_a_lost_base() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    std::fs::remove_file(repo.path().join(".git/amaga-base")).unwrap();

    repo.run(&["open", "secret.env"]).assert_success();
    std::fs::write(repo.path().join("secret.env"), b"v2").unwrap();
    repo.run(&["seal", "secret.env"]).assert_success();
}

/// `open` of an `Outdated` file records the base, so a later edit seals without `--force`.
#[test]
fn edit_after_opening_outdated_plaintext_seals_without_force() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    rotate_ciphertext(&repo, b"v2");
    repo.run(&["open", "secret.env"]).assert_success();

    std::fs::write(repo.path().join("secret.env"), b"v3").unwrap();
    repo.run(&["seal", "secret.env"]).assert_success();
}

/// `close` drops the base entry.
#[test]
fn close_drops_the_base_entry() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    assert!(base_file(&repo).contains("secret.env"));

    repo.run(&["close", "secret.env"]).assert_success();
    assert!(!base_file(&repo).contains("secret.env"));
}

/// `open` refuses a plaintext path that is tracked and writes nothing.
#[test]
fn open_refuses_tracked_plaintext() {
    let (repo, _identity_path) = repo_with_alice();

    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    repo.git(&["add", "-f", "secret.env"]).assert_success();
    std::fs::remove_file(repo.path().join("secret.env")).unwrap();

    repo.run(&["open", "secret.env"]).assert_failure();
    assert!(!repo.path().join("secret.env").exists());
}

fn status_stdout(repo: &Repo) -> String {
    let status = repo.run(&["status"]);
    status.assert_success();
    String::from_utf8_lossy(&status.stdout).into_owned()
}

/// `status` exits 1 and prints an `ERROR` line containing `token`.
fn assert_status_error(repo: &Repo, token: &str) {
    let status = repo.run(&["status"]);
    assert_eq!(status.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&status.stdout);
    let error_line = stdout.lines().find(|l| l.starts_with("ERROR "));
    assert!(
        error_line.is_some_and(|l| l.contains(token)),
        "expected an ERROR line with {token:?}, got {stdout:?}"
    );
    let stderr = String::from_utf8_lossy(&status.stderr);
    assert!(
        stderr.contains("status found problems with"),
        "got {stderr:?}"
    );
}

/// `status` prints the members and one `ok` line per healthy secret.
#[test]
fn status_lists_members_and_healthy_secrets() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    let stdout = status_stdout(&repo);
    assert!(stdout.contains("members: alice (age)"), "got {stdout:?}");
    assert!(
        stdout.contains("ok secret.env.amaga: in sync"),
        "got {stdout:?}"
    );
}

/// `status` runs as many git processes for three secrets as for one.
#[cfg(unix)]
#[test]
fn status_runs_git_a_fixed_number_of_times() {
    use std::os::unix::fs::PermissionsExt;

    let (repo, _identity_path) = repo_with_alice();
    let shim = tempfile::tempdir().unwrap();
    let log = shim.path().join("log");
    let script = format!(
        "#!/bin/sh\necho >> '{}'\nexec '{}' \"$@\"\n",
        log.display(),
        common::find_on_path("git").display()
    );
    let git = shim.path().join("git");
    std::fs::write(&git, script).unwrap();
    std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(
        std::iter::once(shim.path().to_path_buf())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let git_runs = || {
        let _ = std::fs::remove_file(&log);
        repo.run_with_env(&["status"], &[("PATH", &path)])
            .assert_success();
        std::fs::read_to_string(&log).unwrap().lines().count()
    };

    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    repo.run(&["add", "a.env"]).assert_success();
    let one = git_runs();
    for name in ["b.env", "c.env"] {
        std::fs::write(repo.path().join(name), b"v").unwrap();
        repo.run(&["add", name]).assert_success();
    }
    assert_eq!(git_runs(), one);
}

/// Test 10: a force-added (tracked) plaintext is a critical error.
#[test]
fn status_flags_force_added_plaintext() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    status_stdout(&repo);
    repo.git(&["add", "-f", "secret.env"]).assert_success();

    assert_status_error(&repo, "CRITICAL plaintext 'secret.env' is tracked");
}

/// A managed plaintext path that is not ignored is critical even when the file does not exist.
#[test]
fn status_flags_unignored_plaintext_path_even_when_closed() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    repo.run(&["close", "secret.env"]).assert_success();
    std::fs::write(repo.path().join(".gitignore"), "").unwrap();

    assert_status_error(&repo, "CRITICAL plaintext 'secret.env' is not ignored");
}

/// Local edits and a changed repository version together are a `Conflict`.
#[test]
fn status_reports_conflict() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    std::fs::write(repo.path().join("secret.env"), b"local").unwrap();
    rotate_ciphertext(&repo, b"theirs");

    assert_status_error(&repo, "conflicts");
}

/// Error lines come before healthy ones, whatever the path order.
#[test]
fn status_lists_problems_first() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    std::fs::write(repo.path().join("z.env"), b"z").unwrap();
    repo.run(&["add", "a.env"]).assert_success();
    repo.run(&["add", "z.env"]).assert_success();
    std::fs::write(repo.path().join("z.env"), b"edited").unwrap();

    let status = repo.run(&["status"]);
    let stdout = String::from_utf8_lossy(&status.stdout);
    let error = stdout.find("ERROR z.env.amaga").expect("error line");
    let ok = stdout.find("ok a.env.amaga").expect("ok line");
    assert!(error < ok, "got {stdout:?}");
}

/// An undecryptable secret is an error that names the file.
#[test]
fn status_names_undecryptable_secret() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    let cipher_path = repo.path().join("secret.env.amaga");
    let mut bytes = std::fs::read(&cipher_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&cipher_path, &bytes).unwrap();

    assert_status_error(&repo, "secret.env.amaga");
    let stdout = String::from_utf8_lossy(&repo.run(&["status"]).stdout).into_owned();
    assert!(!stdout.contains("cannot decrypt"), "got {stdout:?}");
    assert_eq!(
        stdout.matches("secret.env.amaga").count(),
        1,
        "got {stdout:?}"
    );
    assert!(stdout.contains("decryption error"), "got {stdout:?}");
}

/// A secret under an epoch that is no longer current is stale until `rotate`.
#[test]
fn status_reports_stale_recipients() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    repo.commit_all("add secret");
    repo.run(&["rotate"]).assert_success();
    repo.git(&["checkout", "HEAD", "--", "secret.env.amaga"])
        .assert_success();

    assert_status_error(&repo, "run git-amaga rotate");
}

/// `NEEDS ROTATION` is only a warning: exit 0.
#[test]
fn status_warns_about_exposure_with_exit_zero() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    let mut header = git_amaga_core::secret::next_header(
        None,
        false,
        &git_amaga_core::secret::Recipients::new(),
    );
    header
        .exposed_to
        .insert("charlie".into(), Default::default());
    let ciphertext = common::encrypt_to_current_epoch(&repo, &header, b"v1");
    std::fs::write(repo.path().join("secret.env.amaga"), ciphertext).unwrap();

    let stdout = status_stdout(&repo);
    assert!(
        stdout.contains("WARN secret.env.amaga: NEEDS ROTATION: exposed to charlie"),
        "got {stdout:?}"
    );
}

/// A `*.amaga` whose `text` attribute is not unset (git could rewrite line endings) is an error.
#[test]
fn status_flags_text_attribute_on_amaga_files() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    std::fs::write(repo.path().join(".gitattributes"), "").unwrap();

    assert_status_error(&repo, "`text` attribute");
}

/// `status` needs a valid membership and an identity that matches a member.
#[test]
fn status_requires_valid_users_and_an_identity() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join(".amaga/users/junk.xyz"), "").unwrap();
    let status = repo.run(&["status"]);
    assert_eq!(status.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&status.stderr).contains("junk.xyz"));

    std::fs::remove_file(repo.path().join(".amaga/users/junk.xyz")).unwrap();
    repo.git(&["config", "--global", "--unset", "amaga.identity"])
        .assert_success();
    let status = repo.run(&["status"]);
    assert_eq!(status.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&status.stderr).contains("not a member"));
}

/// `status` lists an unmerged secret whose path git would C-quote (non-ASCII).
#[test]
fn status_lists_unmerged_non_ascii_secret() {
    let repo = repo_with_unmerged_secret("sé.env");

    let status = repo.run(&["status"]);
    assert_eq!(status.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        stdout.contains("ERROR sé.env.amaga: unmerged"),
        "got {stdout:?}"
    );
}

/// An unmerged `*.amaga` that was deleted from the worktree is still reported.
#[test]
fn status_lists_unmerged_secret_missing_from_worktree() {
    let repo = repo_with_unmerged_secret("a.env");
    std::fs::remove_file(repo.path().join("a.env.amaga")).unwrap();

    assert_status_error(&repo, "a.env.amaga: unmerged");
}

/// An unreadable plaintext is reported for its secret without hiding other secrets' findings.
#[test]
fn status_reports_io_errors_per_secret() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    std::fs::write(repo.path().join("b.env"), b"b").unwrap();
    repo.run(&["add", "a.env"]).assert_success();
    repo.run(&["add", "b.env"]).assert_success();
    std::fs::remove_file(repo.path().join("a.env")).unwrap();
    std::fs::create_dir(repo.path().join("a.env")).unwrap();
    repo.git(&["add", "-f", "b.env"]).assert_success();

    let status = repo.run(&["status"]);
    assert_eq!(status.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        stdout.contains("ERROR a.env.amaga: 'a.env' is not a regular file"),
        "got {stdout:?}"
    );
    assert!(
        stdout.contains("CRITICAL plaintext 'b.env' is tracked"),
        "got {stdout:?}"
    );
}

/// Stale means a different key set: a removed or replaced key is stale, a renamed member is not.
#[test]
fn status_stale_compares_key_sets_not_names() {
    let (repo, _identity_path) = repo_with_alice();
    let bob = age::x25519::Identity::generate().to_public();
    let bob_file = repo.path().join(".amaga/users/bob.txt");
    std::fs::write(&bob_file, format!("{bob}\n")).unwrap();
    common::join_default(&repo, "bob");
    repo.run(&["rotate"]).assert_success();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    assert!(status_stdout(&repo).contains("ok secret.env.amaga"));

    let robert_file = repo.path().join(".amaga/users/robert.txt");
    std::fs::rename(&bob_file, &robert_file).unwrap();
    common::join_default(&repo, "robert");
    assert!(status_stdout(&repo).contains("ok secret.env.amaga"));

    let other = age::x25519::Identity::generate().to_public();
    std::fs::write(&robert_file, format!("{other}\n")).unwrap();
    assert_status_error(&repo, "run git-amaga rotate");

    std::fs::remove_file(&robert_file).unwrap();
    assert_status_error(&repo, "run git-amaga rotate");
}

/// Test 25: two branches that each `add` a secret merge without a `.gitignore` conflict, and
/// both plaintexts stay ignored.
#[test]
fn parallel_adds_merge_cleanly() {
    let (repo, _identity_path) = repo_with_alice();
    repo.git(&["add", ".gitattributes", ".gitignore", ".amaga"])
        .assert_success();
    repo.git(&["commit", "-m", "init"]).assert_success();
    let base_branch = String::from_utf8(repo.git(&["rev-parse", "--abbrev-ref", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    repo.git(&["checkout", "-b", "other"]).assert_success();
    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    repo.run(&["add", "a.env"]).assert_success();
    repo.git(&["add", ".gitignore", "a.env.amaga"])
        .assert_success();
    repo.git(&["commit", "-m", "add a"]).assert_success();

    repo.git(&["checkout", &base_branch]).assert_success();
    std::fs::write(repo.path().join("b.env"), b"b").unwrap();
    repo.run(&["add", "b.env"]).assert_success();
    repo.git(&["add", ".gitignore", "b.env.amaga"])
        .assert_success();
    repo.git(&["commit", "-m", "add b"]).assert_success();

    repo.git(&["merge", "--no-edit", "other"]).assert_success();
    repo.git(&["check-ignore", "-q", "a.env"]).assert_success();
    repo.git(&["check-ignore", "-q", "b.env"]).assert_success();
    let stdout = status_stdout(&repo);
    assert!(stdout.contains("ok a.env.amaga"), "got {stdout:?}");
    assert!(stdout.contains("ok b.env.amaga"), "got {stdout:?}");
}

/// `remove` deletes only the `.amaga` file and its base entry: the plaintext and its ignore entry
/// stay, and the event is audited.
#[test]
fn remove_deletes_ciphertext_and_keeps_plaintext_and_ignore_entry() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    std::fs::write(repo.path().join("b.env"), b"b").unwrap();
    repo.run(&["add", "a.env", "b.env"]).assert_success();
    let gitignore = std::fs::read_to_string(repo.path().join(".gitignore")).unwrap();

    repo.run(&["remove", "a.env"]).assert_success();

    assert!(!repo.path().join("a.env.amaga").exists());
    assert!(repo.path().join("b.env.amaga").exists());
    assert_eq!(std::fs::read(repo.path().join("a.env")).unwrap(), b"a");
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".gitignore")).unwrap(),
        gitignore
    );
    repo.git(&["check-ignore", "-q", "a.env"]).assert_success();
    let base = base_file(&repo);
    assert!(!base.contains("a.env"), "got {base:?}");
    assert!(base.contains("b.env"), "got {base:?}");
    let audit = std::fs::read_to_string(repo.path().join(".amaga/audit.jsonl")).unwrap();
    let last = audit.lines().last().unwrap();
    assert!(
        last.contains("\"event\":\"secret.removed\""),
        "got {last:?}"
    );
    assert!(last.contains("\"path\":\"a.env\""), "got {last:?}");
}

/// `remove` of an unmanaged path fails, and nothing named alongside it is removed.
#[test]
fn remove_refuses_unmanaged_path_and_removes_nothing() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    repo.run(&["add", "a.env"]).assert_success();

    let remove = repo.run(&["remove", "a.env", "missing.env"]);
    remove.assert_failure();
    assert!(String::from_utf8_lossy(&remove.stderr).contains("missing.env"));
    assert!(repo.path().join("a.env.amaga").exists());
}

/// Test 22: after a teammate pulls a `remove`, their plaintext is still ignored.
#[test]
fn remove_keeps_teammates_plaintext_ignored() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"v1").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    repo.commit_all("add secret");

    let clones = tempfile::tempdir().unwrap();
    let source = repo.path().to_str().unwrap();
    repo.git_in(clones.path(), &["clone", "-q", source, "mate"])
        .assert_success();
    let mate = clones.path().join("mate");
    repo.run_in(&mate, &["open", "secret.env"]).assert_success();
    repo.git_in(&mate, &["check-ignore", "-q", "secret.env"])
        .assert_success();

    repo.run(&["remove", "secret.env"]).assert_success();
    repo.commit_all("remove secret");
    repo.git_in(&mate, &["pull", "-q", "--ff-only"])
        .assert_success();

    assert!(!mate.join("secret.env.amaga").exists());
    assert_eq!(std::fs::read(mate.join("secret.env")).unwrap(), b"v1");
    repo.git_in(&mate, &["check-ignore", "-q", "secret.env"])
        .assert_success();
}

/// `rotate`, `user add`, `user remove` and `remove` refuse while a `*.amaga` is unmerged.
#[test]
fn membership_commands_refuse_during_amaga_merge_conflict() {
    let repo = repo_with_unmerged_secret("a.env");
    // A second member, so that `user remove alice` is not refused as the last member.
    let bob = age::x25519::Identity::generate().to_public();
    std::fs::write(repo.path().join(".amaga/users/bob.txt"), format!("{bob}\n")).unwrap();
    let carol = age::x25519::Identity::generate().to_public().to_string();

    for args in [
        vec!["rotate"],
        vec!["user", "add", "carol", &carol],
        vec!["user", "remove", "bob"],
        vec!["remove", "a.env"],
    ] {
        let output = repo.run(&args);
        output.assert_failure();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("unmerged"), "{args:?} gave {stderr:?}");
    }
    assert!(!repo.path().join(".amaga/users/carol.txt").exists());
    assert!(repo.path().join(".amaga/users/bob.txt").exists());
    assert!(repo.path().join("a.env.amaga").exists());
}

/// `remove` needs the plaintext open and in sync, so the user keeps a copy; nothing is removed
/// when any path is refused.
#[test]
fn remove_refuses_closed_and_modified_plaintext() {
    let (repo, _identity_path) = repo_with_alice();
    for name in ["a.env", "b.env"] {
        std::fs::write(repo.path().join(name), b"v1").unwrap();
        repo.run(&["add", name]).assert_success();
    }
    repo.run(&["close", "a.env"]).assert_success();

    let closed = repo.run(&["remove", "b.env", "a.env"]);
    closed.assert_failure();
    assert!(String::from_utf8_lossy(&closed.stderr).contains("a.env"));
    assert!(repo.path().join("a.env.amaga").exists());
    assert!(repo.path().join("b.env.amaga").exists());

    repo.run(&["open", "a.env"]).assert_success();
    std::fs::write(repo.path().join("a.env"), b"edited").unwrap();
    repo.run(&["remove", "a.env"]).assert_failure();
    assert!(repo.path().join("a.env.amaga").exists());

    repo.run(&["seal", "a.env"]).assert_success();
    repo.run(&["remove", "a.env", "b.env"]).assert_success();
    assert!(!repo.path().join("a.env.amaga").exists());
    assert_eq!(std::fs::read(repo.path().join("a.env")).unwrap(), b"edited");
}

/// A `.amaga` that `remove` cannot decrypt is refused with the way out.
#[test]
fn remove_unreadable_secret_points_to_git_rm() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    repo.run(&["add", "a.env"]).assert_success();
    std::fs::write(repo.path().join("a.env.amaga"), b"garbage").unwrap();

    let remove = repo.run(&["remove", "a.env"]);
    remove.assert_failure();
    let stderr = String::from_utf8_lossy(&remove.stderr);
    assert!(stderr.contains("git rm a.env.amaga"), "got {stderr:?}");
    assert!(repo.path().join("a.env.amaga").exists());
}

/// Naming a secret twice (plaintext and `.amaga` form) removes and audits it once.
#[test]
fn remove_dedupes_paths() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    repo.run(&["add", "a.env"]).assert_success();

    repo.run(&["remove", "a.env", "a.env.amaga"])
        .assert_success();

    let audit = std::fs::read_to_string(repo.path().join(".amaga/audit.jsonl")).unwrap();
    assert_eq!(audit.matches("secret.removed").count(), 1, "got {audit:?}");
}

/// Test 45 (gpg, Unix only): a GPG member runs gpg `--decrypt` once per command, whatever the
/// number of secrets.
#[cfg(unix)]
#[test]
fn one_gpg_decrypt_per_command() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("one_gpg_decrypt_per_command") else {
        return;
    };
    let fpr = gpg_home.generate_key("Valid <valid@example.invalid>");
    let key_path = repo.path().join("alice.asc");
    std::fs::write(&key_path, gpg_home.export_minimal(&fpr)).unwrap();
    repo.run(&["init", "alice", key_path.to_str().unwrap()])
        .assert_success();
    for name in ["a.env", "b.env", "c.env"] {
        std::fs::write(repo.path().join(name), name).unwrap();
        repo.run_with_env(&["add", name], &gpg_home.env())
            .assert_success();
        std::fs::remove_file(repo.path().join(name)).unwrap();
    }

    for command in ["open", "status"] {
        let (bin_dir, path) = gpg_wrapper(None);
        let mut env = gpg_home.env();
        env.push(("PATH", path.as_os_str()));
        repo.run_with_env(&[command], &env).assert_success();
        let (count, logged) = gpg_decrypts(&bin_dir);
        assert_eq!(count, 1, "{command} ran gpg as: {logged}");
    }

    // A current epoch that cannot be unwrapped is tried once, not once per secret.
    let (bin_dir, path) = gpg_wrapper(Some(0));
    let mut env = gpg_home.env();
    env.push(("PATH", path.as_os_str()));
    let rotate = repo.run_with_env(&["rotate"], &env);
    rotate.assert_failure();
    let (count, logged) = gpg_decrypts(&bin_dir);
    assert_eq!(count, 1, "a failing rotate ran gpg as: {logged}");
    // The epoch failure aborts the command; it is not listed once per secret.
    let stderr = String::from_utf8_lossy(&rotate.stderr);
    assert!(!stderr.contains("cannot re-encrypt"), "got {stderr:?}");
    assert!(stderr.contains(".amaga/epochs/"), "got {stderr:?}");
}

/// A gpg on PATH that logs its arguments, and exits 2 on every `--decrypt` after the first
/// `succeed_first` ones (`None`: never fails). Returns its directory and a PATH using it.
#[cfg(unix)]
fn gpg_wrapper(succeed_first: Option<usize>) -> (tempfile::TempDir, std::ffi::OsString) {
    use std::os::unix::fs::PermissionsExt;
    let bin_dir = tempfile::tempdir().unwrap();
    let log = bin_dir.path().join("gpg.log");
    let fail = succeed_first.map_or(String::new(), |n| {
        format!(
            "case \"$*\" in *--decrypt*) [ \"$(grep -c -e --decrypt '{}')\" -gt {n} ] && exit 2;; esac\n",
            log.display()
        )
    });
    let wrapper = bin_dir.path().join("gpg");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\n{fail}exec '{}' \"$@\"\n",
            log.display(),
            common::find_on_path("gpg").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(
        std::iter::once(bin_dir.path().to_path_buf())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    (bin_dir, path)
}

/// How many `--decrypt` calls the wrapper saw, and its whole log.
#[cfg(unix)]
fn gpg_decrypts(bin_dir: &tempfile::TempDir) -> (usize, String) {
    let logged = std::fs::read_to_string(bin_dir.path().join("gpg.log")).unwrap();
    (
        logged.lines().filter(|l| l.contains("--decrypt")).count(),
        logged,
    )
}

/// Test 45 (gpg, Unix only): an older epoch that fails to unwrap is tried once, and every secret
/// under it reports it.
#[cfg(unix)]
#[test]
fn failed_older_epoch_is_unwrapped_once() {
    let repo = Repo::new();
    let Some(gpg_home) = common::GpgHome::new("failed_older_epoch_is_unwrapped_once") else {
        return;
    };
    let fpr = gpg_home.generate_key("Valid <valid@example.invalid>");
    let key_path = repo.path().join("alice.asc");
    std::fs::write(&key_path, gpg_home.export_minimal(&fpr)).unwrap();
    repo.run(&["init", "alice", key_path.to_str().unwrap()])
        .assert_success();
    let gpg_env = gpg_home.env();
    for name in ["a.env", "b.env"] {
        std::fs::write(repo.path().join(name), name).unwrap();
        repo.run_with_env(&["add", name], &gpg_env).assert_success();
    }
    repo.commit_all("add secrets");
    let old_epoch = common::current_epoch_id(&repo, "default");
    repo.run_with_env(&["rotate"], &gpg_env).assert_success();
    repo.git(&["checkout", "HEAD", "--", "a.env.amaga", "b.env.amaga"])
        .assert_success();

    // The current epoch unwraps; the older one then fails.
    let (bin_dir, path) = gpg_wrapper(Some(1));
    let mut env = gpg_home.env();
    env.push(("PATH", path.as_os_str()));
    let status = repo.run_with_env(&["status"], &env);

    assert_eq!(status.status.code(), Some(1));
    let (count, logged) = gpg_decrypts(&bin_dir);
    assert_eq!(count, 2, "gpg ran as: {logged}");
    let stdout = String::from_utf8_lossy(&status.stdout);
    for name in ["a.env.amaga", "b.env.amaga"] {
        let line = stdout
            .lines()
            .find(|l| l.starts_with(&format!("ERROR {name}:")))
            .unwrap_or_else(|| panic!("no error line for {name}: {stdout:?}"));
        assert!(line.contains(&old_epoch), "got {line:?}");
    }
}

/// Test 46: with the `age` crate alone, an epoch file and a secret decrypt as the escape hatch
/// in plan section 4 describes.
#[test]
fn epoch_and_secret_are_plain_age() {
    use std::io::Read;
    use std::str::FromStr;

    fn age_decrypt(ciphertext: &[u8], identity: &dyn age::Identity) -> Vec<u8> {
        let decryptor = age::Decryptor::new_buffered(ciphertext).unwrap();
        let mut reader = decryptor.decrypt(std::iter::once(identity)).unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        out
    }
    // `tail -n +2`
    fn drop_first_line(payload: &[u8]) -> &[u8] {
        let newline = payload.iter().position(|&b| b == b'\n').unwrap();
        &payload[newline + 1..]
    }

    let (repo, identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"hello\x00world").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();

    let alice = common::load_identity(&identity_path);
    let epoch_file = format!(
        ".amaga/epochs/{}.age",
        common::current_epoch_id(&repo, "default")
    );
    let epoch_payload = age_decrypt(
        &std::fs::read(repo.path().join(epoch_file)).unwrap(),
        &alice,
    );
    let epoch_key = String::from_utf8(drop_first_line(&epoch_payload).to_vec()).unwrap();
    let epoch_identity = age::x25519::Identity::from_str(epoch_key.trim()).unwrap();
    let secret_payload = age_decrypt(
        &std::fs::read(repo.path().join("secret.env.amaga")).unwrap(),
        &epoch_identity,
    );
    assert_eq!(drop_first_line(&secret_payload), b"hello\x00world");
}

/// Test 47: a tampered epoch file fails `open` and `rotate`, names the file, and writes nothing.
#[test]
fn tampered_epoch_file_fails_and_writes_nothing() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::write(repo.path().join("secret.env"), b"hello").unwrap();
    repo.run(&["add", "secret.env"]).assert_success();
    std::fs::remove_file(repo.path().join("secret.env")).unwrap();
    let epoch_name = format!(
        ".amaga/epochs/{}.age",
        common::current_epoch_id(&repo, "default")
    );
    let epoch_path = repo.path().join(&epoch_name);
    let mut bytes = std::fs::read(&epoch_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&epoch_path, &bytes).unwrap();
    let secret_before = std::fs::read(repo.path().join("secret.env.amaga")).unwrap();
    let audit_before = std::fs::read(repo.path().join(".amaga/audit.jsonl")).unwrap();

    for command in ["open", "rotate"] {
        let output = repo.run(&[command]);
        output.assert_failure();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(&epoch_name), "{command}: got {stderr:?}");
    }

    assert!(!repo.path().join("secret.env").exists());
    assert_eq!(
        std::fs::read(repo.path().join("secret.env.amaga")).unwrap(),
        secret_before
    );
    assert_eq!(
        std::fs::read(repo.path().join(".amaga/audit.jsonl")).unwrap(),
        audit_before
    );
    assert_eq!(std::fs::read(&epoch_path).unwrap(), bytes);
    assert_eq!(
        git_amaga_core::epoch::list(repo.path()).unwrap().len(),
        1,
        "rotate must not write a new epoch"
    );
}

/// Test 48: a repository without `.amaga/partitions/default/current-epoch` (an older one) is an error that names it.
#[test]
fn repository_without_current_epoch_errors() {
    let (repo, _identity_path) = repo_with_alice();
    std::fs::remove_file(repo.path().join(".amaga/partitions/default/current-epoch")).unwrap();

    let status = repo.run(&["status"]);
    assert_eq!(status.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&status.stderr);
    assert!(stderr.contains("current-epoch"), "got {stderr:?}");
}

/// Test 41: two branches that each `rotate` conflict on `current-epoch`; every command refuses
/// until it is resolved, then `rotate` finishes the job.
#[test]
fn parallel_rotations_conflict_on_current_epoch() {
    let (repo, _identity_path) = repo_with_alice();
    repo.commit_all("init");
    let main = String::from_utf8(repo.git(&["rev-parse", "--abbrev-ref", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    repo.git(&["checkout", "-b", "other"]).assert_success();
    repo.run(&["rotate"]).assert_success();
    std::fs::write(repo.path().join("a.env"), b"a").unwrap();
    repo.run(&["add", "a.env"]).assert_success();
    repo.commit_all("rotate and add a secret");
    // `main` does not ignore the plaintext, so it must not stay in the work tree.
    std::fs::remove_file(repo.path().join("a.env")).unwrap();

    repo.git(&["checkout", &main]).assert_success();
    repo.run(&["rotate"]).assert_success();
    repo.commit_all("rotate");
    repo.git(&["merge", "--no-edit", "other"]).assert_failure();

    std::fs::write(repo.path().join("b.env"), b"b").unwrap();
    let carol = age::x25519::Identity::generate().to_public().to_string();
    let commands: [&[&str]; 8] = [
        &["status"],
        &["rotate"],
        &["open"],
        &["seal"],
        &["add", "b.env"],
        &["user", "add", "carol", &carol],
        &["user", "remove", "alice"],
        &["close"],
    ];
    for args in commands {
        let output = repo.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(".amaga/partitions/default/current-epoch"),
            "{args:?}: {stderr:?}"
        );
        assert!(
            stderr.contains("git checkout --ours"),
            "{args:?}: {stderr:?}"
        );
    }

    repo.git(&[
        "checkout",
        "--ours",
        "--",
        ".amaga/partitions/default/current-epoch",
    ])
    .assert_success();
    repo.git(&["add", ".amaga/partitions/default/current-epoch"])
        .assert_success();
    assert_status_error(&repo, "run git-amaga rotate");
    repo.run(&["rotate"]).assert_success();
    status_stdout(&repo);
}

/// A secret under an older epoch whose file cannot be unwrapped reports that epoch problem for
/// every affected secret, not "no matching keys".
#[test]
fn unreadable_older_epoch_is_reported_for_every_secret_under_it() {
    let (repo, _identity_path) = repo_with_alice();
    for name in ["a.env", "b.env"] {
        std::fs::write(repo.path().join(name), name).unwrap();
        repo.run(&["add", name]).assert_success();
    }
    repo.commit_all("add secrets");
    let old_epoch = common::current_epoch_id(&repo, "default");
    repo.run(&["rotate"]).assert_success();
    repo.git(&["checkout", "HEAD", "--", "a.env.amaga", "b.env.amaga"])
        .assert_success();
    let epoch_path = repo.path().join(format!(".amaga/epochs/{old_epoch}.age"));
    let mut bytes = std::fs::read(&epoch_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&epoch_path, bytes).unwrap();

    let status = repo.run(&["status"]);
    assert_eq!(status.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&status.stdout);
    for name in ["a.env.amaga", "b.env.amaga"] {
        let line = stdout
            .lines()
            .find(|l| l.starts_with(&format!("ERROR {name}:")))
            .unwrap_or_else(|| panic!("no error line for {name}: {stdout:?}"));
        assert!(line.contains(&old_epoch), "got {line:?}");
    }
}

#[test]
fn version_flag_prints_the_package_version() {
    let repo = Repo::new();

    let output = repo.run(&["--version"]);

    output.assert_success();
    assert!(String::from_utf8_lossy(&output.stdout).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn a_closed_stdout_is_not_a_crash() {
    let (repo, _identity) = repo_with_alice();

    let output = repo.run_with_closed_stdout(&["status"]);

    output.assert_success();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.is_empty(), "{stderr}");
}

#[test]
fn a_refused_secret_stops_open_seal_and_close_before_anything_is_written() {
    let (repo, _identity) = repo_with_alice();
    let path = |name: &str| repo.path().join(name);
    std::fs::write(path("a.env"), b"a1").unwrap();
    std::fs::write(path("b.env"), b"b1").unwrap();
    repo.run(&["add", "a.env", "b.env"]).assert_success();

    std::fs::write(path("b.env"), b"b2").unwrap();
    repo.run(&["close"]).assert_failure();
    assert!(path("a.env").is_file());

    std::fs::remove_file(path("a.env")).unwrap();
    repo.run(&["open"]).assert_failure();
    assert!(!path("a.env").exists());

    // a.env is edited; b.env is edited on both sides.
    std::fs::write(path("b.env"), b"b1").unwrap();
    repo.run(&["open"]).assert_success();
    let theirs = rotate_ciphertext(&repo, b"b3");
    std::fs::write(path("b.env.amaga"), theirs).unwrap();
    std::fs::write(path("b.env"), b"b2").unwrap();
    std::fs::write(path("a.env"), b"a2").unwrap();
    let before = std::fs::read(path("a.env.amaga")).unwrap();
    repo.run(&["seal"]).assert_failure();
    assert_eq!(std::fs::read(path("a.env.amaga")).unwrap(), before);
}

#[test]
fn a_folder_argument_means_every_secret_in_it() {
    let (repo, _identity) = repo_with_alice();
    let path = |name: &str| repo.path().join(name);
    std::fs::create_dir_all(path("prod/db")).unwrap();
    std::fs::create_dir(path("prod-old")).unwrap();
    let all = ["prod/a.env", "prod/db/b.env", "prod-old/c.env", "d.env"];
    for name in all {
        std::fs::write(path(name), name).unwrap();
    }
    let add: Vec<&str> = std::iter::once("add").chain(all).collect();
    repo.run(&add).assert_success();
    repo.run(&["close"]).assert_success();
    let opened = || all.map(|name| path(name).exists());

    // A secret named next to its folder is opened once.
    let open = repo.run(&["open", "prod", "prod/a.env"]);
    open.assert_success();
    let stdout = String::from_utf8_lossy(&open.stdout).into_owned();
    assert_eq!(stdout, "opened prod/a.env\nopened prod/db/b.env\n");
    assert_eq!(opened(), [true, true, false, false]);

    repo.run_in(&path("prod/db"), &["close", "."])
        .assert_success();
    assert_eq!(opened(), [true, false, false, false]);
    repo.run(&["open", "."]).assert_success();
    assert_eq!(opened(), [true; 4]);

    std::fs::create_dir(path("empty")).unwrap();
    let empty = repo.run(&["open", "empty"]);
    empty.assert_failure();
    assert!(String::from_utf8_lossy(&empty.stderr).contains("no managed secret in 'empty'"));
}

#[test]
fn diff_shows_unsealed_edits_and_writes_nothing() {
    let (repo, _identity) = repo_with_alice();
    let path = |name: &str| repo.path().join(name);
    for name in ["a.env", "b.env", "c.env"] {
        std::fs::write(path(name), "x=1\n").unwrap();
    }
    repo.run(&["add", "a.env", "b.env", "c.env"])
        .assert_success();
    assert!(repo.run(&["diff"]).assert_success().stdout.is_empty());
    std::fs::write(path("a.env"), "x=2\n").unwrap();
    std::fs::write(path("b.env"), b"\xff").unwrap();
    std::fs::remove_file(path("c.env")).unwrap();
    let files = || std::fs::read_dir(repo.path()).unwrap().count();
    let before = files();

    let diff = repo.run(&["diff"]);

    diff.assert_success();
    assert_eq!(
        String::from_utf8_lossy(&diff.stdout),
        "--- a.env.amaga\n+++ a.env\n@@ -1 +1 @@\n-x=1\n+x=2\nb.env: binary contents differ\n"
    );
    assert_eq!(files(), before);
    let one = repo.run(&["diff", "b.env"]);
    assert_eq!(
        String::from_utf8_lossy(&one.stdout),
        "b.env: binary contents differ\n"
    );
}

#[cfg(unix)]
#[test]
fn bash_completes_git_amaga_subcommands() {
    let repo = Repo::new();
    let script = repo.run(&["completions", "bash"]);
    script.assert_success();
    let path = repo.path().join("completions.bash");
    std::fs::write(&path, &script.stdout).unwrap();
    let complete = r#"
        source "$1"; shift
        COMP_WORDS=("$@"); COMP_CWORD=$(($# - 1))
        _git_amaga
        echo "${COMPREPLY[*]}"
    "#;

    for (words, expected) in [
        (["git", "amaga", "comp"].as_slice(), "completions"),
        (&["git", "amaga", "user", "add"], "add add-key"),
        (&["git", "amaga", "partition", "cr"], "create"),
    ] {
        let mut args = vec!["--norc", "-c", complete, "bash", path.to_str().unwrap()];
        args.extend(words);
        let output = repo.run_tool("bash", &args, &[]);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert_eq!(stdout.trim(), expected, "{words:?}: {output:?}");
    }
}
