//! The commands that only read: `user list` and `partition list` (ADR-0020).

mod common;

use std::process::Output;

use common::{OutputExt, Repo, repo_with_alice, run_as, second_identity};

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The public key in `.amaga/users/<name>.txt`.
fn key_of(repo: &Repo, name: &str) -> String {
    let path = repo.path().join(format!(".amaga/users/{name}.txt"));
    std::fs::read_to_string(path).unwrap().trim().to_string()
}

#[test]
fn user_list_shows_keys_partitions_and_the_caller() {
    let (repo, _identity) = repo_with_alice();
    let (bob_key, bob_config) = second_identity(&repo, "bob");
    let (_, stranger_config) = second_identity(&repo, "stranger");
    repo.run(&["user", "add", "bob", &bob_key]).assert_success();
    repo.run(&["partition", "create", "prod", "alice"])
        .assert_success();
    let alice_key = key_of(&repo, "alice");
    let expected = |alice: &str, bob: &str| {
        format!(
            "alice{alice}: default, prod\n  age {alice_key}\nbob{bob}: default\n  age {bob_key}\n"
        )
    };

    let list = repo.run(&["user", "list"]);
    list.assert_success();
    assert_eq!(stdout(&list), expected(" (you)", ""));

    let list = run_as(&repo, &bob_config, &["user", "list"]);
    assert_eq!(stdout(&list), expected("", " (you)"));

    let list = run_as(&repo, &stranger_config, &["user", "list"]);
    list.assert_success();
    assert_eq!(stdout(&list), expected("", ""));
}

#[test]
fn user_list_shows_a_gpg_key() {
    let (repo, _identity) = repo_with_alice();
    let asc = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../core/tests/fixtures/valid_cv25519.asc"
    );
    repo.run(&["user", "add", "carol", asc]).assert_success();

    let list = stdout(&repo.run(&["user", "list"]));

    assert!(list.contains("carol: default\n  gpg "), "{list}");
    assert!(list.contains("\"Valid <valid@example.invalid>\""), "{list}");
}

#[test]
fn partition_list_shows_members_and_secrets_without_a_key() {
    let (repo, _identity) = repo_with_alice();
    let (_, stranger_config) = second_identity(&repo, "stranger");
    repo.run(&["partition", "create", "prod", "alice"])
        .assert_success();
    std::fs::create_dir(repo.path().join("sub")).unwrap();
    for (name, partition) in [("a.env", "default"), ("sub/b.env", "prod")] {
        std::fs::write(repo.path().join(name), name).unwrap();
        repo.run(&["add", "--partition", partition, name])
            .assert_success();
    }

    let list = run_as(&repo, &stranger_config, &["partition", "list"]);
    list.assert_success();
    assert_eq!(
        stdout(&list),
        "default: alice\n  a.env.amaga\nprod: alice\n  sub/b.env.amaga\n"
    );

    let list = repo.run_in(&repo.path().join("sub"), &["partition", "list"]);
    assert!(stdout(&list).contains("  ../a.env.amaga\n"));
}

#[test]
fn partition_list_warns_about_a_secret_without_a_label() {
    let (repo, _identity) = repo_with_alice();
    std::fs::write(repo.path().join("broken.env.amaga"), "not age").unwrap();

    let list = repo.run(&["partition", "list"]);

    list.assert_success();
    let stderr = String::from_utf8_lossy(&list.stderr);
    assert!(stderr.contains("skipping 'broken.env.amaga'"), "{stderr}");
}
