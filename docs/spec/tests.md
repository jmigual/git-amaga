# Test list

Part of the [git-amaga plan](../adrs/plan.md); section numbers are the plan's.

## 11. Tests

**Unit tests** (beside the code):
- `next_header`: every row of 6.1, including a re-added user, a rename where the same key now sits under a new name, and a rewrite under the same epoch (adds nothing).
- `plaintext_state`: every row of 6.2.
- Header parsing rejects missing `\n`, unknown fields (including 0.1.0's `recipients`), and `v != 2` (a 0.1.0 header gives `UnsupportedVersion(1)`).
- Epochs (5.6): generate, wrap to two X25519 members and unwrap with each, `members` preserved; a third identity gets `NoMatchingKeys`; a body whose public key differs from the file name, or with zero or two key lines, is `EpochInvalid`; the pointer parses with CRLF, garbage is `EpochInvalid`, a missing pointer is `NoEpoch`; listing ignores names that are not `<age1…>.age`; an epoch wrapped to X25519 + `pgp` unwraps with the x25519 identity alone.
- `dismiss` selection: no `--user` dismisses every name; named users are removed only where present; a secret under an older epoch keeps the exposure its epoch change adds for names not dismissed.
- Label (5.2): a secret encrypted with `Label("production")` gives `label_of` = `production` and decrypts with the epoch identity alone. Zero labels, two labels, a non-age input, and a label argument outside the name rule are each `PartitionLabelInvalid`. A file whose label bytes were changed fails to decrypt.
- Partitions (5.7): `members` loads with CRLF, blank lines and duplicates. A valid name that is not a user loads, but is left out of the key set and reported. An invalid name line, an empty `members`, a list with no user, an invalid directory name, a plain file in `partitions/`, and a missing `current-epoch` are each `PartitionInvalid`. A missing `default` is `NoEpoch`. `write_members` writes sorted names.
- Import pure functions (7.5):
  - Attribute stripping: a git-crypt-only line is deleted; `*.key filter=git-crypt diff=git-crypt -text` becomes `*.key -text`; named-key tokens go; CRLF, comments and unrelated lines are kept byte for byte; a quoted pattern stays one token.
  - `derive_name`: an email; no email; uppercase and non-ASCII characters; a leading `.`; collisions giving `-2` and `-3`; truncation to 64.
  - Filter value to key: `git-crypt`, `git-crypt-Prod`, `other`, `unspecified`.
  - Holder listing from a temp `.git-crypt/keys` tree: non-hex names are skipped, and directories other than `0` are ignored.
- Users parsing: comments, CRLF, duplicate key across users, invalid names.
- `.gitignore` entry insertion (existing block, no block) and escaping.
- Plaintext mode (ADR-0019): `amaga-mode` accepts `0600`, `600`, `0640`, `0604`, `0644` and `644`, and refuses execute bits, write for group or others, an owner without read-write, more than four digits, non-octal digits, `set`, `unset` and the empty value. The attribute wins over the replaced file's mode, which wins over `0600`. A replaced file's mode is clamped to `mode & 0o644 | 0o600`: `0666` and `0775` give `0644`, `0640` stays, `0400` gives `0600`.
- Path normalisation and rejection (`\`, `.git/`, `.amaga/`, `.amaga`/`.amaga-tmp` names).
- RFC 3339 formatting against known timestamps.
- `KEY` classification (7, rules 1–3), email wrapping, and `--with-colons` parsing (7.4): one key, two keys, a key whose subkey `fpr` lines must not be taken as primaries.
- `gpg.rs`, from committed fixtures in `tests/fixtures/` (test-only keys, loaded with `include_str!`):
  - `.asc` validation: a valid cv25519 key, the same key with CRLF line endings (autocrlf), and a valid RSA key load; a sign-only key, a revoked key, a key with a third-party certification, two keys in one file, and garbage are each rejected with their own error variant. An expired key loads but fails the add-time check.
  - Subkey selection: with two encryption subkeys, the newest non-revoked one is chosen. An ElGamal-only key is rejected with `GpgKeyNoEncryptionSubkey`; a newer ElGamal subkey is skipped for an older cv25519 one, which then wraps a file key.
  - Stanza round trip without gpg: wrap a file key, then decrypt the body with rPGP (`Message::from_bytes(..)?.decrypt(&"".into(), &secret_key_fixture)`) and get the same 16 bytes.
  - A file encrypted to X25519 + `pgp` decrypts with the x25519 identity alone. `GpgIdentity` returns `None` for other tags and for unknown fingerprints.
  - With gpg: a `GpgIdentity` in a temp GNUPGHOME (below) unwraps an rPGP-written stanza.
  - Fixture generation commands are listed in `tests/fixtures/README.md` (`--faked-system-time 20240101T000000` with a `1d` expiry for the expired key; `gpg --gen-revoke` + import for the revoked key; `--quick-sign-key` from a second key for the third-party one).

**Integration tests** (`tests/`):
- Run the built binary via `env!("CARGO_BIN_EXE_git-amaga")` against `tempfile` repositories.
- Isolate Git with `GIT_CONFIG_GLOBAL=<tmp>` and `GIT_CONFIG_NOSYSTEM=1`.
- Set the identity with local `git config amaga.identity`.
- **gpg tests** (unit and integration) share one rule set. If `gpg --version` fails to spawn, print `skipping <test>: gpg not on PATH` and return. Otherwise:
  - Use a temp `GNUPGHOME` passed only to child processes (never `set_var`).
  - Create it with a short path (`tempfile::Builder::new().tempdir_in("/tmp")` on Unix). The agent socket path is limited to about 107 bytes; verified that a 118-byte home made gpg-agent fail to start.
  - Generate a passphrase-less key with `gpg --batch --passphrase '' --quick-gen-key 'Test <test@example.invalid>' default default never` (gives an ed25519 primary key and a cv25519 encryption subkey), and export it with `--armor --export --export-options export-minimal`.
  - A `Drop` guard runs `gpgconf --kill gpg-agent` with that GNUPGHOME.
  - Never touch `~/.gnupg`.

Each test below must fail against an implementation lacking the behaviour:

1. `keygen_then_init_creates_state`
2. `roundtrip_text_and_binary_exact_bytes` (NUL, CRLF, no trailing newline)
3. `add_refuses_tracked_plaintext`
4. `add_makes_plaintext_ignored`
5. `seal_unchanged_is_noop` (ciphertext bytes identical)
6. `seal_refuses_outdated_plaintext_after_pull`: the regression for change 7
7. `open_updates_outdated_unmodified_plaintext`
8. `open_refuses_local_edits`
9. `close_refuses_unsealed`
10. `status_flags_force_added_plaintext`
11. `tampered_ciphertext_fails_and_writes_nothing`
12. `user_add_rewraps_epoch_only`: after `user add bob`, every `.amaga` is byte-identical and only `users/bob.txt`, `partitions/default/members`, the current epoch file and `audit.jsonl` changed; bob opens the secret and can decrypt its committed version from the same epoch (decision 1).
13. `user_remove_locks_out_and_flags_all`
14. `seal_change_clears_only_that_file`
15. `secret_added_after_removal_not_flagged`
16. `rotate_preserves_exposure`
17. `interrupted_remove_reported_stale_and_rotate_completes`: delete a user file by hand, then check that `status` exits 1, that `seal` of an edited plaintext refuses with the rotate hint and writes nothing, and that `rotate` flags exposure.
18. `works_in_linked_worktree`: `.git` is a file, and the base file is per worktree.
19. `merged_branch_secret_flagged_after_removal`: a branch adds a secret before a removal on main; after the merge, `status` reports it stale and `rotate` flags it.
20. `user_remove_with_undecryptable_secret_changes_nothing`: `users/`, `.amaga/epochs/`, `current-epoch` and `audit.jsonl` are untouched.
21. `renamed_secret_plaintext_stays_ignored`: `git mv a.env.amaga b.env.amaga`, then `open b.env` leaves `b.env` ignored.
22. `remove_keeps_teammates_plaintext_ignored`: a second clone pulls the `remove` and its plaintext is still ignored.
23. `readd_deleted_secret_requires_force`: without `--force` it refuses; restoring the old ciphertext and running `seal` keeps `exposed_to`.
24. `autocrlf_clone_opens`: commit with `core.autocrlf=true`, make a fresh clone, and `open` succeeds.
25. `parallel_adds_merge_cleanly`: two branches each `add`; the merge has no `.gitignore` conflict and both plaintexts are ignored.
26. `commands_refuse_during_amaga_merge_conflict`
27. `no_identity_error_lists_members` (`NotAMember` exit code, and both member names appear)
28. `init_with_gpg_key_file` (gpg): `init alice key.asc` with no age identity; then `add` and `open` work through gpg.
29. `age_member_seals_for_gpg_member_without_gpg` (gpg, Unix only): the age member runs with a PATH holding only a `git` symlink and `seal`s; the GPG member then `open`s with gpg.
30. `user_add_rejects_unusable_gpg_keys`: the expired, revoked, sign-only, third-party and ElGamal-only fixtures each exit 1, and `users/` is unchanged. Needs no gpg.
31. `gpg_subkey_replacement_flags_exposure` (gpg): add a new encryption subkey, revoke the old one, and commit the re-exported `.asc`. `status` then reports stale, and `rotate` puts `pgp:<old FPR>` in `exposed_to`.
32. `gpg_decrypt_failure_writes_nothing` (gpg): after `add`, delete only the encryption subkey's secret (`gpg --batch --yes --delete-secret-keys '<SUBFPR>!'`). The member is still detected as held, `open` exits 1, and no plaintext is written.

Keyring lookup (7.4). The gpg ones generate keys in the short temp `GNUPGHOME` above and pass it only to the child process:

33. `init_gpg_key_by_unique_email` (gpg): keys for `alice@example.invalid` and `malice@example.invalid` exist; `init alice alice@example.invalid` stores alice's key (subkey fingerprint matches), and stdout and the `init` audit line carry her primary fingerprint and user ID. Fails without the `<…>` wrapping.
34. `gpg_lookup_refuses_ambiguous_email` (gpg): two keys share one email; exit 1, stderr lists both primary fingerprints, and `.amaga/` is not created.
35. `gpg_lookup_unknown_key_errors` (gpg): exit 1 with the not-in-keyring error; nothing written.
36. `gpg_lookup_exports_minimal` (gpg): certify alice's key with a second key (`--quick-sign-key`); `init alice <FPR>` succeeds, and the stored `.asc` loads (it would fail `verify_bindings()` with the certification included).
37. `keygen_prints_user_add_line`: stdout is the public key alone; stderr contains `git-amaga user add <name> <that key>`.
38. `gpg_lookup_without_gpg_errors` (Unix only): PATH holding only a `git` symlink (as in 29); `init alice alice@example.invalid` exits 1 with the gpg-not-found error.

Epoch keys (ADR-0015). Helpers that read a header unwrap the current epoch through `git_amaga_core::epoch`; "X cannot decrypt" now means X cannot unwrap the epoch.

39. `rotate_before_user_add_hides_history`: commit a secret, `rotate`, `user add carol`; carol decrypts the current version but not the one committed before the `rotate`.
40. `branch_secret_under_old_epoch_after_user_remove`: a branch adds a secret; main runs `user remove bob`; after the merge alice can `open` it, `status` reports it stale, and `rotate` flags bob.
41. `parallel_rotations_conflict_on_current_epoch`: with no secrets, main and a branch each `rotate`; the branch then `add`s a secret. After the merge every command, `status` included, exits 1 naming `.amaga/partitions/default/current-epoch` (path since 16.3). After `git checkout --ours` + `git add` of it, `status` reports the secret stale, `rotate` succeeds and `status` exits 0.
42. `member_added_on_branch_and_removal_on_main`: a further member `bobby` sits between the two edits of `default/members`, which would otherwise touch adjacent lines and conflict (ADR-0017). The branch runs `user add carol`, main `user remove bob`; the merge is clean; `status` exits 1 and `add` refuses with the rotate hint; after `rotate` carol opens every secret, bob is flagged and carol is not.
43. `member_not_in_old_epoch_cannot_read_its_secrets`: a branch adds a secret; main runs `rotate`, then `user add carol`; after the merge carol's `open` of that secret and her `rotate` exit 1 and write nothing; after alice's `rotate` carol opens it.
44. `interrupted_user_add_finished_by_rotate`: write `users/carol.txt` by hand; `status` exits 1; `add`, `seal`, `user add dave` and `dismiss --user x` refuse with the rotate hint; after `rotate` carol opens every secret and nothing is flagged.
45. `one_gpg_decrypt_per_command` (gpg, Unix only): a GPG member and three secrets; PATH holds a `gpg` wrapper that logs its arguments and runs the real gpg; `open` and `status` each log exactly one `--decrypt`.
46. `epoch_and_secret_are_plain_age`: with the `age` crate only, decrypt the current epoch file with alice's identity, drop the first line, parse the rest as an identity, decrypt a secret with it and drop its first line: the plaintext comes out (the escape hatch in section 4).
47. `tampered_epoch_file_fails_and_writes_nothing`: flip the last byte of the current epoch file; `open` and `rotate` exit 1 naming that file; nothing is written.
48. `repository_without_current_epoch_errors`: delete `.amaga/partitions/default/current-epoch` (path since 16.3); `status` exits 1 and stderr names `current-epoch`.

Dismiss (ADR-0016):

49. `dismiss_clears_selected_user_and_paths`: members alice, bob, carol, two secrets; remove bob and carol; `dismiss --user bob a.env` leaves a flagged for carol only and b for both; stdout is `dismissed a.env.amaga`; `status` still shows the plaintext `in sync`; the audit log gains one `exposure.dismissed` line (path `a.env`, user `bob`) and no `secret.updated`.
50. `dismiss_refuses_without_target_or_unknown_user`: bare `dismiss` and `dismiss --user nobody` exit 1; every `.amaga` and `audit.jsonl` are unchanged.
51. `dismiss_user_across_all_secrets`: `dismiss --user bob` clears bob everywhere; rerunning it exits 1 (`NotExposed`) and writes nothing.

Partitions (ADR-0017), in `crates/cli/tests/partitions.rs`. Members are age members unless noted; "cannot unwrap" is checked with the `age` crate, so the test proves the cryptography and not just the refusal:

52. `secret_label_is_readable_and_authenticated`: after `add`, the `.amaga` header has the line `-> amaga-partition default`. Changing it in place to `defaulx` (same length) makes `open` exit 1, and nothing is written.
53. `default_members_file_controls_access`: alice and bob. Delete the line `bob` from `.amaga/partitions/default/members` by hand. `status` exits 1 with `run git-amaga rotate`, and `add` refuses with the rotate hint. After alice's `rotate`, bob cannot unwrap the new default epoch, and every secret is flagged bob.
54. `partition_create_restricts_access`: alice and bob in `default`; `partition create production alice`; `add --partition production p.env` and `add d.env`. Bob's `open` without paths opens only `d.env` and exits 0. Bob's `open p.env` exits 1, and stderr names `production`. Bob's `status` exits 0 with `ok p.env.amaga (production): not a member`. Bob cannot unwrap the epoch named in `.amaga/partitions/production/current-epoch`. Alice's `status` prints `partition default: alice, bob` and `partition production: alice`.
55. `stale_guard_is_per_partition`: write `bob` into `production/members` by hand. `add --partition production x.env` exits 1 with `rotate --partition production`; `add y.env` (default) succeeds.
56. `rotate_partition_touches_only_that_partition`: `rotate --partition production` rewrites only production secrets and moves only production's pointer; every default `.amaga` stays byte-identical. Bob, who is not in production, runs `rotate`: default is re-encrypted, stderr names `production`, and the production files stay byte-identical.
57. `user_remove_rotates_only_the_actors_partitions`: alice in `default`; bob and carol in `default` and `production`. Alice's `user remove bob` re-encrypts the default secrets and flags bob; stderr names `production`; `users/bob.*` is gone; `production/members` lacks bob; the production secrets stay byte-identical. Carol's `status` reports them stale; after carol's `rotate`, they are flagged bob.
58. `last_partition_member_cannot_be_removed_by_user_remove`: production = {alice}, bob in default. `user remove alice` exits 1 naming `production`, and nothing changes.
59. `partition_remove_flags_only_that_partition`: alice and bob in `default` and `production`; secrets `d` (default) and `p` (production). `partition remove production bob` prints `re-encrypted p.env.amaga (NEEDS ROTATION: exposed to bob)`. `d.env.amaga` and default's pointer are unchanged. Then `partition remove production alice` (the last member) exits 1, and nothing changes.
60. `partition_add_rewraps_only`: `partition add production bob` leaves every `.amaga` byte-identical. Only `production/members`, the production epoch file and `audit.jsonl` change, and bob opens `p.env`.
61. `partition_add_on_branch_rotate_on_main`: a branch runs `partition add production bob`, and main runs `rotate --partition production`. The merge is clean. Alice's `status` exits 1 for the production secrets (stale), and `add --partition production` refuses. After `rotate --partition production`, bob opens them and nobody is flagged.
62. `user_add_into_partition_only`: `user add carol <key> --partition production`. Carol opens the production secrets, and her `open d.env` exits 1. Default's epoch file, its pointer and `default/members` are unchanged.
63. `partition_move_flags_members_missing_from_target`: default = {alice, bob}, production = {alice}. `partition move production d.env` prints `moved d.env.amaga`, and the label is now `production`. Alice's `status` shows `WARN d.env.amaga (production): NEEDS ROTATION: exposed to bob`. The plaintext and base are untouched, the audit log gains `secret.moved`, and bob cannot open it. Moving it back into `default` flags nobody new.
64. `partition_is_chosen_at_add_and_attribute_never_moves_it`: `.gitattributes` has `prod/** amaga-partition=production`, and `add prod/db.env` gives the label `production`. Change the attribute to `default` and commit. `status` exits 1 with `.gitattributes says default`. `rotate` keeps the label `production`, and bob (default only) still cannot open the file. Restoring the attribute makes `status` exit 0. This is the regression test for decision 17.

git-crypt import (ADR-0018), in `crates/cli/tests/import_git_crypt.rs`. None of these needs git-crypt; a simulated unlocked repository is tracked plaintext plus the attribute lines plus `.git-crypt/keys/...` files:

65. `import_simulated_git_crypt_repo`, which needs no gpg. alice runs `init alice <age key> valid_cv25519.asc`, so she has both kinds of key and is the actor through her age identity. The local config has `filter.git-crypt.clean`/`smudge` = `cat`, as an unlocked git-crypt repository would. The commit has:
    - a `.gitattributes` with `secret.env filter=git-crypt diff=git-crypt`, `prod/** filter=git-crypt-Prod diff=git-crypt-Prod` and `*.key filter=git-crypt diff=git-crypt -text`;
    - `secret.env`, `prod/db.env`, `a.key` and `plain.txt`;
    - `.git-crypt/.gitattributes`, `.git-crypt/keys/default/0/<alice primary FPR>.gpg` and `.git-crypt/keys/Prod/0/<unknown 40-hex>.gpg`.

    The import runs with `GNUPGHOME` set to an empty home from the common gpg helper (a short temp dir, agent killed on drop). Whether or not gpg is on PATH, the unknown fingerprint is skipped. Asserts:
    - Exit 0. stderr names the unknown fingerprint as not imported and carries the git-crypt history warning.
    - Partitions `default` = {alice} and `prod` = {alice}. The labels of `secret.env.amaga` and `a.key.amaga` are `default`, and of `prod/db.env.amaga`, `prod`. Each decrypts to its original bytes.
    - `git ls-files` lists none of the three plaintexts but still lists `plain.txt`, and the plaintexts are ignored.
    - `.gitattributes` keeps only `*.key -text` of the three lines, and `git check-attr filter -- prod/db.env.amaga` is `unspecified`.
    - `.git-crypt/` is gone, and `git config filter.git-crypt.smudge` is still `cat`.
66. `import_refuses_locked_or_staged_files_and_writes_nothing`: (a) a file whose content starts with `\0GITCRYPT\0` makes it exit 1 with `git-crypt unlock` on stderr; (b) a staged change to an imported file makes it exit 1. In both cases `git status --porcelain`, the `.amaga/` tree and `.gitattributes` are unchanged.
67. `import_refuses_repo_with_secrets`: after one `add`, the import exits 1, and nothing is written.
68. `import_exports_holder_from_keyring_and_names_it` (gpg): a key `Dave Smith <dave.smith@example.invalid>` in the temp GNUPGHOME is a default holder. Without `--name` it becomes `users/dave.smith.asc`, and stdout has `dave.smith: GPG key <primary FPR>`. In a fresh repository, `--name <FPR>=dave` gives `users/dave.asc`. `--name <another FPR>=x` exits 1.
69. `import_real_git_crypt_repo` (gpg and git-crypt; prints a skip notice when either is missing): `git-crypt init`, `git-crypt add-gpg-user --trusted <FPR>` with the temp GNUPGHOME (passed only to child processes), `secret.env filter=git-crypt diff=git-crypt`, commit. After `git-crypt lock` the import exits 1 (locked); after `git-crypt unlock` it succeeds. The derived member holds the GPG key, and alice decrypts `secret.env.amaga` to the original bytes. CI installs git-crypt on Linux (`sudo apt-get install -y git-crypt`, 16.10); Windows skips.
70. `init_with_elgamal_only_key_fails_and_creates_nothing`: `init alice <age key> elgamal_only.asc` exits 1, `.amaga/` does not exist, `.gitattributes` and `.gitignore` are unchanged, and `init alice <age key>` then succeeds. Needs no gpg.
71. `import_skips_a_holder_whose_key_cannot_be_encrypted_to` (gpg): `elgamal_only.asc` is imported into the temp GNUPGHOME and its primary fingerprint is a default holder. The import succeeds, stderr has `not imported` and the fingerprint, `users/` holds only alice's files, and the default members are `alice`.

Plaintext mode (ADR-0019), in `crates/cli/tests/cli.rs`; 72, 73 and 75 are Unix only:

72. `open_keeps_the_mode_of_a_plaintext_it_replaces`: after `add`, `chmod 0640` the plaintext and replace the ciphertext with `v2`. `open` writes `v2` and the mode stays `0640`.
73. `open_applies_the_amaga_mode_attribute`: with `*.env amaga-mode=0644`, `open` of a closed `secret.env` gives `0644`. After `chmod 0600` and a new ciphertext, `open` gives `0644` again.
74. `open_refuses_an_invalid_amaga_mode_and_writes_nothing`: `a.env` and `b.key` are closed. For `*.key` with `amaga-mode`, `-amaga-mode`, `amaga-mode=`, `=0755`, `=0666` and `=0400`, a bare `open` exits 1 with `amaga-mode` on stderr, and neither plaintext exists.
75. `open_sets_the_amaga_mode_whatever_the_umask`: with `*.env amaga-mode=0644` and a closed `secret.env`, `open` run as `sh -c 'umask 077; exec "$0" open secret.env'` gives `0644`.
