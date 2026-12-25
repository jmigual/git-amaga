# Finished build steps, kept for history

Part of the [git-amaga plan](../adrs/plan.md); section numbers are the plan's.

## 12. Implementation steps

These are the v0.1.0 steps, kept as history (per-file age). Epoch keys and `dismiss` are built by section 15.

Each step is one coder worktree. It contains one to three commits, and each commit builds, passes
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test`. Steps merge in
order. Almost every step touches `src/lib.rs`, `src/error.rs` and often `Cargo.toml`, so steps are
**sequential** unless marked parallel. A step adds only the `Error` variants it uses.

| Step | Commits | Files | Depends on | Acceptance |
|------|---------|-------|------------|------------|
| 1 Crypto core (age) | 1: header, encode/decode payload, age encrypt/decrypt over `&dyn Recipient`/`&dyn Identity`, `next_header`, `plaintext_state` | `Cargo.toml`, `src/lib.rs`, `src/error.rs`, `src/secret.rs` | none | Unit tests in section 11 for `next_header`, `plaintext_state` and header parsing. A two-recipient round trip. A third identity gets `NoMatchingKeys`. |
| 2 GPG crypto | 2a: fixtures + `.asc` parse/validate/subkey selection + add-time expiry check. 2b: `pgp` Recipient, `GpgIdentity`, gpg decrypt (7.3), held check. | `Cargo.toml` (`pgp`, `age-core`, `rand`), `src/lib.rs`, `src/error.rs`, `src/gpg.rs`, `tests/fixtures/*.asc` | 1 | `gpg.rs` unit tests in section 11. The gpg ones print the skip notice when gpg is absent. |
| 3 CI (**parallel** with 2–9) | 1: workflow running fmt, clippy and test on `ubuntu-latest` + `windows-latest`; `.cargo/config.toml` with `+crt-static` | `.github/workflows/ci.yml`, `.cargo/config.toml` | 1 | CI green on the step-1 tree. |
| 4 Git, identity, CLI | 4a: `git.rs`. 4b: age identity load (config, then default path), GPG probe (5.5), `keygen`, `main.rs` | `Cargo.toml` (`clap`), `src/lib.rs`, `src/error.rs`, `src/git.rs`, `src/identity.rs`, `src/main.rs`, `tests/common/mod.rs` (repo + gpg helpers), `tests/cli.rs` | 2 | `keygen` writes a 0600 file, refuses to overwrite, and sets `amaga.identity`. Unit tests for the default-path fallback. |
| 5 Users, audit, paths, init | 5a: `users.rs` (`.txt` + `.asc`, 5.1). 5b: `audit.rs`, `paths.rs`, actor lookup, `init [KEY…]` | `src/users.rs`, `src/audit.rs`, `src/paths.rs`, `src/identity.rs`, `src/lib.rs`, `src/main.rs`, `src/error.rs`, `tests/cli.rs` | 4 | Test 1. Users, `.gitignore`, path and RFC 3339 unit tests. |
| 6 add + seal | 1–2 | `src/lib.rs`, `src/main.rs`, `src/secret.rs` (base file), `src/error.rs`, `tests/cli.rs` | 5 | Tests 3, 4, 5, 27. |
| 7 open + close | 1–2 | same as 6 | 6 | Tests 2, 6–9, 11, 21, 23, 24, 28, 29, 32. |
| 7b GPG key lookup (ADR-0013) | 1: `KEY` classification + keyring lookup and export (7.4), audit `gpg_fpr`/`gpg_uid`, keygen `user add` hint. `user add` (step 9) reuses the same `KEY` resolution. | `src/gpg.rs` (or a new `src/keyring.rs` if `gpg.rs` passes ~400 non-test lines, per `CLAUDE.md`), `src/lib.rs`, `src/audit.rs`, `src/error.rs`, `tests/common/mod.rs` (key generation in `GpgHome`), `tests/cli.rs` | 7 | Tests 33–38; classification and colon-parsing unit tests. Existing test 28 (`.asc` path) still passes. |
| 8 status | 1 | `src/lib.rs`, `src/main.rs`, `tests/cli.rs` | 7b | Tests 10, 25, 26, plus the status assertions in 6–9. |
| 9 Membership | 9a: re-encrypt all + `rotate`. 9b: `user add` / `user remove` | `src/lib.rs`, `src/main.rs`, `src/users.rs`, `src/error.rs`, `tests/cli.rs` | 8 | Tests 12–20, 30, 31. |
| 10 remove | 1 | `src/lib.rs`, `src/main.rs`, `tests/cli.rs` | 9 | Test 22. |
| 11 Release | 1: complete `README.md` (its parts marked `<!-- completed in plan step 11 -->`: section 4 threat model incl. GPG limitations, sections 8–9 workflows, `age -d` escape hatch, GPG setup: key lookup or export-minimal, `GPG_TTY`; command table marked implemented) + `[profile.release]` | `README.md`, `Cargo.toml` | 10, 3 | `file` reports the musl binary as statically linked; `dumpbin /dependents` shows no `vcruntime*.dll`; CI green. |

`tests/cli.rs` may be split into one file per command group if it grows. Doing so does not change
the ordering above.

### 14.1 Layout

```text
Cargo.toml                   virtual workspace (below); Cargo.lock stays at the root
.cargo/config.toml           unchanged (read for builds run from the root)
crates/core/Cargo.toml       package git-amaga-core, lib git_amaga_core
crates/core/src/             today's src/ minus main.rs, plus outcome.rs (14.2)
crates/core/tests/fixtures/  today's tests/fixtures/ incl. README.md; unit tests' include_str!("../tests/fixtures/…") stay valid
crates/cli/Cargo.toml        package git-amaga, bin git-amaga (src/main.rs)
crates/cli/src/main.rs       clap, dispatch, rendering (one file, ~200 lines)
crates/cli/tests/            cli.rs, membership.rs, common/mod.rs
```

Root `Cargo.toml`:

```toml
[workspace]
members = ["crates/core", "crates/cli"]
resolver = "3"

[workspace.package]
version = "0.4.0"
edition = "2024"
rust-version = "1.88"
license = "MIT"
repository = "https://github.com/jmigual/git-amaga"

[workspace.dependencies]
git-amaga-core = { path = "crates/core" }
# age, age-core, clap, pgp, rand, serde, serde_json, sha2, thiserror, tempfile:
# moved verbatim from today's [dependencies]/[dev-dependencies] (versions and features as in 10.1)

[profile.release]
lto = true
strip = true
```

Members set `version`, `edition`, `rust-version`, `license` and `repository` with
`.workspace = true`, and list dependencies as `name.workspace = true`:
- core: `age`, `age-core`, `pgp`, `rand`, `serde`, `serde_json`, `sha2`, `thiserror`; dev `tempfile`.
- cli: `git-amaga-core`, `clap`; dev `age`, `tempfile` (the integration tests use both).

Integration tests: the only edits are `git_amaga::` → `git_amaga_core::` and
`include_str!("fixtures/` → `include_str!("../../core/tests/fixtures/`. `CARGO_BIN_EXE_git-amaga`
still resolves, because the tests live in the binary's package.

Install and CI:
- With two packages in the repository, the cargo docs require the crate argument for `--git`.
  README: `cargo install --locked --git https://github.com/jmigual/git-amaga git-amaga`.
- `ci.yml`: `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`.
  A virtual manifest already builds every member; the flag matches `CLAUDE.md`.
- `release.yml`: unchanged. The binary is still `target/<target>/release/git-amaga[.exe]`.

### 14.4 Checks (every commit)

`cargo fmt --check` · `cargo clippy --workspace --all-targets -- -D warnings` ·
`cargo test --workspace` · `GIT_DIR=/nonexistent cargo test --workspace`.

### 14.5 Commits

| Commit | Content | Acceptance |
|--------|---------|------------|
| 1 `workspace: move the library to crates/core and the binary to crates/cli` | `git mv` only, manifests, `Cargo.lock`, the two mechanical test edits, `git_amaga::` → `git_amaga_core::` in `main.rs`, the `ci.yml` flags. The core still prints. | Checks green. The number of passed tests matches the count before the move (sum the `test result` lines). `cargo install --locked --git file://<worktree> --branch <branch> git-amaga --root <scratch>` installs `bin/git-amaga`. `cargo build --release` yields `target/release/git-amaga`. |
| 2 `core: return command results instead of printing; the CLI renders them` | `outcome.rs`, `commands.rs`, `membership.rs`, `remove.rs`, `context.rs`, `keyring.rs`, `error.rs`, `main.rs` (14.2, 14.3). Must be one commit, so the output moves atomically. | Checks green with the integration tests unedited. `grep -rn -e 'print!' -e 'println!' -e 'eprint' crates/core/src` finds only the two `#[cfg(test)]` skip notices (`gpg.rs`, `paths.rs`). A scratch transcript is identical for the commit-1 and commit-2 binaries. It covers keygen, init, add, add --force, seal --force on an exposed secret, open, close, status with a problem, user add, user remove, rotate and remove, recording stdout, stderr and the exit code per step, with `age1…` masked. |
| 3 `core: keep git, paths, audit and the command modules private` | `lib.rs` visibility, crate doc, re-exports (14.2). | Checks green, with no new `dead_code` warnings. `cargo doc -p git-amaga-core --no-deps` shows only the public items in 14.2. |
| 4 `docs: CLAUDE.md and README for the workspace` | `CLAUDE.md`: module map under `crates/core/src/` and `crates/cli/src/main.rs`, test and fixture paths, the checks from 14.4, and the rule "the core never prints; the CLI owns output and exit codes". `README.md`: the install line with `git-amaga`, and one sentence pointing library users to `git-amaga-core`. | Every path in both files exists (`ls` each). |

Out of scope: publishing to crates.io (needs a `version` on the path dependency and a free crate
name), a `repo: &Path` API, and a progress callback.

## 15. Epoch keys and dismiss: implementation steps

ADR-0015 and ADR-0016. One coder worktree on `epoch-keys`; the commits below land in order.
Every commit passes the checks of 14.4 (`cargo fmt --check` · `cargo clippy --workspace
--all-targets -- -D warnings` · `cargo test --workspace` · `GIT_DIR=/nonexistent cargo test
--workspace`). "Fails before" means the named test fails, or does not compile, on the previous
commit. A commit adds only the `Error` variants it uses. Public API changes are marked **API**.

Commit 3 is the format switch. Every reader and writer of secrets changes together, so it cannot
be split further without a commit in which `add` and `open` disagree on the format.

### 15.1 `core: move status into its own module`

- Files: `crates/core/src/commands.rs`, new `crates/core/src/status.rs`, `crates/core/src/lib.rs`.
- Change: move `cmd_status`, `secret_status`, `without_path`, `state_problem`, `key_set` and
  `UNMERGED` verbatim; `lib.rs` re-exports `cmd_status` from `status`. No behaviour change.
  Needed because `commands.rs` (376 lines) would pass ~400 with the epoch work (`CLAUDE.md`).
- Tests: none new. Acceptance: checks green with an unchanged test count;
  `git diff --color-moved=zebra` shows only moved lines plus `use`/`mod` lines.

### 15.2 `secret: payload helpers generic over the header type`

- Files: `crates/core/src/secret.rs`.
- Change: `encode_payload`, `decode_payload`, `encrypt` and `decrypt` take any
  `H: Serialize` / `DeserializeOwned` header; the version check compares against a new
  `pub const VERSION: u8 = 1` used by `Header`. **API** (source compatible for `Header` callers).
- Tests: none new. Acceptance: checks green, no test edited.

### 15.3 `core: epoch file format (ADR-0015)`

- Files: new `crates/core/src/epoch.rs` (public module), `crates/core/src/lib.rs`,
  `crates/core/src/error.rs` (`NoEpoch`, `EpochInvalid(String)`). **API**: new `epoch` module.
- Change (illustrative names): `Epoch { members: Recipients, … }` holding the
  `x25519::Identity`; `generate(members) -> Epoch`; `id()` (public key string);
  `wrap(&Epoch, &[&dyn age::Recipient]) -> Vec<u8>` writing the 5.6 payload with
  `"v": secret::VERSION`; `unwrap(id, ciphertext, &[&dyn age::Identity]) -> Epoch`, checking the
  key line and that its public key equals `id`; `file_path(id)`; `read_pointer(root)`,
  `write_pointer(root, id)`; `list(root)` (sorted ids, other names ignored). Nothing calls it yet.
  Keep it under ~200 lines without tests.
- Tests (fail before: the module does not exist): the epoch unit tests of section 11.

### 15.4 `core: secrets are encrypted to the current epoch (format 2)`

- Files: `crates/core/src/{secret,context,commands,status,membership,remove,error}.rs`,
  `crates/cli/tests/{cli,membership}.rs`, `crates/cli/tests/common/mod.rs`,
  `crates/core/tests/directory.rs` if it needs a helper.
- Change:
  - `secret.rs`: `VERSION = 2`; `Header` loses `recipients` (**API**); `next_header` takes
    `old: Option<(&Header, &Recipients)>` and `new_members` (6.1, **API**).
  - `context.rs`: `load` reads `current-epoch` (5.6). A per-command cache unwraps each epoch at
    most once (success or failure). `decrypt` tries the current epoch, then the others (5.6),
    and returns the header, the body and the decrypting epoch. `encrypt` encrypts to the
    current epoch's public key. The old member-recipient list becomes the helper used to wrap
    epochs. `failing_member` also names the member for `EpochUndecryptable` (new variant in
    `error.rs`).
  - `commands.rs`: `init` writes the first epoch and `current-epoch` after the user file and
    adds `.amaga/epochs/* binary` to `GITATTRIBUTES_LINES`. `add`/`seal` use the new
    `next_header`.
  - `status.rs`: unwraps the current epoch up front; stale = under a non-current epoch or
    current epoch not up to date (7.2).
  - `membership.rs`: `reencrypt_all` follows 7.1 (new epoch, secrets, pointer last). `user add`
    still goes through it in this commit (new epoch per add) until 15.6.
  - `remove.rs`: the new `decrypt` return type.
- Test helpers: `common` gains readers for the current epoch (via `git_amaga_core::epoch`) and an
  "encrypt a secret to the current epoch" helper, replacing direct `secret::encrypt` to alice in
  `rotate_ciphertext`, `readd_deleted_secret_requires_force`,
  `seal_force_warns_when_clearing_exposed_to` and `status_warns_about_exposure_with_exit_zero`.
  `header_of`/`decrypt_with` in `membership.rs` unwrap the epoch. A member written by hand gets
  access only after `rotate`: `write_member` runs `rotate`, as do
  `age_member_seals_for_gpg_member_without_gpg` and `status_stale_compares_key_sets_not_names`
  after their hand-written file. `status_reports_stale_recipients` makes a secret stale by
  restoring its pre-`rotate` ciphertext with `git checkout`. `keygen_then_init_creates_state`
  also asserts the new `.gitattributes` line, an epoch file and `current-epoch`. Test 16 also
  asserts a new epoch file and a changed `current-epoch`. Test 20 also asserts `.amaga/epochs/`
  and `current-epoch` are untouched.
- Tests that fail before and pass after: 45, 46, 47, 48; `secret.rs` unit tests for `v` 2, a
  rejected 0.1.0 header and the 6.1 rows with epoch member sets. Tests 40 and 43 are regression
  guards: 0.1.0 behaved the same, and the epoch design must keep it. Every other existing test
  passes after the helper changes above.

### 15.5 `core: add and seal refuse while the epoch is stale`

- Files: `crates/core/src/{context,commands,error}.rs` (`EpochStale`),
  `crates/cli/tests/{cli,membership}.rs`.
- Change: `Context::require_up_to_date()` (unwraps the current epoch, compares key sets) called
  first by `add` and `seal` (7, stale guard).
- Tests that fail before and pass after: 17 (the `seal` refusal), 44 (the `add`/`seal` part).

### 15.6 `core: user add re-wraps the current epoch`

- Files: `crates/core/src/membership.rs`, `crates/cli/src/main.rs`,
  `crates/cli/tests/membership.rs`.
- Change: `cmd_user_add` no longer calls `reencrypt_all`: checks as today, stale guard, then
  member file, audit `user.added`, re-wrap the current epoch to all members (7). Returns
  `Option<GpgKey>` (**API**); the CLI prints only the GPG key line.
- Tests that fail before and pass after: 12 (rewritten), 42, 44 (the `user add dave` part).
  Test 39 is a regression guard for decision 1 and also passes before.

### 15.7 `core: refuse while an epoch path is unmerged`

- Files: `crates/core/src/{git,context,error}.rs` (`UnmergedEpoch`), `crates/cli/tests/cli.rs`.
- Change: generalise `git::unmerged_secrets` into `unmerged_paths`, which takes pathspecs (callers pass `*.amaga`), and
  make `Context` loading refuse when `.amaga/current-epoch` or `.amaga/epochs` is unmerged, for
  every command including `status` (7).
- Tests that fail before and pass after: 41 (asserts the `git checkout --ours` hint, which the
  `EpochInvalid` error from parsing conflict markers does not contain).

### 15.8 `core: dismiss exposure (ADR-0016)`

- Files: new `crates/core/src/dismiss.rs`, `crates/core/src/lib.rs` (re-export `cmd_dismiss`,
  **API**), `crates/core/src/error.rs` (`DismissNoTarget`, `NotExposed(String)`).
- Change: `cmd_dismiss(dir, users, paths) -> Result<Outcome, Error>` as in the command table
  (7): target check before loading, stale guard, decrypt all, `NotExposed` check, then per secret
  `next_header` minus the dismissed names, write, audit `exposure.dismissed` per name. The
  selection is a small pure function, unit-tested.
- Tests that fail before and pass after: `dismiss.rs` unit tests (section 11), and
  `no_target_is_refused_before_anything_is_loaded` (as in `remove.rs`).

### 15.9 `cli: dismiss subcommand`

- Files: `crates/cli/src/main.rs`, `crates/cli/tests/membership.rs` (or a new
  `crates/cli/tests/dismiss.rs`).
- Change: `Dismiss { #[arg(long = "user", value_name = "NAME")] users: Vec<String>, paths:
  Vec<String> }`, doc "Clear NEEDS ROTATION without changing the plaintext"; output per 14.3.
- Tests that fail before and pass after: 49, 50, 51, and the `dismiss` part of 44.

### 15.10 `docs: README for epoch keys and dismiss`

- Files: `README.md`.
- Change: "How it works" (epochs, `current-epoch`, format 2; 0.1.0 repositories are not
  readable: open secrets with 0.1.0, then `init` anew), the two-command escape hatch (section 4),
  team workflow (`user add` re-wraps; `rotate` first to keep history private), command
  reference (`user add`, `rotate`, new `dismiss` row), GPG notes (one gpg call per command),
  removal workflow step 5 (section 9), branches (`current-epoch` conflicts, section 8), and the
  security model bullets that changed (new members and history, one gpg call per command,
  merged branch secrets).
- Acceptance: the README no longer says that `user add` re-encrypts every secret, that gpg runs
  once per secret, or that a new member cannot decrypt any history; every command in its
  reference appears in `git-amaga --help`.

### 15.11 `docs: CLAUDE.md module map`

- Files: `CLAUDE.md`.
- Change: add `epoch.rs` (epoch files, `current-epoch`, wrap/unwrap), `status.rs` (`status`)
  and `dismiss.rs` (`dismiss`) to the core module list; `membership.rs` becomes "`rotate`,
  `user add` (re-wrap) and `user remove`".
- Acceptance: every path named in `CLAUDE.md` exists (`ls` each).

## 16. Partitions and git-crypt import: implementation steps

ADR-0017 and ADR-0018, on the integration branch `partitions-import`. Each step is one commit and
passes the checks of 14.4. "Fails before" means the named test fails, or does not compile, on the
previous commit. A step adds only the `Error` variants it uses. Public API changes are marked
**API** (14.2 lists the final signatures). Paths are under `crates/core/src/` unless written in
full. Struct and function names are illustrative unless 14.2 fixes them.

```text
16.1 → 16.2 → 16.3 → 16.4 → 16.5 → 16.6 ─┬─ 16.7  ─┐
                                         ├─ 16.8  ─┤
                                         ├─ 16.9  ─┼─→ 16.11 ∥ 16.12
                                         └─ 16.10 ─┘
```

- 16.1 to 16.6 form a chain. Each one changes `context.rs` or `membership.rs` in a way the next
  step builds on.
- 16.7, 16.8, 16.9 and 16.10 each need only 16.6, and their order is free. They still share
  `crates/cli/src/main.rs`, `lib.rs` and `error.rs` (16.9 and 16.10 also share `git.rs`), so under
  the same-files rule they are **dependent**. Run them one after another, each on top of the
  previous. If two are built in parallel worktrees anyway, expect conflicts only in list-like
  hunks: clap variants, re-exports and `Error` variants. Whichever of 16.9 and 16.10 lands first
  adds `git::check_attr`, and the other reuses it.
- 16.11 (`README.md`) and 16.12 (`CLAUDE.md`) touch disjoint files, so they can run in parallel
  with each other, after 16.10 and 16.7 to 16.9, which their checks need.
- No step touches `Cargo.toml`, `.github/workflows/release.yml` or the README install section.
  The crates.io packaging work owns those. 16.10 is the only step that edits
  `.github/workflows/ci.yml`.

### 16.1 `core: move repo file helpers into files.rs`

- Files: `context.rs`, new `files.rs`, `lib.rs` (`mod files;`), and the `use` lines of
  `commands.rs`, `status.rs`, `membership.rs`, `remove.rs` and `dismiss.rs`.
- Change: move `read_repo_file`, `read_plaintext`, `write_repo_file` and `ensure_ignored`
  verbatim. `context.rs` is 375 lines without tests, and 16.3 adds about 50 (`CLAUDE.md`, ~400).
- Tests: none new. Acceptance: checks green with an unchanged test count, and
  `git diff --color-moved=zebra` shows only moved lines plus `use`/`mod` lines.

### 16.2 `secret: every secret carries a partition label`

- Files: `secret.rs`, `context.rs`, `error.rs` (`PartitionLabelInvalid(String)`),
  `crates/cli/tests/common/mod.rs`, and new `crates/cli/tests/partitions.rs`.
- Change (5.2):
  - `secret.rs` gains `Label` (an `age::Recipient`) and `label_of`. **API**.
  - `Context::encrypt` adds `Label("default")`.
  - `Context::decrypt` calls `label_of` first, so a file without exactly one valid label fails.
    The value is not used for routing yet.
  - `common::encrypt_to_current_epoch` adds the label.
- Fails before, passes after: the label unit tests (section 11) and test 52. Test 46 (the escape
  hatch) passes unchanged, which shows that age ignores the label.

### 16.3 `core: partitions directory replaces current-epoch`

- Files:
  - `crates/core/src/`: new `partition.rs`, plus `epoch.rs`, `context.rs`, `commands.rs`,
    `status.rs`, `membership.rs`, `dismiss.rs`, `remove.rs`, `users.rs`, `error.rs` and `lib.rs`.
  - Tests: `crates/cli/tests/common/mod.rs`, `crates/cli/tests/cli.rs`,
    `crates/cli/tests/membership.rs` and `crates/cli/tests/partitions.rs`, plus
    `crates/core/tests/directory.rs` if it reads the pointer.
- Change (5.6, 5.7, 7, 7.1):
  - `partition.rs` (public module, **API**): `DEFAULT`, `Partition { members, current }`,
    `load(root, users)`, `write_members`, and the per-partition `read_pointer` and `write_pointer`,
    moved out of `epoch.rs` (**API**: `epoch::read_pointer` and `epoch::write_pointer` move).
  - `users.rs`: the key set of a list of names. Names that are not users are skipped and
    returned for `Warning::UnknownMember`.
  - `init` writes `partitions/default/{members,current-epoch}`.
  - `Context`:
    - It holds `partitions` instead of `current`.
    - `current_epoch(p)`, `epoch_up_to_date(p)`, `require_up_to_date(p)` and `write_epoch(p, …)`
      work per partition, and `encrypt(p, …)` writes label p.
    - `decrypt` tries the label's current epoch first and also returns the partition (a
      `Decrypted` struct instead of a growing tuple).
    - Loading refuses on unmerged `.amaga/partitions` or `.amaga/epochs`.
  - `add` uses `default`. `seal` and `dismiss` run the stale guard for each selected secret's
    partition before writing anything.
  - `status` judges staleness per partition, and an unwrap failure becomes that secret's error
    (7.2).
  - `membership.rs`:
    - `reencrypt` takes the partition set (7.1); `rotate` passes every partition.
    - `user add` adds the name to `default/members` before re-wrapping `default`.
    - `user remove` edits the `members` files of the partitions it re-encrypts, deletes the user
      files, then edits the other partitions' `members` files (those the actor is not in) after the
      pointers. `LastMember` becomes `LastMember { user, partition }`, checked against every
      partition.
  - `error.rs`: `PartitionInvalid(String)`, `UnknownPartition`, and `EpochStale(String)`, which
    now names the partition.
- Test edits:
  - `common::current_epoch_id` takes a partition.
  - Tests 41, 46 and 48 use the new pointer path.
  - Every test that writes a user file by hand also appends the name to `default/members`, the
    state that `user add` leaves (a `common::join_default` helper). This covers `write_member`,
    test 44, `age_member_seals_for_gpg_member_without_gpg` and
    `status_stale_compares_key_sets_not_names`.
  - Test 17 is unchanged: a hand-deleted user file leaves its name in `default/members`, which
    grants nothing and makes `default` stale.
- Fails before, passes after: the `partition.rs` unit tests (section 11) and test 53. Every
  existing test passes after the edits above.

### 16.4 `partitions: create, add --partition, access rule`

- Files:
  - `crates/core/src/`: `membership.rs`, `commands.rs`, `context.rs`, `status.rs`, `outcome.rs`,
    `audit.rs`, `error.rs` and `lib.rs`, plus a new `selection.rs`: `secret_paths_for` moves there
    from `context.rs`, which would pass ~400 lines, and gains `all_secret_paths` for `status`.
  - `crates/cli/src/main.rs` and `crates/cli/tests/partitions.rs`.
- Change:
  - `cmd_partition_create` (7). **API**
  - `cmd_add` gains `partition`. **API**
  - `Context::in_partition`, `NotInPartition` in `decrypt`, and the no-argument filter in
    `secret_paths_for` (7).
  - `status`: `not a member`, `SecretStatus.partition`, `StatusReport.partitions` and
    `Warning::UnknownMember` (7.2). **API**
  - `audit::append` gains a `partition` field (5.3).
  - `error.rs`: `InvalidPartitionName`, `PartitionExists` and `NotInPartition`.
  - CLI: `partition create <p> <member>…`, `add --partition`, and the status rendering (14.3).
- Fails before, passes after: 54 and 55.

### 16.5 `rotate --partition; user remove re-encrypts only the actor's partitions`

- Files: `membership.rs`, `outcome.rs` (`Rotation`, `Warning::PartitionNotRotated`), `audit.rs`
  (only if 16.4 left `rotated` without its partition), `lib.rs`, `crates/cli/src/main.rs` (`rotate
  --partition`, warnings for `rotate`/`user remove`) and `crates/cli/tests/partitions.rs`.
- Change: the `rotate` and `user remove` rows of 7, and decision 16. **API**:
  `cmd_rotate(dir, partitions)`, and `Rotation` from `cmd_rotate` and `cmd_user_remove`.
- Fails before, passes after: 56, 57 and 58.

### 16.6 `partition add and partition remove`

- Files: `membership.rs`, `error.rs` (`AlreadyInPartition`, `NotAPartitionMember`), `lib.rs`,
  `crates/cli/src/main.rs` and `crates/cli/tests/partitions.rs`.
- Change: `cmd_partition_add` and `cmd_partition_remove` (7). **API**
  - The grant sequence (`members` file, audit, re-wrap) becomes one function, shared with
    `user add`.
  - If `membership.rs` passes ~400 lines without tests, move the `cmd_partition_*` functions into
    a new `partition_commands.rs`.
- Fails before, passes after: 59, 60 and 61.

### 16.7 `user add --partition`

- Files: `membership.rs`, `crates/cli/src/main.rs` and `crates/cli/tests/partitions.rs`.
- Change: the `user add` row of 7, using the grant sequence for each partition. **API**:
  `cmd_user_add` gains `partitions`.
- Fails before, passes after: 62.

### 16.8 `partition move`

- Files: `membership.rs` (or `partition_commands.rs`), `audit.rs` (only if a `secret.moved` helper
  is needed), `lib.rs`, `crates/cli/src/main.rs` and `crates/cli/tests/partitions.rs`.
- Change: the `partition move` row of 7. **API**: `cmd_partition_move`.
- Fails before, passes after: 63.

### 16.9 `amaga-partition attribute at add; status flags a mismatch`

- Files: `git.rs`, `commands.rs`, `status.rs`, `error.rs` (`PartitionAttributeInvalid`) and
  `crates/cli/tests/partitions.rs`.
- Change:
  - `git.rs`: `check_attr(root, attrs, paths)`, which runs `git check-attr -z --stdin` and
    returns `(path, attr, value)` triples. Skip this if 16.10 already added it.
  - `add`: choose the partition as in 5.7.
  - `status`: the mismatch error (7.2).
- Fails before, passes after: 64 (which also covers `unspecified` and a value), a `git.rs` unit
  test of the `check-attr -z` output parser on canned output, and a test that a `set` attribute
  makes `add` fail. No unit test runs git: the checks include `GIT_DIR=/nonexistent cargo test`.

### 16.10 `import-git-crypt (ADR-0018)`

- Files:
  - New `import.rs`, holding the command and its pure helpers. If it passes ~400 lines without
    tests, the pure helpers move to `gitcrypt.rs`.
  - `git.rs`: `tracked_files`, `staged_paths`, `rm_cached` (7.5, step 5), and `check_attr`
    unless 16.9 added it.
  - `outcome.rs`: `Imported`, `Warning::KeySkipped` and `Warning::GitCryptHistory`.
  - `error.rs`: `ImportNotFresh`, `NothingToImport`, `GitCryptLocked`, `ImportStagedChanges`,
    `ImportUnknownFingerprint` and `GitCryptAttributeRemains`.
  - `lib.rs`.
  - `crates/cli/src/main.rs`: `ImportGitCrypt { #[arg(long = "name", value_name = "FPR=NAME")]
    names: Vec<String> }`, documented as "Migrate an unlocked git-crypt repository", rendered as
    in 14.3.
  - New `crates/cli/tests/import_git_crypt.rs`.
  - `crates/cli/tests/common/mod.rs`: a skip helper for a missing `git-crypt`, beside the gpg one.
  - `.github/workflows/ci.yml`: a Linux-only step, `sudo apt-get install -y git-crypt`.
- Change: 7.5. **API**: `cmd_import_git_crypt` and `Imported`.
- Fails before, passes after: the import unit tests (section 11), and 65, 66, 67, 68 and 69.
  Acceptance: the ubuntu CI log shows test 69 ran, with no skip notice.

### 16.11 `docs: README for partitions and git-crypt import`

- Files: `README.md`, excluding the install section.
- Change:
  - "How it works": partitions, labels and the pointer path.
  - The escape hatch path.
  - Team workflow: a member restricted to one partition.
  - Command reference rows: `add --partition`, `user add --partition`, `rotate --partition`,
    `partition create|add|remove|move` and `import-git-crypt`.
  - A new section, "Migrating from git-crypt": `git-crypt unlock`, then `init` and commit, then
    `import-git-crypt`, review and commit. Teammates run `open` after pulling. It covers the
    history warning and the local git-crypt config left in place.
  - The removal workflow, with the partition warning.
  - Branches: `members` conflicts.
  - Security bullets: partition access is cryptographic, labels and member lists are readable,
    and git-crypt history stays readable.
- Acceptance: every command in the reference appears in `git-amaga --help` or
  `git-amaga partition --help`, and `grep -n 'amaga/current-epoch' README.md` prints nothing.

### 16.12 `docs: CLAUDE.md module map`

- Files: `CLAUDE.md`.
- Change: add `files.rs` (repo file helpers), `partition.rs` (partition directory, pointers),
  `selection.rs` (which secrets a command acts on),
  `import.rs` (`import-git-crypt`, plus `gitcrypt.rs` and `partition_commands.rs` if they were
  split out). `membership.rs` becomes "`rotate`, `user add`/`user remove`, `partition`
  commands". `secret.rs` gains "partition label". The tests list gains
  `crates/cli/tests/partitions.rs` and `crates/cli/tests/import_git_crypt.rs`.
- Acceptance: every path named in `CLAUDE.md` exists (`ls` each).
