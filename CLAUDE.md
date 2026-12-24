# git-amaga: agent guide

Rust CLI that stores whole secret files in Git as explicit `*.amaga` age files next to ignored
plaintext. Members hold age keys or GPG keys (a custom `pgp` age stanza).

## Where to look
- `docs/adrs/plan.md`: index of the v1 spec: which file in `docs/spec/` holds each numbered section
  (`plan 7.2` in a comment is section 7.2). Finished build steps are in `docs/archive/`; skip them.
- `docs/adrs/README.md`: decision index. Read it first; open only the relevant ADRs.
- Workspace (ADR-0014): `crates/core` is package `git-amaga-core` (the library) and `crates/cli`
  is package `git-amaga` (the binary). The core never prints; the CLI owns output and exit codes.
- Tests: unit tests beside the code; integration tests in `crates/cli/tests/cli.rs` and
  `crates/cli/tests/membership.rs`, `crates/cli/tests/partitions.rs`, `crates/cli/tests/list.rs`,
  `crates/cli/tests/import_git_crypt.rs` and `crates/cli/tests/repo_dir.rs` (`-C`; helpers in
  `crates/cli/tests/common/`); `crates/core/tests/directory.rs` (the `dir` parameter); key
  fixtures in `crates/core/tests/fixtures/`.

## Files
Paths are under `crates/cli/src/` for the CLI and `crates/core/src/` for the core.

| File | What it holds |
|------|---------------|
| CLI `cli.rs` | clap definitions, completion scripts; source of the man pages (`crates/cli/examples/man.rs`) |
| CLI `main.rs` | dispatch |
| CLI `render.rs` | every line of output |
| `lib.rs` | module list and re-exports |
| `commands.rs` | `keygen`, `init`, `add`, `seal`, `open`, `close` |
| `status.rs`, `diff.rs`, `dismiss.rs`, `remove.rs` | the command of that name |
| `list.rs` | `user list`, `partition list`, `keys` |
| `membership.rs` | `rotate`, `user add`, `user add-key`, `user remove`, the shared re-encrypt |
| `partition_commands.rs` | the other `partition` commands |
| `import.rs`, `gitcrypt.rs` | `import-git-crypt`, and its pure helpers |
| `context.rs` | per-command `Context`: members, partitions, epochs, decrypt |
| `selection.rs` | which secrets a command acts on (paths, folders, none) |
| `outcome.rs` | the result types: `Outcome`, `Warning`, `StatusReport`, … |
| `error.rs`, `failure.rs` | the `Error` enum; cached epoch-unwrap failures |
| `epoch.rs` | epoch files, wrap/unwrap |
| `partition.rs` | `.amaga/partitions/`, the `amaga-partition` attribute |
| `users.rs` | `.amaga/users/` |
| `secret.rs` | header, partition label, age encrypt/decrypt, `next_header`, `plaintext_state`, base file |
| `mode.rs` | the `amaga-mode` attribute, plaintext mode |
| `identity.rs` | keygen, identity file, who the actor is |
| `keyring.rs`, `gpg.rs` | `KEY` resolution, gpg keyring; `.asc` validation, `pgp` stanza, gpg subprocess |
| `paths.rs`, `files.rs` | path mapping, `.gitignore` block, atomic write; repo file helpers |
| `git.rs`, `audit.rs` | git subprocess helpers; JSONL events |

## Adding or changing a command
Touch each of these, in this order:
1. `crates/core/src/`: the `cmd_*` function, its result type in `outcome.rs`, the re-export in `lib.rs`.
2. `crates/cli/src/`: `cli.rs` (the help text), `main.rs` (dispatch), `render.rs` (output).
3. An integration test in `crates/cli/tests/`.
4. `docs/spec/commands.md` (section 7) and `docs/spec/implementation.md` (14.2 API, 14.3 output);
   `docs/spec/formats.md` for a new audit event or file.
5. The command table in `README.md`.
6. An ADR and its row in `docs/adrs/README.md`, if it settles a design question.

## Build and test (all must pass before each commit)
`cargo fmt --check` · `cargo clippy --workspace --all-targets -- -D warnings` ·
`cargo test --workspace` · `GIT_DIR=/nonexistent cargo test --workspace`

## Keep the code LLM-friendly
- Doc comments only on public items, and only for non-obvious behaviour or invariants (1–3 lines).
- No comments that restate the code. No multi-paragraph rationale in code: write an ADR and
  reference it as `ADR-NNNN` (or a plan section as `plan 5.1`).
- Keep files focused: split a module once it passes ~400 lines excluding tests.
- One `Error` variant per user-actionable failure; unit tests assert on variants, not message text.
  Integration tests may assert on stable stderr tokens (the binary exits 1 for every error;
  clap usage errors exit 2).

## Test isolation
- Never touch the real git config, `HOME` or `~/.gnupg`. Integration tests set
  `GIT_CONFIG_GLOBAL` and `GIT_CONFIG_NOSYSTEM=1` and a temp `HOME`.
- gpg tests use a short temp `GNUPGHOME` under `/tmp` (agent socket path limit), passed only to
  child processes (never `set_var`), skip with a notice when gpg is absent, and kill the agent on drop.
- git-crypt: only the end-to-end import test needs the real `git-crypt`; it skips with a notice
  when it is absent, unless `AMAGA_REQUIRE_GIT_CRYPT=1` (set on Linux CI), which makes it fail.
  Unit tests never run git (the checks set `GIT_DIR=/nonexistent`).

## Commits
Small, signed, one logical unit each; every commit builds and passes the checks above.
Never add `TODO`/`FIXME` or placeholder stubs.
