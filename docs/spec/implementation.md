# Dependencies, layout, core API and rendering contract

Part of the [git-amaga plan](../adrs/plan.md); section numbers are the plan's.


## 10. Rust implementation

### 10.1 Dependencies (checked on crates.io, 2026-10-02)

| Crate | Version | Use |
|-------|---------|-----|
| `age` | `0.12.1`, default features only | `x25519::Identity::generate` / `to_public` / `FromStr`, `Encryptor::with_recipients(iter of &dyn Recipient) -> Result<_, EncryptError>` with `wrap_output` followed by a **mandatory** `finish()`, and `Decryptor::new_buffered(&[u8])?.decrypt(iter of &dyn Identity)` → `read_to_end`. `Identity::to_string()` returns a `SecretString`; use `age::secrecy::ExposeSecret`. |
| `age-core` | `0.12.0` | `format::{Stanza, FileKey}`, which `age` does not re-export. Must stay on the same minor version as `age` uses (0.12), so only one copy is compiled. Bump the two together. |
| `pgp` (rPGP) | `0.20.0`, `default-features = false` | `SignedPublicKey`, `MessageBuilder`, `SymmetricKeyAlgorithm`, `SignatureType`, `KeyDetails` (5.1, 5.2.1). Dropping the default `bzip2` feature is fine: we only encrypt, without compression. MSRV 1.88. |
| `rand` | `0.8` | `thread_rng()` for rPGP, which needs `rand 0.8` `CryptoRng + Rng`. Already in the tree via `age` and `pgp`. |
| `clap` | `4.6.7` (`derive`) | CLI |
| `serde` | `1.0.229` (`derive`) / `serde_json` `1.0.151` | header and audit line |
| `sha2` | `0.10` | base hashes. 0.11.0 is the latest, but pin 0.10 because `age 0.12.1` already depends on it, so no second copy is compiled. |
| `clap_complete` | `4.6.12` | `completions` |
| `similar` | `3.3.0` (`std`, `text`) | `diff`; no dependencies |
| `thiserror` | `2.0.21` | typed errors |
| `tempfile` | `3.27.0` (dev-dependency only) | test repositories |

Not used: `toml`, `uuid`, `zeroize`, `hkdf`, `chacha20poly1305`, `chrono`, `dirs`, `gpgme`, `sequoia-openpgp` (LGPL). `std::env::home_dir` builds without a deprecation warning on rustc 1.99. Edition 2024.

Licenses: `age`, `age-core`, `pgp` and `rand` are `MIT OR Apache-2.0`. Checked over their resolved tree with `cargo metadata`: everything is MIT, Apache-2.0, BSD-2/3, Zlib, Unicode-3.0 or Unlicense, except `self_cell` (via age's i18n), which is `Apache-2.0 OR GPL-2.0-only`; we take Apache-2.0. The tree has no `-sys` crates, so the musl static build is unaffected. `pgp` adds about 80 crates to compile. `cargo audit` will report RUSTSEC-2023-0071 for `rsa`; that ID is not exploitable here (decision 2).

### 10.2 Layout

Library plus a thin binary. Unit tests live in each file; integration tests live in `tests/`.

File locations are superseded by the workspace split (section 14): the library is `crates/core/src/`, the binary `crates/cli/src/main.rs`.

```text
src/main.rs      parse args (clap), call lib, map Error -> exit code
src/lib.rs       command functions (one per subcommand)
src/git.rs       run git with args (never through a shell; `--` before paths; -z output), toplevel/prefix/git-path helpers
src/paths.rs     arg → repo-relative path, .amaga mapping, .gitignore block edit + escaping, atomic write
src/users.rs     load/validate users dir (.txt + .asc), Recipients map, member keys as age recipients
src/gpg.rs       .asc parse/validate/subkey selection, pgp Recipient, GpgIdentity (gpg --decrypt), held check, keyring lookup (7.4)
src/identity.rs  keygen, load age identity, GPG probe, actor lookup
src/secret.rs    Header, encode/decode payload, age encrypt/decrypt, next_header, plaintext_state, base file
src/audit.rs     append event, RFC 3339 formatting
src/error.rs     Error enum (thiserror), one variant per user-actionable failure
```

### 10.3 Release build

`Cargo.toml`:

```toml
[profile.release]
lto = true
strip = true
```

- **Linux:** `cargo build --release --target x86_64-unknown-linux-musl`. Accept when `file` reports "statically linked".
- **Windows:** in `.cargo/config.toml`, set `[target.x86_64-pc-windows-msvc] rustflags = ["-C", "target-feature=+crt-static"]`. Accept when `dumpbin /dependents` shows no `vcruntime*.dll`.
- **CI:** `cargo fmt --check`, `cargo clippy -- -D warnings` and `cargo test` on Linux and Windows.

## 14. Workspace split (ADR-0014)

Goal: a core library that others can call without terminal output, and a CLI whose output does
not change. One coder worktree, four commits (14.5).

### 14.2 Core API

`lib.rs` gets a one-line crate doc: each command takes the directory it runs in, acts on the
repository containing it and never prints. Public modules: `epoch` (section 15), `error`, `gpg`, `identity`, `partition` (section 16), `secret`, `users`. Private
modules: `audit`, `commands`, `context`, `dismiss` and `status` (section 15), `files` and `import` (section 16), `git`, `gitcrypt` (pure `import-git-crypt` helpers), `keyring`, `membership`, `outcome`, `partition_commands`
(the `partition` commands), `paths`, `remove`, `selection`. Root re-exports: `Error`, `keyring::GpgKey`, the `outcome` types, and every `cmd_*`.

```text
cmd_keygen(dir, path: Option<&Path>)           -> Result<age::x25519::Recipient, Error>
cmd_keys(dir)                                  -> Result<KeyReport, Error>     works outside a repository (ADR-0020)
cmd_init(dir, name: &str, keys: &[String])     -> Result<Option<GpgKey>, Error>
cmd_add(dir, force: bool, partition: Option<&str>, paths: &[String]) -> Result<Outcome, Error>   changed: `.amaga` paths (section 16)
cmd_seal(dir, force: bool, paths: &[String])   -> Result<Outcome, Error>   changed: `.amaga` paths
cmd_open(dir, force: bool, paths: &[String])   -> Result<Outcome, Error>   changed: plaintext paths
cmd_diff(dir, paths: &[String])                -> Result<Diffs, Error>     compared in memory (ADR-0020)
cmd_close(dir, paths: &[String])               -> Result<Outcome, Error>   changed: plaintext paths
cmd_remove(dir, paths: &[String])              -> Result<Outcome, Error>   changed: `.amaga` paths
cmd_rotate(dir, partitions: &[String])         -> Result<Rotation, Error>   (section 16)
cmd_user_add(dir, name: &str, keys: &[String], partitions: &[String]) -> Result<Option<GpgKey>, Error>   no secret is rewritten (sections 15, 16)
cmd_user_add_key(dir, name: &str, keys: &[String]) -> Result<KeyAdded, Error>   no secret is rewritten
cmd_user_list(dir)                             -> Result<UserList, Error>      no identity needed (ADR-0020)
cmd_partition_list(dir)                        -> Result<PartitionList, Error> no identity needed (ADR-0020)
cmd_user_remove(dir, name: &str)               -> Result<Rotation, Error>   (section 16)
cmd_partition_create(dir, name: &str, members: &[String]) -> Result<(), Error>        (section 16)
cmd_partition_add(dir, name: &str, members: &[String])    -> Result<(), Error>        (section 16)
cmd_partition_remove(dir, name: &str, members: &[String]) -> Result<Rotation, Error>  (section 16)
cmd_partition_move(dir, name: &str, paths: &[String])     -> Result<Outcome, Error>   changed: `.amaga` paths (section 16)
cmd_import_git_crypt(dir, names: &[String])    -> Result<Imported, Error>  `names`: `<FPR>=<name>` (section 16)
cmd_dismiss(dir, users: &[String], paths: &[String]) -> Result<Outcome, Error>  changed: `.amaga` paths (section 15)
cmd_status(dir)                                -> Result<StatusReport, Error>
```

`dir: &Path` is the directory the command runs in, exactly replacing the process cwd.

`outcome.rs` (illustrative; every pub item gets a one-line doc):

```rust
pub struct Outcome { pub changed: Vec<String>, pub warnings: Vec<Warning> }   // Default, Debug
pub enum Warning {                                   // Debug + Display (the text after `warning: `)
    PlaintextInHistory(String),                      // '{0}' already appears in git history
    ExposureHistoryDropped(String),                  // '{0}' appears in git history; its exposure history is dropped
    ExposureCleared { plaintext: String, members: usize },
        // sealing '{plaintext}' with --force clears NEEDS ROTATION for {members} member(s); the local copy may still hold an old value
    Skipped { path: String, error: Error },          // skipping '{path}': {error}
}
pub struct Reencrypted { pub path: String, pub exposed_to: Vec<String> }      // in write order
// section 16:
pub struct Rotation { pub written: Vec<Reencrypted>, pub warnings: Vec<Warning> }
pub struct Imported { pub members: Vec<(String, GpgKey)>, pub created: Vec<String>, pub changed: Vec<String>, pub warnings: Vec<Warning> }
// Warning gains:
//   PartitionNotRotated(String)   partition '{0}' was not re-encrypted: you are not a member; if it needs rotation, a member must run `git-amaga rotate --partition {0}`
//   KeySkipped { fpr: String, error: Error }   git-crypt key holder {fpr} not imported: {error}
//   UnknownMember { partition: String, name: String }   partition '{partition}' lists '{name}', who is not in .amaga/users; it grants nothing
//   GitCryptHistory               every former git-crypt key holder, including anyone given an exported key, can still read the imported files in git history; treat those credentials as exposed
pub enum Level { Error, Warn, Ok }                                           // Ord: Error first
pub struct SecretStatus { pub level: Level, pub path: String, pub partition: String, pub messages: Vec<String> }   // partition: section 16
pub struct StatusReport { pub members: String, pub partitions: Vec<(String, Vec<String>)>, pub secrets: Vec<SecretStatus>, pub warnings: Vec<Warning> }
impl StatusReport { pub fn error_count(&self) -> usize }   // > 0: `status` exits 1
```

Internal changes (no new behaviour):
- `secret_paths_for(.., warnings: &mut Vec<Warning>)` pushes `Skipped` instead of printing.
- `reencrypt_all` returns `Vec<Reencrypted>`, with `exposed_to` taken from the new header's
  `exposed_to` keys.
- `cmd_init` and `cmd_user_add` return `resolved.gpg` instead of printing it.
- `secret_status` returns a `SecretStatus` holding today's message list, not yet joined. Unmerged
  files without a worktree copy get `messages: [UNMERGED]`. `secrets` keeps today's stable sort
  by level.
- Delete `GpgKey::summary` (its format moves to the CLI) and `Error::StatusProblems` (no caller
  left in the core). `identity::member_summary` stays, because `Error::NotAMember` uses it.

`dir` drives git (`current_dir`), `show_prefix`, relative `KEY` files, the `keygen` path and a
relative `amaga.identity` config value. For an absolute `dir` the core never reads the process
cwd (ADR-0014). Git's own environment (`GIT_DIR`, `GIT_WORK_TREE`) takes precedence over `dir`,
as with `git -C`. An unusable `dir` (missing, or not a directory) is `Error::IoPath` naming it,
raised before anything is written. The CLI passes its cwd, or the global `-C <path>` (`--repo`).

### 14.3 Rendering contract

On success, each stream's bytes are the same as today. The CLI prints a command's warnings
first, then its lines.

| Command | stdout | stderr |
|---------|--------|--------|
| keygen | `{public}` | `to join a repository, send this to a member: git-amaga user add <name> {public}`, then `if you are already a member: git-amaga user add-key <name> {public}` |
| keys | `on this computer:`, then per key `  {key} ({identity path}): {member} (you)` or `…: not in this repository`; `in this repository:`, then `  {member} {key}` with `: on this computer` on a match; or `no git-amaga repository here` | `warning: {w}`; what to send to a member, if no key matches |
| init, user add | `{name}: GPG key {fpr} "{uid}"`, if the member has a GPG key, then `initialized with member {name}` or `added {name} to {partitions}` | |
| add / seal / remove | `added` / `sealed` / `removed {path}` per changed path | `warning: {w}` per warning |
| open / close | `opened` / `closed {path}` | `warning: {w}` |
| diff | per secret that differs, a unified diff with the headers `--- {path}.amaga` and `+++ {path}`, or `{path}: binary contents differ` | `warning: {w}` |
| rotate, user remove, partition remove | `re-encrypted {path}`, or `re-encrypted {path} (NEEDS ROTATION: exposed to {a, b})` | `warning: {w}` (section 16) |
| dismiss | `dismissed {path}` per changed `.amaga` path | |
| partition create, partition add | `created partition {p}: {members}`, `added {members} to partition {p}` | |
| user add-key | the `GPG key` line of `user add`, then `added a key for {name} to {partitions}` | `warning: {w}` |
| user list | per member `{name}: {partitions}`, or `{name} (you): …`, then `  age {key}` or `  gpg {fpr} "{uid}"` per key | `warning: {w}` |
| partition list | per partition `{p}: {members}`, then `  {path}` per secret | `warning: {w}` |
| partition move | `moved {path}` per changed `.amaga` path | |
| import-git-crypt | `{name}: GPG key {fpr} "{uid}"` per new member, then `imported {path}` per `.amaga` | `warning: {w}`, the history warning last |
| status | `members: {members}`, then `partition {p}: {names joined by ", "}` per partition, then `{ERROR\|WARN\|ok} {path}: {messages joined by "; "}`, with ` ({partition})` after the path outside `default` | `warning: {w}`; if n > 0, `error: status found problems with {n} secret(s)` and exit 1 |
| completions | the script | |
| any error | | `error: {e}`, exit 1 (clap usage errors unchanged, exit 2) |

Tokens the integration tests assert, none of which change:
- stdout: keygen's bare key; `init`/`user add` primary fingerprint and `Alice <alice@example.invalid>`;
  status `members: alice (age)`, `ok … in sync`, `ok … closed`, `ERROR …: unmerged` (incl. `sé.env.amaga`),
  `ERROR a.env.amaga: 'a.env' is not a regular file`, `; not a regular file`,
  `CRITICAL plaintext 'b.env' is tracked`, `` `text` attribute ``, `run git-amaga rotate`,
  `WARN secret.env.amaga: NEEDS ROTATION: exposed to charlie`, two `NEEDS ROTATION: exposed to bob`,
  `decryption error`, `ERROR` lines before `ok` lines.
- stderr: `git-amaga user add <name> {key}`, `appears in git history`, `exposure history is dropped`,
  `NEEDS ROTATION` (seal --force), and every `Error` text (unchanged, because `Error` keeps its `Display`).
- exit code 1 from status problems and from errors.

Known difference: a command that fails part-way prints only `error: {e}`, not the lines for the
files it already wrote (ADR-0014).
