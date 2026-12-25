# Commands, branches and merges, removal workflow

Part of the [git-amaga plan](../adrs/plan.md); section numbers are the plan's.

## 7. Commands

The binary is named `git-amaga`, so `git amaga …` works when it is on PATH.

Path handling:
- Path arguments can be either the plaintext path or the `.amaga` path.
- Convert them to repository-relative paths with `git rev-parse --show-prefix` plus lexical normalisation, not `canonicalize`. This avoids `\\?\`, 8.3-name and symlinked-directory mismatches on Windows.
- On Windows, convert `\` to `/`.
- Reject paths that leave the repository, contain control characters, lie under `.git/` or `.amaga/`, or whose plaintext name ends in `.amaga` or `.amaga-tmp`.
- The managed secret list is `git ls-files -z --cached --others --exclude-standard -- '*.amaga'`, deduplicated (an unmerged path appears once per stage) and filtered to files that exist. In no-argument mode, listed paths that fail the validation above are skipped with a warning on stderr.
- A path that names a folder means every managed secret in it, chosen as in no-argument mode (`.` works too). A folder without one is `NoSecretsInFolder`. `add` takes files only.
- For `seal`, `open` and `close`, an explicit path whose `<path>.amaga` does not exist is refused (not a managed secret; use `add`).
- A path given twice counts once. `seal`, `open` and `close` decrypt and check every selected secret before they write or delete anything, so one refusal changes nothing.
- Every command except `status` refuses while `git ls-files -u -- '*.amaga'` is non-empty. `status` lists the unmerged files.
- Every command that loads the repository, `status` included, refuses while `git ls-files -u -- .amaga/partitions .amaga/epochs` is non-empty: `UnmergedEpoch`, listing the paths, with the hint `git checkout --ours -- <paths> && git add <paths>`, then `git-amaga rotate` (section 8). A conflicted `members` file is resolved by editing it, as a text file, before `git add`.
- In no-argument mode the list leaves out, without a warning, secrets whose label names a partition that does not list the actor (5.7). Reading a label needs no key.

Every ciphertext, plaintext and base-file write goes through one helper:
1. Write `<path>.amaga-tmp`. On Unix, plaintext temp files are created with at most mode `0600`, then, if the mode has group or other bits, set to it exactly once written (ADR-0019).
2. `sync_all`.
3. `std::fs::rename` (replaces the target on Windows too).

Commands that need an identity load it once (5.5), and the actor comes from it. Encrypting a secret needs only the public key in `current-epoch`, and wrapping an epoch only the member keys; neither needs gpg. Decryption unwraps epochs as in 5.6.

**Partition access:** `Context::decrypt` reads the label first. If the actor is not in that partition, it returns `NotInPartition` (naming the partition and the path) without trying any epoch. Commands that act on a partition by name (`rotate --partition`, `partition add`/`remove`/`move`, `add --partition`, `user add --partition`) need the actor in it too. Being listed in `members` is the check; the epoch still enforces it cryptographically (section 4).

**Stale guard:** a command that writes into partition P (`add`, `seal`, `dismiss`, `user add`, `partition add`, `partition move`) first requires P to be up to date (5.7). It checks every partition it will write into before writing anything, else `EpochStale(p)` ("partition 'p' differs from its current epoch; run `git-amaga rotate --partition p` first"). This unwraps P's current epoch. It keeps new content away from a key that was removed by hand (ADR-0012), and keeps `user add`/`partition add` from re-wrapping an epoch that a removed key can still open.

`KEY` arguments (`init`, `user add`) are classified in this order (ADR-0013):
1. Starts with `age1`: an age recipient.
2. An existing file whose name ends in `.asc`: an armored OpenPGP public key file.
3. Anything else: a GPG key spec (key ID, fingerprint, email or user ID) looked up in the local keyring (7.4).

At most one OpenPGP key (file or lookup) is allowed per member. It must pass 5.1 and the add-time check: neither the primary key nor the selected subkey may be expired, judged from the `key_expiration_time()` of the newest self-signature plus the key's `created_at()`. The `.asc` (file contents or gpg's export) is stored byte-for-byte. For each OpenPGP key, print `<name>: GPG key <PRIMARY-FPR> "<first user ID>"`.

| Command | Behaviour |
|---------|-----------|
| `keygen [PATH]` | Generate `x25519::Identity`. Default path is `home_dir()/.config/git-amaga/identity.txt`. Refuse to overwrite. Write `# public key: age1…` followed by the secret key (0600 on Unix). If `amaga.identity` is unset in global config, set it. Print the public key on stdout (kept alone so scripts can capture it), then on stderr: `to join a repository, send this to a member: git-amaga user add <name> age1…` with the real key, and a second line with `user add-key` for someone who is already a member. |
| `keys` | ADR-0020. The keys on this computer: every identity in the configured file (5.5), then every key of one `gpg --list-secret-keys --with-colons`, each with the member it belongs to, or `not in this repository`; revoked, expired or disabled gpg keys are marked. Then every member's keys, marked `on this computer` when they match (age: same recipient; gpg: same primary fingerprint). Without a repository or `.amaga/` only the first part. A missing `gpg` is skipped, a failing one is a warning. When no member key is local, stderr says what to send to a member: the `user add` line for an age key, else the export command of the first usable gpg key. |
| `init <name> [KEY…]` | Requires a Git repo and no `.amaga/`. With no `KEY`, use the configured age identity's public keys (error if there is none). `KEY`s follow the rules above, so `init alice alice@example.org` works with a key in the local keyring. Writes the `.gitattributes` lines and the `.gitignore` block (idempotent), then `users/<name>.txt` and/or `users/<name>.asc`, `.amaga/README.md` (what the folder is and how to join; nothing reads it), the first epoch file wrapped to that member, `partitions/default/members` (the name), `partitions/default/current-epoch`, and the audit `init` event. An interruption after `users/` leaves `NoEpoch`; nothing is committed yet, so delete `.amaga/` and rerun. |
| `add [--force] [--partition <p>] <path>…` | Choose the partition (5.7); it must exist and list the actor. Path must be a regular file (not a symlink), inside the repo, and not tracked (`git ls-files --error-unmatch`). If tracked, print the `git rm --cached -- <path>` remediation and stop; never run it. Refuse if `<path>.amaga` already exists. Warn if the plaintext path appears in history (`git rev-list -n1 --all -- <path>`). If `<path>.amaga` appears in history, refuse unless `--force`, and point to `git checkout <rev> -- <path>.amaga` followed by `seal` to keep its exposure state; `--force` says that exposure history is dropped. Stale guard for the partition. Run the ensure-ignored step. Encrypt to the partition's current epoch, with its label, using `next_header(None, …)`. Record the base. Audit `secret.added`. |
| `seal [--force] [<path>…]` | No paths means every secret whose plaintext exists, in the actor's partitions. Stale guard for each selected secret's partition. Each secret keeps its partition. Run the ensure-ignored step. Decide by plaintext state: `InSync` → no-op (ciphertext bytes untouched, even under an older epoch; the base is re-recorded when it differs). `Modified` → encrypt to its partition's current epoch with `plaintext_changed = true`, record base, audit `secret.updated`. `Outdated` / `Conflict` → refuse unless `--force`. When `--force` clears a non-empty `exposed_to`, warn that the needs-rotation flag is being cleared and that the local copy may hold the old value. |
| `open [--force] [<path>…]` | No paths means all. Decrypt and authenticate fully, refuse if the plaintext path is tracked in the index (same remediation as `add`), then run the ensure-ignored step, before writing anything. Every selected secret's `amaga-mode` attribute is read and validated in one `git check-attr` call before the first write (ADR-0019). `Closed` / `Outdated` → write the plaintext with the attribute's mode, else the replaced file's mode, else `0600`. `InSync` → no-op, except the base is re-recorded when it differs. `Modified` / `Conflict` → refuse unless `--force`. Record base. |
| `diff [<path>…]` | ADR-0020. No paths means every secret whose plaintext exists, in the actor's partitions. For each one whose plaintext differs, a unified diff from the decrypted `.amaga` to the plaintext (so an `Outdated` plaintext shows the incoming change reversed), or one line when either side is not UTF-8. Nothing is written, not even a temporary file. Exits 0 with or without differences. |
| `close [<path>…]` | Delete the plaintext only when `InSync`. Drop the base entry. |
| `remove <path>…` | Needs at least one path. Refuse unless every plaintext exists and is `InSync` (so the user keeps a copy; `open` or `seal` first), checked for all paths before anything is deleted. Delete the `.amaga` file and the base entry. Leave the plaintext and its ignore entry alone. Audit `secret.removed`. If the `.amaga` cannot be read or decrypted (corrupt, not encrypted to you, symlink), the error says to drop it with `git rm <path>.amaga`. |
| `user list` | ADR-0020. Needs no identity. Every member by name: their partitions, `(you)` if an identity on this computer is theirs (found as in 5.5), then their keys, each in full. Warns about listed names that are not users, and when the gpg keyring cannot be listed. |
| `user add [--partition <p>]… <name> <KEY>…` | Partitions default to `default`; each must exist, list the actor and pass the stale guard. Refuse if `users/<name>.txt` or `.asc` exists (key changes: decision 5), or if the name is still listed in any `members` file (`UserStillListed`, with the hint `partition remove <p> <name>`): a merge can leave a removed member's name in a partition, and a different person given that name would silently join it. Resolve `KEY`s with the same code as `init` (age key, `.asc` file, or keyring lookup). Validate (5.1 + add-time expiry). Then, in this order: write the member file, audit `user.added`; then per partition, add the name to `members`, audit `partition.member_added`, and re-wrap the partition's current epoch (same key) to its members including the newcomer, atomically. No secret is rewritten (decision 1). Interrupted after the member file: `partition add <p> <name>` finishes it. Interrupted after a `members` file: that partition is stale, and `rotate` finishes the job without flagging anyone. |
| `user add-key <name> <KEY>…` | The member must exist (`UserNotFound`). Stale guard for every partition that lists both them and the actor. `KEY`s resolve and validate as in `user add`; a key already in `.amaga/users` is `UsersDuplicateKey`, and a second OpenPGP key is `MultipleGpgKeys` (replacing one: decision 5). Then: append the age keys to `users/<name>.txt` (comments stay) and/or write `<name>.asc`, audit `user.key_added`, and re-wrap the current epoch (same key) of each of those partitions. No secret is rewritten and nobody is flagged. Each partition that lists them but not the actor becomes stale and gets `PartitionNotRotated`. Interrupted after the file: `rotate` finishes it. |
| `user remove <name>` | Must exist: a user file, a line in some `members` file, or (after an interrupted run) their name in a current epoch the actor can unwrap. Refuse with `LastMember { user, partition }` if they are the only member of any partition. The files being removed are not validated, so a revoked or broken key can still be removed. Re-encrypt (7.1) every partition that lists the actor and either lists them or has a current epoch wrapped to them (their name, or any of their keys), so a rerun after an interruption or a hand edit of `members` still locks them out. The change step removes the name from the `members` file of each partition it re-encrypts, then deletes the user files. Each partition that lists them but not the actor (and so cannot be unwrapped) gets `Warning::PartitionNotRotated` (decision 16); it is unlisted last, after the pointers, so a rerun of `user remove` still reports it (recover by rerunning `user remove`, not `rotate`). |
| `rotate [--partition <p>]…` | Re-encrypt (7.1) the named partitions, each of which must exist and list the actor. With none, re-encrypt every partition that lists the actor; each other partition gets `PartitionNotRotated`. Audit `rotated` per partition. This is also the recovery command. |
| `partition list` | ADR-0020. Needs no identity. Every partition by name: the names it lists, then the `.amaga` paths whose label names it, relative to the directory it runs in. A secret whose label cannot be read or names no partition is a `Skipped` warning. |
| `partition create <p> <member>…` | Valid name, else `InvalidPartitionName`. `PartitionExists` if the directory exists. At least one member, each a user (`UserNotFound`). The actor need not be listed. Writes a new epoch wrapped to the members' keys, then `members`, then `current-epoch` last. Audit `partition.created`, plus `partition.member_added` per member. Interrupted before the pointer: loading fails with `PartitionInvalid` naming it; nothing is committed yet, so delete the directory and rerun. |
| `partition add <p> <member>…` | P exists and lists the actor. Each name is a user (`UserNotFound`) not yet in P (`AlreadyInPartition`). Stale guard for P. Writes `members`, audits `partition.member_added` per name, then re-wraps P's current epoch (same key). No secret is rewritten (decision 1, per partition). |
| `partition remove <p> <member>…` | P exists and lists the actor. Each name is listed in P (`NotAPartitionMember`), and at least one member stays (`LastMember`). Re-encrypt P (7.1); the change step writes `members` and audits `partition.member_removed` per name. Self-removal is allowed. |
| `partition move <p> <path>…` | P exists and lists the actor. Stale guard for P. Decrypt every selected secret first; the actor must be in each source partition. Secrets already in P are left untouched. For the others: `next_header(Some((old, old epoch members)), false, P's current members)`, encrypt to P's current epoch with label P, write atomically, audit `secret.moved`. Plaintext and base are never touched. Prints `moved <path>`. |
| `import-git-crypt [--name <FPR>=<name>]…` | See 7.5 (ADR-0018). |
| `dismiss [--user <name>]… [<path>…]` | ADR-0016. Refuse with `DismissNoTarget` when neither a path nor `--user` is given. No paths means every secret in the actor's partitions; no `--user` means every member in each secret's `exposed_to`. Stale guard for each selected secret's partition. Decrypt every selected secret first (abort before writing if any fails). A `--user` found in no selected secret's `exposed_to` is `NotExposed`; nothing is written. For each secret with something to dismiss: `next_header(Some((old, old members)), false, current members)`, remove the dismissed names, encrypt to its partition's current epoch, write atomically, audit `exposure.dismissed` per name. Other secrets are untouched. Plaintext and base are never touched. Prints `dismissed <path>`. |
| `status` | See 7.2. |
| `completions <shell>` | Print the completion script for `bash`, `elvish`, `fish`, `powershell` or `zsh`. Needs no repository. The bash script also defines `_git_amaga`, which git's own completion calls for `git amaga`; zsh and fish find `git-amaga`'s completion themselves. Each shell is a subcommand, so `completions <shell> --help` shows the install steps for that shell. Without `<shell>`, the list of shells is printed to stderr with exit code 2. |

### 7.1 Re-encrypt (shared by `rotate`, `user remove` and `partition remove`)

Works on a set S of partitions, each listing the actor (ADR-0017).

1. Read and decrypt **every** secret whose label is in S into memory, under whichever epoch the actor holds (5.6), keeping the `members` of the epoch that decrypted each one. If any fails, abort before writing anything and list the files that failed. Secrets of other partitions are read only for their label.
2. The change step: `user remove` removes the name from the `members` file of each partition in S, deletes the user files and appends the audit event (partitions the actor is not in are unlisted after step 5); `partition remove` writes P's `members` and its audit events.
3. For each partition in S, in name order, take the current key set (5.7), generate a new epoch and write its file, wrapped to that key set, with `members` = that key set.
4. For each secret, write `encrypt_to(new epoch of its partition, its label, next_header(Some((old, old members)), false, new members), body)` atomically.
5. Write each partition's `current-epoch`, in name order.

If a run is interrupted:
- After step 2: the membership change is on disk and the partitions in S are stale.
- After step 3: epoch files exist that nothing points to. They are kept (decision 13).
- During step 4 or 5: some secrets are under a new epoch that is not yet current, so they are stale.
- In every case `status` reports stale secrets and rerunning `rotate` completes the work. Exposure marking is still correct, because it comes from each file's own header and the members of the epoch that decrypted it.
- If the actor removed themselves, they are no longer a member and get `NotAMember`. Another member reruns `rotate`.

There is no clean-tree precondition. Unsealed local edits are unaffected, because re-encryption uses the ciphertext payload and plaintext hashes do not change.

Ceiling: all secrets are held in memory at once. Stream per file if anyone stores large files.

### 7.2 `status`

Requires an identity. Prints the members, then `partition <p>: <names>` for every partition, then one line per secret, problems first. Paths are relative to the directory it runs in, like `git status`, so they can be pasted into another command; `partition list` and `diff` do the same, and every other command prints repository-relative paths. A secret outside `default` is shown as `<path> (<p>)`, so a single-partition repository prints its secret lines as before. The current epoch of each partition the actor is in is unwrapped once, when the first of its secrets needs it. A failure becomes that secret's error, not an abort, so other partitions are still reported.

**Errors (exit 1):**
- Invalid user or partition files (a load error, as for every command).
- `.amaga` paths that `git check-attr text` does not report as `unset`.
- A label that is missing or invalid, or that names an unknown partition (5.2, 5.7).
- A set `amaga-partition` attribute of the plaintext path that differs from the label: `in partition <label>, but .gitattributes says <attr>; run git-amaga partition move <attr> <path>, or fix .gitattributes` (decision 17).
- A secret that fails to decrypt (no epoch the actor holds opens it, tampered, unknown `v`, its partition's current epoch cannot be unwrapped).
- Unmerged `.amaga` files.
- **Critical:** plaintext tracked (`git ls-files`), or any managed plaintext path not ignored (`check-ignore --no-index`), checked whether or not the plaintext exists.
- Stale recipients: the secret is under an epoch other than its partition's current one, or that partition is not up to date (5.7). Message `stale recipients; run git-amaga rotate`, plus ` --partition <p>` outside `default`.
- Plaintext state `Modified`, `Outdated` or `Conflict`, each with its action.

**Warning (exit 0):** `NEEDS ROTATION: exposed to charlie`, taken from `exposed_to`.

**Ok:** a secret whose partition does not list the actor shows `not a member`. Only the checks that need no key run for it: `text`, label, attribute, tracked and ignored.

Usage errors exit 2 (clap's default).

### 7.3 Running gpg

- Used only to unwrap an epoch file (5.6), so at most once per epoch per command.
- Decrypt: `gpg --quiet --max-output 16 --decrypt`. The stanza body goes to stdin, which must be closed before waiting. Capture stdout and stderr. `--max-output` bounds the output (verified: gpg exits 2 when it is exceeded).
- Do **not** pass `--batch` or `--pinentry-mode`. gpg-agent must be able to run pinentry for the PIN or for an "insert card" prompt. Piping gpg's stdin and stderr does not affect pinentry.
- On non-zero exit, or output that is not 16 bytes: `GpgError { fpr, stderr }`, reported with the epoch file and the member's name. Pass gpg's stderr through verbatim (for example `decryption failed: No secret key`, or `Operation cancelled` when the card prompt is dismissed), followed by the fixed hint "is the card inserted, and can gpg-agent show a PIN prompt (`export GPG_TTY=$(tty)`)?". Do not parse gpg's messages.
- `gpg` is resolved on PATH; the program name is not configurable (section 13).

### 7.4 Looking up a GPG key (`KEY` rule 3)

1. Spec: the argument as given. If it contains `@`, has no `>` or whitespace and does not start with one of gpg's own prefix characters (`= @ * + # & <`), wrap it as `<spec>`: gpg matches a bare email as a substring (`alice@x` also finds `malice@x`), and `<…>` as an exact address.
2. `gpg --list-keys --with-colons -- <spec>`. Each `pub` record starts a key; the **first** `fpr` record after it holds the primary fingerprint (field 10), and later `fpr` records belong to subkeys. `uid` records give user IDs (field 10, shown as gpg escapes them). Parse this in a pure function, unit-tested on canned output.
   - `pub` records that can never be added are ignored before counting: validity (field 2) `r` (revoked) or `e` (expired), or `D` (disabled) in the capabilities (field 12). So an old revoked key and a new key under one email resolve to the new key.
   - Non-zero exit or no usable `pub` record: `GpgKeyNotFound`: "'<spec>' is not in your local gpg keyring (import it with `gpg --import`, or pass an exported `.asc` file)", plus gpg's stderr. If every match was ignored, the message says "only revoked, expired or disabled keys match". If the spec ends in `.asc` or contains a path separator, the error is `KeyFileNotFound` instead: it is not an existing file and not in the keyring.
   - More than one usable `pub`: `GpgKeyAmbiguous`, listing `<FPR> <first user ID>` for each key, with the hint to pass a fingerprint.
3. `gpg --export --armor --export-options export-minimal -- <FPR>`. Empty output is `GpgKeyNotFound`. The output then goes through 5.1 and the add-time check like a file would.
4. Spawning gpg fails with `NotFound`: `GpgNotFound`: "gpg not found on PATH; pass an exported `.asc` file instead".

No `--batch`/pinentry concerns: neither call touches secret keys. Nothing is fetched from the network (decision 11).

### 7.5 `import-git-crypt` (ADR-0018)

**Checks.** All of these run before anything is written, and each failure is one `Error` variant:
1. Load as usual (identity, actor). The actor must be in `default`, and `default` must pass the stale guard.
2. No managed secret exists yet (decision 19): `ImportNotFresh`.
3. Files: `git ls-files -z` plus `git ls-files -z --others --exclude-standard` (an untracked file that matches a git-crypt pattern would otherwise be added in clear once the filter is gone), then `git check-attr -z --stdin filter` over them. A file is imported when the value is `git-crypt` (key `default`) or `git-crypt-<key>`. If none is: `NothingToImport`.
4. Each file must pass path validation as a plaintext path (7), be a regular file in the working tree (`NotARegularFile`), and have no `<path>.amaga` (`CiphertextExists`). Files whose content starts with the 10 bytes `\0GITCRYPT\0` are collected over all files into `GitCryptLocked(paths)`, with the hint `git-crypt unlock`.
5. No imported path may have staged changes (`git diff --cached --name-only -z`): `ImportStagedChanges(paths)`. `git rm --cached` would refuse them later. Nor unstaged ones (`git diff --name-only -z`): `ImportUnstagedChanges(paths)`. The recovery below (`git reset --hard`) would discard them.
6. Partitions: each key maps to `default`, or to `<key>` lowercased. The name must match the name rule (`InvalidPartitionName`), no two keys may map to one name (`InvalidPartitionName`, naming both), and a partition other than `default` must not exist yet (`PartitionExists`).
7. Holders: for each key that imported files use, the file names `.git-crypt/keys/<key>/0/<FPR>.gpg`. `<FPR>` is 40 hex digits, uppercased; any other name is skipped with a warning. Each `--name <FPR>=<name>` must name a holder fingerprint (`ImportUnknownFingerprint`), with a valid, unused name (`InvalidMemberName`, `UserExists`) that no `members` file lists (`UserStillListed`, as for `user add`). For each distinct fingerprint:
   - A member whose `.asc` has it as its primary or a subkey fingerprint is reused.
   - Otherwise it goes through `keyring::resolve(dir, &[fpr])` (7.4, add-time expiry included). An error becomes `Warning::KeySkipped { fpr, error }`, and the fingerprint is dropped (decision 20).
   - The name is the `--name` value, else `derive_name(first user ID, fpr, taken)` (decision 23). This is a pure function: it takes the address inside the last `<…>`, or the user ID itself if it contains `@`, and keeps the part before `@`. It lowercases that, maps every character outside `[a-z0-9._-]` to `-`, drops leading characters until one is `[a-z0-9]`, and truncates to 64. If the result is empty it uses `gpg-<last 16 hex, lowercase>`. While the name is taken (existing users, names already derived, and names any `members` file lists), it appends `-2`, `-3`…, shortening the base to stay within 64.
   - The resulting users must pass `users::check` (5.1).
8. Each partition's members are its key's remaining holders, plus the actor.

**Writes**, in this order:
1. The ensure-ignored step for every plaintext. The files are still tracked, which ignore rules do not affect.
2. New users: for each, the member file, then audit `user.added` (with `gpg_fpr`/`gpg_uid`).
3. `default`: the `partition add` sequence for its new names. Every other partition: the `partition create` sequence.
4. Every file: encrypt its working-tree bytes to its partition with `next_header(None, …)`, write `<path>.amaga`, record the base, audit `secret.added`. The history checks of `add` are skipped, because every path is in the git-crypt history by definition.
5. One `git --literal-pathspecs rm --cached -q --pathspec-from-file=- --pathspec-file-nul` over every imported path that is tracked (ADR-0018 explains why).
6. Every tracked `.gitattributes` (`git ls-files -z -- .gitattributes '*/.gitattributes'`) outside `.git-crypt/`: drop the tokens `filter=git-crypt`, `filter=git-crypt-*`, `diff=git-crypt` and `diff=git-crypt-*`. Delete a line left with only its pattern, and keep every other byte (comments, other attributes, CRLF). This is a pure function. A quoted pattern (`"a b" filter=…`) is one token.
7. `git check-attr -z --stdin filter diff` over every imported path and its `.amaga` path. A value starting with `git-crypt` is `GitCryptAttributeRemains(paths)`, with the hint to remove it by hand (for example from `.git/info/attributes`). Everything else is already done at this point.
8. Delete `.git-crypt/` from the working tree. Its index entries show as deleted, for the user to stage.

The local git config and `.git/git-crypt/` are not touched (decision 21).

**Result:** `Imported { members, created, changed, warnings }`:
- `members` holds `(name, GpgKey)` for each new member.
- `created` holds the new partitions.
- `changed` holds the `.amaga` paths.
- `warnings` always ends with `Warning::GitCryptHistory`.

**Interrupted:** nothing is committed. Commit `init` before importing. Then `git reset --hard && git clean -fd -- .amaga '*.amaga'` restores the starting state (`clean` without `-x` keeps ignored files), and the import can be rerun.

## 8. Branches and merges

- `*.amaga` files are `binary`, so concurrent edits produce a normal conflict with "ours" left in the working tree and no markers. To resolve: `git checkout --ours|--theirs -- f.amaga && git add f.amaga` (verified: `checkout --theirs` alone leaves the path unmerged), then `git-amaga open --force f` and edit / `seal`. The three-way check makes the stale-plaintext case visible.
- Epoch files are named by their public key, so epochs created on two branches never collide, and none is ever deleted. A secret that arrives under any of them stays readable by that epoch's members.
- **Secrets added on a branch under an older epoch:** after the merge they are under a non-current epoch. `status` reports them stale, and `rotate` re-encrypts them and flags every key of their epoch that the new epoch lacks. This is correct whenever that branch was pushed while those keys had access.
- **Two branches that each `rotate` or `user remove`:** both moved `current-epoch` (a text conflict), and both rewrote every secret (binary conflicts). Every command refuses until the epoch paths are resolved (7). Take either side of `current-epoch`, and either side of each secret, `git add` them, then `rotate`. Exposure stays correct: each file keeps its own `exposed_to`, and both epochs' member sets are on disk.
- **A member added on a branch** (`user add`) rewrites the current epoch file. If the other side did not touch that file, the merge is clean. If the other side moved `current-epoch` (a `rotate` or `user remove`), the result is stale (the newcomer is in `.amaga/users` but not in the current epoch) and `rotate` fixes it. If both sides ran `user add`, the epoch file conflicts: take either side, `git add`, then `rotate`. The side not taken loses its newcomer from that epoch's recorded `members`; that newcomer is not flagged for secrets still under that epoch if later removed. `rotate` right after the merge leaves no secret under it.
- **A member who is not in an old epoch** (added after it ended) cannot decrypt secrets still under it. `open`/`status` report the failure for those files, and their `rotate` aborts before writing (7.1). Any member of that epoch runs `rotate`; after that the newcomer reads everything.
- Concurrent edits to `.amaga/users/` touch different files and normally merge cleanly. After the merge the epoch is stale until someone runs `rotate`.
- **Partitions (ADR-0017).** Everything above holds per partition.
  - A label travels inside its file, so `git mv` keeps a secret's partition.
  - `partition add` on one branch and `rotate --partition p` on another touch `members` and `current-epoch` respectively, so they merge cleanly. The partition is then stale until `rotate --partition p`.
  - Two branches that edit the same `members` file can conflict as text. Every command refuses (7) until the file is edited, `git add`ed, and the partition rotated.
  - Two branches that `partition create` the same name conflict on both files (add/add): take one side of both, then `rotate --partition p`.
  - A secret moved on one branch and edited on another is a normal `.amaga` conflict.
- `.gitignore` and `audit.jsonl` merge by union (verified). Lines from both sides are kept, ordered by side rather than by time. If a hosting platform's merge ignores `merge=union`, resolve the conflict by keeping both sides' lines.
- A sealed but uncommitted `.amaga` file discarded with `git checkout`/`reset` makes the plaintext `Outdated`. The plaintext is then the only copy of that content: `seal --force` it rather than `open` (README).

## 9. Removal workflow (README)

1. Revoke the person's repository access at the hosting provider.
2. `git-amaga user remove charlie`, review `git status` (the user file, the `members` files, a new `.amaga/epochs/` file and `current-epoch` per partition, and every secret in those partitions), and commit everything in one commit. If a warning names a partition you are not in, one of its members runs `git-amaga rotate --partition <p>` and commits; until then that partition is stale and charlie's key still opens it.
3. `git-amaga status` lists every secret marked `NEEDS ROTATION`.
4. Rotate each real credential, edit the plaintext, `seal`, and commit, until nothing is flagged.
5. If charlie's keys are known to be destroyed, or a secret needs no rotation, `git-amaga dismiss --user charlie [<path>…]` clears the flag instead of step 4, and commit. The audit log records who dismissed it.

Adding a member without giving them the history of the current epoch: `git-amaga rotate`, then `user add` (decision 1). For another partition: `rotate --partition <p>`, then `user add --partition <p>` or `partition add`.
