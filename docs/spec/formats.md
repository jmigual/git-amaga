# On-disk formats and core rules

Part of the [git-amaga plan](../adrs/plan.md); section numbers are the plan's.

## 5. On-disk formats

```text
repo/
├── .amaga/
│   ├── users/alice.txt          # age recipients file: "age1…" per line, '#' comments, blank lines ok
│   ├── users/bob.asc            # one armored OpenPGP public key (gpg --export --armor --export-options export-minimal)
│   ├── partitions/default/members        # member names, one per line (5.7)
│   ├── partitions/default/current-epoch  # one line: the partition's current epoch public key
│   ├── partitions/production/…  # the same two files for every other partition
│   ├── epochs/age1….age         # one per epoch: its secret key, age-encrypted to its partition's members (5.6); never deleted
│   ├── README.md                # written by init: what this folder is and how to join; nothing reads it
│   └── audit.jsonl              # append-only, merge=union
├── .gitattributes               # "*.amaga binary", ".amaga/audit.jsonl merge=union", ".gitignore merge=union", ".amaga/epochs/* binary"
├── .gitignore                   # managed block, see 5.4
└── secrets/prod.env.amaga       # tracked ciphertext with a partition label; secrets/prod.env is ignored plaintext
```

### 5.1 Users

- A member is `<name>.txt` and/or `<name>.asc`. The name (file stem) must match `[a-z0-9][a-z0-9._-]{0,63}` (lowercase, so names cannot collide on case-insensitive filesystems). Any other file in `users/` is an error.
- `.txt` content: one `x25519::Recipient` per line. Strip `\r` on read (autocrlf).
- `.asc` content: exactly one armored transferable public key. On every load (rPGP 0.20 names):
  - `SignedPublicKey::from_string_many` yields exactly one key.
  - `verify_bindings()` succeeds. It also rejects third-party certifications, so the error hint is `gpg --export --armor --export-options export-minimal <fpr>`. Verified: a key certified by another key fails, and its export-minimal export passes.
  - The primary key has no `KeyRevocation` signature in `details.revocation_signatures`.
  - The **encryption subkey** is the newest (`created_at`) subkey that has no `SubkeyRevocation` signature, whose newest `SubkeyBinding` signature has `key_flags().encrypt_comms() || encrypt_storage()`, and that rPGP can encrypt to, checked by a trial `encrypt_to_key` with the builder `PgpRecipient` uses (so ElGamal subkeys are skipped). If there is none, error with the hint `gpg --quick-add-key <fpr> default encr`. Encrypting to the primary key is not supported.
  - Expiry is not checked here (change 18).
- Key string (used in headers and comparisons): `age1…`, or `pgp:<FPR>` with `<FPR>` the encryption subkey fingerprint as uppercase hex (`format!("{:X}", subkey.fingerprint())`, the same form gpg prints).
- Validation errors:
  - any `.txt` line that does not parse, or any `.asc` that fails the checks above;
  - a member with zero keys;
  - the same key string, or the same OpenPGP primary fingerprint, appearing twice anywhere across all users;
  - no user files at all.
- The set of user files *is* the current membership. The current epoch records which of these keys it is wrapped to (5.6); when the two differ, the epoch is stale.

### 5.2 Secret file (`*.amaga`)

A standard binary age file encrypted to exactly one key, the X25519 public key of its partition's current epoch (5.6). Its header also holds one **label stanza** naming the partition (5.7):

```text
-> amaga-partition production
<empty body line>
```

- Written by `secret::Label(<p>)`, a type implementing `age::Recipient`. Its `wrap_file_key` ignores the file key and returns one `Stanza { tag: "amaga-partition", args: vec![p], body: vec![] }` with an **empty** label set, like X25519, so age accepts the mix (5.2.1).
- Read without any key by `secret::label_of(ciphertext)`. The first line must be `age-encryption.org/v1`. Header lines are scanned up to the `---` line, and a line starting with `-> ` opens a stanza (base64 body lines never contain `-`, `>` or a space). There must be exactly one `amaga-partition` stanza, with one argument that matches the name rule (5.1). Otherwise the result is `PartitionLabelInvalid(path)`.
- The header MAC covers the label, so decrypting a file whose label was changed fails authentication. age clients, `age -d` included, ignore the stanza.

The decrypted payload is:

```text
{"v":2,"exposed_to":{"charlie":["age1…"]}}\n
<body: the plaintext bytes, arbitrary binary>
```

- The header is one compact JSON line (serde_json never emits a raw newline).
- Parse rules: split at the first `\n`, use `deny_unknown_fields`, `v` must be `2` or it is an error (`UnsupportedVersion`; 0.1.0 secrets have `v` 1) and the file is not modified. `exposed_to` is omitted when empty, so a new secret's header is `{"v":2}`.
- `exposed_to` is a `BTreeMap<String, BTreeSet<String>>` (user name → key strings, 5.1).
- The header does not name the epoch: a secret is under the epoch whose key decrypts it (5.6).
- "Stale": the secret is under an epoch other than its partition's current one, or that current epoch is not up to date (5.7). Compare keys only; names are just labels.

### 5.2.1 `pgp` stanza

Used in epoch files only (5.6); a secret has a single X25519 stanza plus its label (5.2).

```text
-> pgp <FPR>
<age base64 body: a binary OpenPGP message, PKESK v3 to the subkey + SEIPD v1 (AES-256),
 whose literal data is the 16-byte age file key>
```

- **Encrypt:** a recipient type implementing `age::Recipient`, holding the selected subkey (`SignedPublicSubKey`) and `<FPR>`. `wrap_file_key(&self, &FileKey) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError>` returns one `age_core::format::Stanza { tag: "pgp", args: vec![fpr], body }` and an **empty** label set. X25519 also returns an empty set, and age only rejects recipients whose label sets differ, so the two can be mixed. Build the body with `MessageBuilder::from_bytes("", key.expose_secret().to_vec()).seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256)`, then `.encrypt_to_key(&mut rng, &subkey)?`, then `.to_vec(&mut rng)?`, using `rand::thread_rng()`. Map rPGP errors to `EncryptError::Io(io::Error::other(..))`. Use SEIPD v1 because GnuPG does not implement RFC 9580 SEIPD v2.
- **Decrypt:** a `GpgIdentity { fprs }` implementing `age::Identity`. `fprs` holds **all** subkey fingerprints of every held member's `.asc`, so files written before a subkey change still match. `unwrap_stanza(&self, &Stanza) -> Option<Result<FileKey, DecryptError>>` returns `None` unless the tag is `pgp` and there is exactly one argument, which is in `fprs`. Otherwise it runs gpg (7.3) and requires exactly 16 output bytes, returning `FileKey::new(Box::new(bytes))`. Failures are `Some(Err(DecryptError::Io(io::Error::other(GpgError{..}))))`. `GpgIdentity` overrides `unwrap_stanzas` to try every `pgp` stanza in the header instead of stopping at the first match, returning the first success, or else the first failure, or else `None`, so one held key's gpg error cannot mask another held key's success.
- age clients ignore stanzas they do not know: `x25519::Identity::unwrap_stanza` returns `None` for any other tag, and `age -d` follows the spec. age adds its own random "grease" stanza, which `GpgIdentity` ignores.

### 5.3 Audit log

One JSON object per line, written by the tool and never parsed by it:

```json
{"time":"2026-10-02T12:34:56Z","actor":"alice","event":"user.removed","user":"charlie"}
```

- Events:
  - `init`
  - `user.added` / `user.key_added` / `user.removed` (with `user`)
  - `rotated` (with `partition`), one per re-encrypted partition
  - `partition.created` (with `partition`); `partition.member_added` / `partition.member_removed` (with `partition` and `user`), one per member, also written by `partition create`, `user add` and `import-git-crypt`
  - `secret.moved` (with `path` and `partition`, the new one)
  - `secret.added` / `secret.updated` / `secret.removed` (with `path`)
  - `exposure.dismissed` (with `path` and `user`), one per secret and member (`dismiss`, ADR-0016)
- `init`, `user.added` and `user.key_added` also carry `gpg_fpr` (primary fingerprint) and `gpg_uid` (first user ID) when the member has an `.asc`, read from the validated key whether it came from a file or from the keyring (7.4).
- `secret.updated` means the plaintext changed. It is never written for a re-encryption.
- Time is UTC RFC 3339, from `SystemTime`, using a ~15-line days-to-civil conversion with a unit test. This avoids a dependency for one formatter.

### 5.4 `.gitignore` and `.gitattributes`

`init` appends the `.gitattributes` lines if they are missing. It also creates a block in the root `.gitignore`:

```gitignore
# BEGIN git-amaga
*.amaga-tmp
/secrets/prod.env
# END git-amaga
```

- **Ensure-ignored step** (used by `add`, `seal`, `open`): if `git check-ignore -q --no-index -- <path>` already succeeds, do nothing. Otherwise insert a root-anchored entry (`/` separators; backslash-escape `\ * ? [ ! #` and trailing spaces) on the line before the last `# END git-amaga`, or append a new block if there is none. Then re-check, and abort if the path is still not ignored (for example because of a negation rule elsewhere). `--no-index` also works for paths that do not exist yet.
- The block is **append-only**. No command deletes entries, so a teammate's plaintext stays ignored after they pull a `remove`. Stale entries are harmless.
- Lines outside the block are kept byte-for-byte. The tool never parses the block; `check-ignore` is the only source of truth.
- `.gitignore merge=union` means two branches that each `add` a secret merge without conflict. Verified: both inserted lines land inside the block and the shared `# END` line stays once. Union also applies to the user's own lines. For an ignore file that can only add ignore rules back, which is acceptable.

### 5.5 Local state (not committed)

- **age identity:** `git config --type=path amaga.identity` (any scope, `~` expanded) holds the path to an age identity file. If it is unset, use the `keygen` default path when that file exists. Only `AGE-SECRET-KEY-1…` lines are accepted, and the file may contain several. Parse each line with `x25519::Identity::from_str`, so the public keys are available for matching the actor.
- **GPG identity:** probed only when no age identity matches a member, so age users never start gpg. For each `.asc` member, run `gpg --list-secret-keys --with-colons <PRIMARY-FPR>`. Exit 0 means held, card stubs included; any other exit means not held (verified: exit 2 for a public-only key and for an unknown key). If spawning fails with `NotFound`, gpg is absent and every GPG member is skipped silently.
- **Actor:** the member matching an age identity, or else the first held GPG member by name. If there is none, the error is `NotAMember`. It lists each member with its key kinds and the remediation: `keygen` and have a member run `user add`, set `amaga.identity`, or import your GPG secret key / insert your card. It adds "gpg not found on PATH" when `.asc` members exist and gpg was absent.
- **Decryption identities:** age identities first, then one `GpgIdentity` for the held members. They unwrap epoch files only (5.6); secrets are decrypted in-process with the epoch's identity. age takes the first identity that claims any stanza (`find_map` over identities in `Decryptor::decrypt`), so gpg runs only when no age identity matches.
- **Base hashes:** stored at `$(git rev-parse --path-format=absolute --git-path amaga-base)`. Verified: in a linked worktree this resolves to `.git/worktrees/<wt>/amaga-base`, i.e. per worktree.
- Base file format: lines of `<sha256-hex> <repo-relative-path>`, rewritten atomically. It records the SHA-256 of the body the local plaintext was last synchronised with.

### 5.6 Epochs (ADR-0015)

- An epoch is a key pair from `x25519::Identity::generate()`. Its id is its public key string (`age1…`, lowercase bech32, so safe on case-insensitive filesystems and unique across branches).
- **Epoch file** `.amaga/epochs/<age1…>.age`: a standard binary age file encrypted to every member key, X25519 stanzas for `.txt` keys and `pgp` stanzas (5.2.1) for `.asc` keys. Payload:

  ```text
  {"v":2,"members":{"alice":["age1…"],"bob":["pgp:97509ABD…"]}}\n
  AGE-SECRET-KEY-1…\n
  ```

  - Header rules as in 5.2. `members` is the `Recipients` map (5.1) of the keys the file is wrapped to. It is the exposure record (6.1); names are labels.
  - Body: exactly one `AGE-SECRET-KEY-1…` line (`\r` stripped). Its public key must equal the file name, otherwise `EpochInvalid`.
  - Every epoch belongs to one partition (5.7); its `members` are that partition's member keys when it was written. Nothing in the file names the partition.
- Written by `init`, `rotate`, `user remove`, `partition create` and `partition remove`; rewritten in place (same key, more members) only by `user add` and `partition add`. Never deleted (decision 13).
- **Pointer** `.amaga/partitions/<p>/current-epoch`, one per partition: one line, the current epoch's public key (`\r` stripped). A missing `default` pointer → `NoEpoch` (a 0.1.0 repository, a pre-partition 0.2.0 layout, or an interrupted `init`). Unparsable, or naming a missing epoch file → `EpochInvalid`.
- Names in `.amaga/epochs/` other than `<age1…>.age` are ignored, for example an `.amaga-tmp` left by an interrupted write.
- **Unwrapping** uses the member identities (5.5). Each epoch is unwrapped at most once per command, the first time the command needs it. A secret is tried first against the current epoch of the partition in its label. A failure there aborts the command with `EpochUndecryptable`, naming the epoch file and, for a gpg failure, the member (`status` reports it per secret instead, 7.2). A secret that this epoch cannot decrypt (`NoMatchingKeys`) is tried against the other epoch files in name order, those an age identity unwraps first and those that need gpg after (a smartcard prompts once per gpg unwrap). Epochs without a stanza for the actor fail without spawning gpg. If none decrypts it, that secret fails.
- **Up to date:** defined per partition in 5.7. Otherwise the partition's epoch is stale.
- `.gitattributes` gets `.amaga/epochs/* binary` for the same reason as `*.amaga binary` (change 8). `current-epoch` stays text, so a conflict on it is visible in diffs.

### 5.7 Partitions (ADR-0017)

- One directory `.amaga/partitions/<p>/` per partition. `<p>` follows the name rule (5.1). Every entry of `.amaga/partitions/` must be such a directory holding both `members` and `current-epoch`; anything else is `PartitionInvalid`. Other names inside a partition directory are ignored, such as an `.amaga-tmp` left by an interrupted write. `init` creates `default`, which always exists; there is no command to delete a partition.
- `members`: one member name per line; `\r` is stripped, blank lines are ignored, and duplicates collapse. The tool writes the names sorted, ending with `\n`. A line that is not a valid name (5.1) is `PartitionInvalid("<p>: <reason>")`, with the hint to edit the file. A valid name that is not a user grants nothing, and `status` warns about it (`Warning::UnknownMember { partition, name }`). This is the state a hand-deleted user file or a merged `user remove` leaves, and it makes the partition stale instead of blocking every command (ADR-0012). At least one listed name must be a user, else `PartitionInvalid`, because an epoch wrapped to nobody can never be opened.
- The **key set** of P is the keys of the users listed in P. P is **up to date** when the `members` key set of P's current epoch equals P's key set. Membership states intent; access is cryptographic: a newly listed name reads P only after P's current epoch is re-wrapped (`partition add`, `user add`) or rotated.
- The actor **is in P** when P's `members` lists the actor's name (5.5).
- A secret's partition is its label (5.2). A label naming no existing partition is `UnknownPartition`.
- **Choosing at `add`:** `--partition <p>`, else the value of `git check-attr amaga-partition -- <plaintext path>`, else `default`. An attribute that is `set` or `unset` without a value, or whose value is not a valid name, is `PartitionAttributeInvalid(path)`. After `add`, nothing reads the attribute except the `status` mismatch check (7.2).
- No new `.gitattributes` line: `members` and `current-epoch` stay text, so conflicts on them are visible.

## 6. Core rules (pure functions, unit-tested)

### 6.1 Exposure rule: `next_header(old: Option<(&Header, &Recipients)>, plaintext_changed: bool, new_members: &Recipients) -> Header`

`old` pairs the file's current header with the `members` of the epoch that decrypted it; `new_members` are the `members` of the epoch the file is written to (5.6).

```text
exposed_to = if old is None or plaintext_changed: {}
             else: old.header.exposed_to ∪ { (user, key) in old.members | key ∉ keys(new_members) }
```

Every secret write goes through this function (`dismiss` then removes the dismissed names, ADR-0016). Consequences:

- `user remove` flags every existing secret.
- `rotate` changes nothing; `user add` rewrites no secret.
- An edited and sealed file is cleared.
- A secret added after a removal is never flagged.
- A file merged in from a branch, still under an epoch wrapped to the removed user, gets flagged on the next `rotate`.
- Rewriting under the same epoch (e.g. `dismiss` of an up-to-date secret) adds nothing.
- `partition remove P bob` flags bob only in P's secrets (ADR-0017).
- `partition move Q f` flags the keys of f's old epoch that Q's current epoch lacks. Moving into a wider partition flags nobody.

### 6.2 Plaintext state: `plaintext_state(P: Option<&[u8]>, C: &[u8], B: Option<Hash>) -> State`

P = local plaintext, C = decrypted ciphertext **body** (after the header line), B = base hash, h = SHA-256.

| Condition | State | Meaning / action |
|-----------|-------|------------------|
| P absent | `Closed` | fine |
| P == C | `InSync` | fine |
| P ≠ C, B == h(C) | `Modified` | local edit; `seal` |
| P ≠ C, B == h(P) | `Outdated` | repository version changed (pull/merge, or a `git checkout`/`reset` of the `.amaga` file); `open` replaces the local copy, `seal --force` keeps it |
| otherwise | `Conflict` | both changed or base unknown; `seal --force` keeps local, `open --force` takes the repository version |
