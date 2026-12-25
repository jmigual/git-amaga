# Principles, scope and threat model

Part of the [git-amaga plan](../adrs/plan.md); section numbers are the plan's.

## 3. Principles and scope

- **Explicit files, no Git filters.** `secrets/prod.env` (plaintext, ignored) sits next to `secrets/prod.env.amaga` (age ciphertext, tracked). `git status` always shows exactly what will be committed.
- **Never stage, commit, or silently overwrite/delete plaintext.** Commands change the working tree and print which repository files changed. The one exception is `import-git-crypt`, which runs `git rm --cached` on the plaintexts it imports (ADR-0018): once the git-crypt filter is gone, each one would otherwise be a tracked plaintext modification.
- **Whole-file semantics.** Exposure and "changed" are per file, not per value inside a file. Status says "content changed since exposure", never "credential rotated".
- **Re-encryption is not credential rotation.**
- **Established crypto only:** the age format via the `age` crate. OpenPGP encryption via `pgp` (rPGP), and OpenPGP decryption via the user's `gpg`. Nothing hand-rolled. The only extension is the `pgp` stanza, written through age's public `Recipient`/`Identity` traits.
- **One crate, no traits of our own, no async, no daemon.** Run the `git` and `gpg` CLIs as subprocesses (no libgit2, no gpgme). Never through a shell.
- **Fail closed.** Decrypt/auth failure, unknown header version, invalid user file → error with a remediation hint. Never write partial plaintext. Panics are bugs.

Out of scope for v1: per-file ACLs (partitions, ADR-0017, cover named sets of files), rotating external credentials, a key server/KMS, merge helpers, history rewriting, signed audit, malicious authorised users or malicious repository writers, symlinked secrets (rejected), passphrase-protected identity files.

## 4. Threat model

**Guarantees**
- People who can read the repository without a member identity cannot decrypt current secrets.
- A member who is not listed in partition P cannot decrypt secrets under P's current epoch, because it is not wrapped to their keys (5.7). The label check (`NotInPartition`) is a convenience; the epoch enforces access.
- After `user remove X`, every secret in a partition the actor is in is re-encrypted to a new epoch whose key is not wrapped to X. Partitions the actor is not in are named in a warning and stay stale until one of their members runs `rotate` (decision 16).
- A newly added member cannot decrypt ciphertext from epochs that ended before they were added (decision 1).
- Modified ciphertext fails authentication (age payload AEAD and header MAC), for secrets and epoch files alike.
- Every secret that a removed key could have read, through an epoch wrapped to that key, is flagged until its content changes or the flag is dismissed.
- Plaintext that is tracked or not ignored is reported as critical.

**Limitations (README and `--help`)**
- A removed user keeps any plaintext they saw, and can still decrypt historical commits from epochs they were in. Only rotating the external credential fixes that. The tool can only flag it.
- A member added by `user add` can decrypt every version committed under the current epoch, including versions from before they joined (decision 1).
- age has no sender authentication. Anyone with write access can replace user files, epoch files or `current-epoch`, or forge ciphertext. Use branch protection, review and signed commits. The original design had the same exposure via `users/` and `key.age`.
- Partition names, their member lists, and the partition of each secret (its label stanza) are readable without a key.
- A compromised member identity exposes everything that member can read. A leaked epoch secret key exposes every secret version under that epoch; `rotate` moves to a new one.
- The audit log is informational. Its integrity is whatever Git history gives you. `dismiss` is a human assertion recorded there, not a check.
- After `import-git-crypt`, every former holder of a git-crypt key (including holders of exported symmetric keys) can still read the imported files in old commits. Only rotating the credentials fixes that (ADR-0018).
- GPG keys come only from the committed `.asc` files. `init`/`user add` may export a key from the local public keyring (7.4), but loading never reads the keyring, and the tool never contacts a keyserver. A revocation or a new subkey takes effect when the member commits a re-exported `.asc` and someone runs `rotate`.
- A GPG key that expires after `user add` is still encrypted to (decision 9).
- GPG decryption trusts the `gpg` on PATH and its agent. It costs one `gpg` call per partition a command touches (its current epoch), plus one per older epoch while a secret is still under it. A card set to touch-always needs one touch per partition.
- Manual escape hatch for age members, two `age -d` commands (the epoch key goes to a private temporary file outside the repository, so it cannot be committed; delete it afterwards):

  ```sh
  k=$(mktemp)
  age -d -i ~/.config/git-amaga/identity.txt ".amaga/epochs/$(cat .amaga/partitions/default/current-epoch).age" | tail -n +2 > "$k"
  age -d -i "$k" secrets/prod.env.amaga | tail -n +2 > secrets/prod.env
  rm "$k"
  ```

  `tail` drops the one-line JSON header of each payload. A secret in another partition needs that partition's `current-epoch` (its label: `grep -a -m1 '^-> amaga-partition' f.amaga`), and a secret under an older epoch needs that epoch's file. GPG members cannot decrypt without the tool, because the age CLI cannot take a file key that gpg has unwrapped.

**Epoch keys vs per-file age (decision 1, ADR-0015)**

Epoch keys gain:
- One gpg call (one card touch) per command instead of one per secret.
- `user add` rewrites one epoch file instead of every secret.
- Secrets are one X25519 stanza each, whatever the team size.

Epoch keys lose:
- History privacy from newcomers under the current epoch (decision 1).
- A two-step escape hatch instead of one `age -d`.
- Two more kinds of file (`.amaga/epochs/`, a `current-epoch` per partition, 5.7); the directory grows by one file per `rotate`/`user remove`.
- Recipient-set visibility without decrypting is still missing (only the partition label is readable, 5.7): X25519 stanzas are anonymous, so the member set is recorded inside the encrypted epoch payload, and a secret's epoch is found by trying keys.
