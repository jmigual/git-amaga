# ADR-0020: Commands that only read

**Status:** Accepted (plan.md §7); amends plan.md §1 change 11, which had dropped `user list`

## Context
Change 11 dropped `user list` because `status` shows the members. In use that was not enough:
- `status` needs an identity that is a member, and unwraps epochs, so a GPG member may be asked
  for a PIN. Someone who is about to join cannot run it.
- It prints names and key types, but no key, so a member cannot check whose key is enrolled.
- Nothing answers "why can I not open this?": no command shows which local keys the tool sees.
- It does not say which member the caller is, and it does not group the secrets by partition.

## Decision
- `user list` prints every member with their public keys and partitions, and marks the caller.
- `partition list` prints every partition with its members and secrets.
- `keys` prints the keys whose secret half is on this computer (the configured identity file and
  `gpg --list-secret-keys`) and the members' keys, and marks the matches. It works outside a
  repository. When nothing matches, it says what to send to a member.
- These three read only committed files, the readable labels and the local key lists. They need no identity, decrypt nothing
  (so no PIN) and write nothing. A gpg keyring that cannot be listed is a warning.
- `diff` shows the plaintext edits that are not sealed yet. It needs the member's key, since it
  decrypts. It compares in memory with the `similar` crate and writes no temporary file.
- Keys are printed in full, because a shortened key cannot be compared safely.

## Alternatives considered
- `git diff --no-index` for `diff`: applies the user's filters, `textconv` and line-ending settings
  to the plaintext, and can hand it to an external diff program.
- More output in `status`: it would still need an identity, and it is already the longest output.
- `status --json`: still dropped; nobody asked for it, and the library returns typed results.
- `audit show`: still dropped (ADR-0008); `.amaga/audit.jsonl` is one JSON object per line.
