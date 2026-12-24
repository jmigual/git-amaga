# ADR-0020: Commands that only read

**Status:** Accepted (plan.md §7); amends plan.md §1 change 11, which had dropped `user list`

## Context
Change 11 dropped `user list` because `status` shows the members. In use that was not enough:
- `status` needs an identity that is a member, and unwraps epochs, so a GPG member may be asked
  for a PIN. Someone who is about to join cannot run it.
- It prints names and key types, but no key, so a member cannot check whose key is enrolled.
- It does not say which member the caller is, and it does not group the secrets by partition.

## Decision
- `user list` prints every member with their public keys and partitions, and marks the caller.
- `partition list` prints every partition with its members and secrets.
- Both read only committed files and the readable labels. They need no identity, decrypt nothing
  and write nothing. A gpg keyring that cannot be listed is a warning.
- Keys are printed in full, because a shortened key cannot be compared safely.

## Alternatives considered
- More output in `status`: it would still need an identity, and it is already the longest output.
- `status --json`: still dropped; nobody asked for it, and the library returns typed results.
- `audit show`: still dropped (ADR-0008); `.amaga/audit.jsonl` is one JSON object per line.
