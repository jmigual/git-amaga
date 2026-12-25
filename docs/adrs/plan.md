# git-amaga v1 plan

**Goal:** a single self-contained Rust binary that encrypts whole secret files in a Git repository
as explicit, tracked `*.amaga` ciphertext files next to ignored plaintext, with user add/remove,
key rotation, an audit log, and reliable tracking of which secrets still need their real
credentials rotated after someone lost access. Members hold either an age key or a GPG
(OpenPGP) key.

**Runtime dependencies:** the `git` executable. Members who decrypt with a GPG key also need `gpg`
(2.1+, with gpg-agent). Nobody needs the `age` CLI, and age-only members never need `gpg`.

**Decision records:** the decisions are summarised as ADRs in [`README.md`](README.md).

## Where each section is

The plan is split by topic. Section numbers did not change, so `plan 7.2` in the code and
`plan.md §7.2` in an ADR mean section 7.2 in the file below. Open only the file you need.

| Section | Subject | File |
|---------|---------|------|
| 1, 2, 13 | Design changes, open decisions, deferred work | [`decisions.md`](../spec/decisions.md) |
| 3, 4 | Principles, scope, threat model | [`threat-model.md`](../spec/threat-model.md) |
| 5, 6 | On-disk formats, exposure and plaintext-state rules | [`formats.md`](../spec/formats.md) |
| 7, 8, 9 | Commands, branches and merges, removal workflow | [`commands.md`](../spec/commands.md) |
| 10, 14.2, 14.3 | Dependencies, layout, core API, rendering contract | [`implementation.md`](../spec/implementation.md) |
| 11 | Tests | [`tests.md`](../spec/tests.md) |
| 12, 14.1, 14.4, 14.5, 15, 16 | Finished build steps (history) | [`build-steps.md`](../archive/build-steps.md) |
