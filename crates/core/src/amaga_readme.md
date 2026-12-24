# Encrypted secrets, managed by git-amaga

Each secret in this repository is committed as an encrypted `*.amaga` file. The decrypted file
next to it is ignored by Git and is never committed.

This folder says who can read the secrets. Nothing in it can decrypt them without a member's key.

- `users/`: the public keys of the members.
- `partitions/`: named groups of secrets, and the members who can read each one.
- `epochs/`: the keys of the secrets, encrypted to the members.
- `audit.jsonl`: a log of the changes.

## I am new here. How do I read the secrets?

1. Install [git-amaga](https://github.com/jmigual/git-amaga).
2. Run `git amaga keygen`. To use a GPG key instead, run `git amaga keys`.
3. Send what it tells you to a member. `git amaga user list` shows who they are.
4. When they have run it and pushed, run `git pull`, then `git amaga open`.

## I want to change a secret

1. Edit the decrypted file. `git amaga diff` shows the change.
2. Run `git amaga seal`, then commit the `*.amaga` file.

`git amaga status` shows problems and how to fix them. `git amaga --help` may need the man pages;
`git-amaga --help` always works.
