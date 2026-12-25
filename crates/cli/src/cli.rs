//! The clap definitions of `git-amaga`.

use std::path::PathBuf;

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

#[derive(Parser)]
#[command(
    name = "git-amaga",
    version,
    about = "Encrypted secret files for Git repositories"
)]
pub(crate) struct Cli {
    /// Run as if started in this directory, like `git -C`.
    #[arg(short = 'C', long = "repo", value_name = "PATH", global = true)]
    pub(crate) dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Generate an age identity and print its public key.
    Keygen {
        /// Where to write the identity (default: ~/.config/git-amaga/identity.txt).
        path: Option<PathBuf>,
    },
    /// Show the keys on this computer and the keys in this repository, and which ones match.
    Keys,
    /// Initialize this repository: create the first member and the managed state.
    Init {
        /// The new member's name.
        name: String,
        /// `age1…` recipients, an armored OpenPGP public key file (`.asc`), or a key in the local
        /// gpg keyring (key ID, fingerprint, email or user ID).
        keys: Vec<String>,
    },
    /// Encrypt new plaintext files as `.amaga` ciphertext.
    Add {
        /// Overwrite the refusal when `<path>.amaga` appears in git history.
        #[arg(long)]
        force: bool,
        /// The partition to encrypt into (default: the `amaga-partition` attribute, else `default`).
        #[arg(long, value_name = "NAME")]
        partition: Option<String>,
        /// Plaintext or `.amaga` paths to add.
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Re-encrypt local plaintext edits.
    #[command(visible_alias = "lock")]
    Seal {
        /// Seal an `Outdated`/`Conflict` plaintext, overwriting the repository version.
        #[arg(long)]
        force: bool,
        /// Plaintext or `.amaga` paths, or folders, to seal (default: every secret whose plaintext exists).
        paths: Vec<String>,
    },
    /// Decrypt secrets to local plaintext.
    ///
    /// A plaintext gets the mode of its `amaga-mode` attribute (0600, 0640, 0604 or 0644), else
    /// the mode of the file it replaces, else 0600.
    #[command(visible_alias = "unlock")]
    Open {
        /// Discard local edits and take the repository version.
        #[arg(long)]
        force: bool,
        /// Plaintext or `.amaga` paths, or folders, to open (default: every secret).
        paths: Vec<String>,
    },
    /// Show local plaintext edits that are not sealed yet.
    Diff {
        /// Plaintext or `.amaga` paths, or folders, to compare (default: every secret whose
        /// plaintext exists).
        paths: Vec<String>,
    },
    /// Delete local plaintext once it is sealed.
    #[command(visible_alias = "shred")]
    Close {
        /// Plaintext or `.amaga` paths, or folders, to close (default: every secret whose plaintext exists).
        paths: Vec<String>,
    },
    /// Stop managing secrets: delete their `.amaga` files but keep the plaintext.
    Remove {
        /// Plaintext or `.amaga` paths, or folders, to remove.
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// List, add or remove members.
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Manage partitions: named member lists, each with its own key.
    Partition {
        #[command(subcommand)]
        command: PartitionCommand,
    },
    /// Re-encrypt secrets with fresh keys; also finishes an interrupted removal.
    Rotate {
        /// Rotate only this partition (default: every partition you are a member of).
        #[arg(long = "partition", value_name = "NAME")]
        partitions: Vec<String>,
    },
    /// Clear NEEDS ROTATION without changing the plaintext. Name at least one path or --user.
    Dismiss {
        /// Members to dismiss (with paths only: every member flagged in those secrets).
        #[arg(long = "user", value_name = "NAME")]
        users: Vec<String>,
        /// Plaintext or `.amaga` paths, or folders (with --user only: every secret).
        paths: Vec<String>,
    },
    /// Migrate an unlocked git-crypt repository: its files become secrets and its key holders
    /// members.
    ImportGitCrypt {
        /// Name the member for a key holder's fingerprint instead of deriving one.
        #[arg(long = "name", value_name = "FPR=NAME")]
        names: Vec<String>,
    },
    /// Show the members and the state and problems of every secret.
    Status,
    /// Print a shell completion script.
    #[command(
        subcommand_value_name = "SHELL",
        subcommand_help_heading = "Shells",
        disable_help_subcommand = true,
        after_help = "Run `git-amaga completions <shell> --help` to see how to install it in that shell."
    )]
    Completions {
        #[command(subcommand)]
        shell: CompletionShell,
    },
}

#[derive(Clone, Copy, Subcommand)]
pub(crate) enum CompletionShell {
    /// Print the bash completion script.
    #[command(after_help = BASH_INSTALL)]
    Bash,
    /// Print the Elvish completion script.
    #[command(after_help = ELVISH_INSTALL)]
    Elvish,
    /// Print the fish completion script.
    #[command(after_help = FISH_INSTALL)]
    Fish,
    /// Print the PowerShell completion script.
    #[command(name = "powershell", after_help = POWERSHELL_INSTALL)]
    PowerShell,
    /// Print the zsh completion script.
    #[command(after_help = ZSH_INSTALL)]
    Zsh,
}

#[derive(Subcommand)]
pub(crate) enum UserCommand {
    /// List the members with their keys and partitions (needs no key).
    List,
    /// Add a member: re-wrap the current epoch key to them (no secret is rewritten).
    Add {
        /// The new member's name.
        name: String,
        /// `age1…` recipients, an armored OpenPGP public key file (`.asc`), or a key in the local
        /// gpg keyring (key ID, fingerprint, email or user ID).
        #[arg(required = true)]
        keys: Vec<String>,
        /// A partition to add them to (repeatable; default: `default`).
        #[arg(long = "partition", value_name = "NAME")]
        partitions: Vec<String>,
    },
    /// Give a member another key, such as a second laptop's (no secret is rewritten).
    AddKey {
        /// The member.
        name: String,
        /// `age1…` recipients, an armored OpenPGP public key file (`.asc`), or a key in the local
        /// gpg keyring (key ID, fingerprint, email or user ID).
        #[arg(required = true)]
        keys: Vec<String>,
    },
    /// Remove a member, re-encrypt the secrets of your partitions and flag the ones they could read.
    Remove {
        /// The member to remove.
        name: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum PartitionCommand {
    /// List the partitions with their members and secrets (needs no key).
    List,
    /// Create a partition with a new key, wrapped to the listed members.
    Create {
        /// The new partition's name.
        name: String,
        /// Members (names in `.amaga/users`) who can read its secrets.
        #[arg(required = true)]
        members: Vec<String>,
    },
    /// Add members to a partition: re-wrap its current key to them (no secret is rewritten).
    Add {
        /// The partition.
        name: String,
        /// Members (names in `.amaga/users`) to add.
        #[arg(required = true)]
        members: Vec<String>,
    },
    /// Move secrets into a partition; members of the old key who lack the new one are flagged
    /// NEEDS ROTATION.
    Move {
        /// The target partition.
        name: String,
        /// Plaintext or `.amaga` paths, or folders, to move.
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Remove members from a partition, re-encrypt its secrets and flag the ones they could read.
    Remove {
        /// The partition.
        name: String,
        /// Members to remove.
        #[arg(required = true)]
        members: Vec<String>,
    },
}

const BASH_INSTALL: &str = "\
Install (the ~/.bashrc line also gives `git amaga` completion):
  mkdir -p ~/.local/share/bash-completion/completions
  git-amaga completions bash > ~/.local/share/bash-completion/completions/git-amaga
  echo 'source ~/.local/share/bash-completion/completions/git-amaga' >> ~/.bashrc

Then open a new terminal. Write the file again after you update git-amaga.";

const ELVISH_INSTALL: &str = r"Install: add this line to ~/.config/elvish/rc.elv (Windows: %AppData%\elvish\rc.elv):
  eval (git-amaga completions elvish | slurp)

Then open a new terminal. It completes `git-amaga` only, not `git amaga`.";

const FISH_INSTALL: &str = "\
Install (the file must be named git-amaga.fish):
  mkdir -p ~/.config/fish/completions
  git-amaga completions fish > ~/.config/fish/completions/git-amaga.fish

Then open a new terminal. Write the file again after you update git-amaga.";

const POWERSHELL_INSTALL: &str = "\
Install: add this line to the file that $PROFILE names:
  git-amaga completions powershell | Out-String | Invoke-Expression

Then open a new terminal. It completes `git-amaga` only, not `git amaga`.";

const ZSH_INSTALL: &str = "\
Install (the file must be named _git-amaga):
  mkdir -p ~/.zfunc
  git-amaga completions zsh > ~/.zfunc/_git-amaga
  # then add this line to ~/.zshrc, before compinit runs:
  fpath=(~/.zfunc $fpath)

Then open a new terminal. Write the file again after you update git-amaga.";

// git's bash completion calls `_git_amaga` for `git amaga`; the generated function wants
// `git-amaga` as the first word. zsh and fish find `git-amaga`'s own completion.
const BASH_GIT_SUBCOMMAND: &str = r#"
_git_amaga() {
    local i=${__git_cmd_idx:-1}
    COMP_WORDS=(git-amaga "${COMP_WORDS[@]:i+1}")
    COMP_CWORD=$((COMP_CWORD - i))
    _git__amaga git-amaga "${COMP_WORDS[COMP_CWORD]}" "${COMP_WORDS[COMP_CWORD-1]}"
}
"#;

pub(crate) fn completions(shell: CompletionShell) -> String {
    let shell = match shell {
        CompletionShell::Bash => Shell::Bash,
        CompletionShell::Elvish => Shell::Elvish,
        CompletionShell::Fish => Shell::Fish,
        CompletionShell::PowerShell => Shell::PowerShell,
        CompletionShell::Zsh => Shell::Zsh,
    };
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut Cli::command(), "git-amaga", &mut script);
    let mut script = String::from_utf8_lossy(&script).into_owned();
    if shell == Shell::Bash {
        // clap_complete 4.6 spells the `-` of a binary's name in two ways, so subcommands never match.
        script = script.replace("git__subcmd__amaga", "git__amaga");
        script.push_str(BASH_GIT_SUBCOMMAND);
    }
    script
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;
    use clap::{CommandFactory, Parser, ValueEnum};
    use clap_complete::Shell;

    use super::Cli;

    #[test]
    fn completions_help_shows_the_install_steps_of_that_shell_only() {
        let names: Vec<String> = Shell::value_variants()
            .iter()
            .map(Shell::to_string)
            .collect();
        for shell in &names {
            let error = Cli::try_parse_from(["git-amaga", "completions", shell, "--help"])
                .err()
                .unwrap();
            assert_eq!(error.kind(), ErrorKind::DisplayHelp);
            let help = error.to_string();
            for name in &names {
                let step = format!("git-amaga completions {name} ");
                let steps = help
                    .lines()
                    .filter(|line| line.starts_with("  ") && line.contains(&step));
                assert_eq!(steps.count(), usize::from(name == shell), "{name}: {help}");
            }
        }
    }

    #[test]
    fn man_pages_cover_the_command_and_its_subcommands() {
        let dir = tempfile::tempdir().unwrap();
        clap_mangen::generate_to(Cli::command(), dir.path()).unwrap();
        let page = std::fs::read_to_string(dir.path().join("git-amaga.1")).unwrap();
        assert!(page.contains("git\\-amaga\\-init(1)"));
        assert!(dir.path().join("git-amaga-init.1").is_file());
        assert!(dir.path().join("git-amaga-partition-create.1").is_file());
    }
}
