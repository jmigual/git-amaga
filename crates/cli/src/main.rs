//! `git-amaga` CLI entry point (plan section 7): parses arguments, calls into the core, renders
//! the results and maps [`Error`] to an exit code (plan 14.3).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use git_amaga_core::Error;

mod cli;
mod render;

use cli::{Cli, Command, PartitionCommand, UserCommand};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.dir, cli.command) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(dir: Option<PathBuf>, command: Command) -> Result<ExitCode, Error> {
    let dir = std::path::absolute(dir.unwrap_or_else(|| ".".into()))?;
    let dir = dir.as_path();
    match command {
        Command::Keygen { path } => {
            let public = git_amaga_core::cmd_keygen(dir, path.as_deref())?;
            render::print_keygen(&public.to_string())?;
        }
        Command::Keys => render::print_keys(&git_amaga_core::cmd_keys(dir)?)?,
        Command::Init { name, keys } => {
            let gpg = git_amaga_core::cmd_init(dir, &name, &keys)?;
            render::print_initialized(&name, gpg)?;
        }
        Command::Add {
            force,
            partition,
            paths,
        } => {
            let added = git_amaga_core::cmd_add(dir, force, partition.as_deref(), &paths)?;
            render::print_outcome("added", added)?;
        }
        Command::Seal { force, paths } => {
            render::print_outcome("sealed", git_amaga_core::cmd_seal(dir, force, &paths)?)?;
        }
        Command::Open { force, paths } => {
            render::print_outcome("opened", git_amaga_core::cmd_open(dir, force, &paths)?)?;
        }
        Command::Diff { paths } => render::print_diffs(&git_amaga_core::cmd_diff(dir, &paths)?)?,
        Command::Close { paths } => {
            render::print_outcome("closed", git_amaga_core::cmd_close(dir, &paths)?)?
        }
        Command::Remove { paths } => {
            render::print_outcome("removed", git_amaga_core::cmd_remove(dir, &paths)?)?
        }
        Command::User {
            command: UserCommand::List,
        } => render::print_users(&git_amaga_core::cmd_user_list(dir)?)?,
        Command::User {
            command:
                UserCommand::Add {
                    name,
                    keys,
                    partitions,
                },
        } => {
            let gpg = git_amaga_core::cmd_user_add(dir, &name, &keys, &partitions)?;
            render::print_user_added(&name, &partitions, gpg)?;
        }
        Command::User {
            command: UserCommand::AddKey { name, keys },
        } => {
            let added = git_amaga_core::cmd_user_add_key(dir, &name, &keys)?;
            render::print_key_added(&name, added)?;
        }
        Command::User {
            command: UserCommand::Remove { name },
        } => render::print_rotation(&git_amaga_core::cmd_user_remove(dir, &name)?)?,
        Command::Partition {
            command: PartitionCommand::List,
        } => render::print_partitions(&git_amaga_core::cmd_partition_list(dir)?)?,
        Command::Partition {
            command: PartitionCommand::Create { name, members },
        } => {
            git_amaga_core::cmd_partition_create(dir, &name, &members)?;
            render::print_partition_created(&name, &members)?;
        }
        Command::Partition {
            command: PartitionCommand::Add { name, members },
        } => {
            git_amaga_core::cmd_partition_add(dir, &name, &members)?;
            render::print_partition_members_added(&name, &members)?;
        }
        Command::Partition {
            command: PartitionCommand::Move { name, paths },
        } => render::print_outcome(
            "moved",
            git_amaga_core::cmd_partition_move(dir, &name, &paths)?,
        )?,
        Command::Partition {
            command: PartitionCommand::Remove { name, members },
        } => render::print_rotation(&git_amaga_core::cmd_partition_remove(dir, &name, &members)?)?,
        Command::Rotate { partitions } => {
            render::print_rotation(&git_amaga_core::cmd_rotate(dir, &partitions)?)?
        }
        Command::Dismiss { users, paths } => render::print_outcome(
            "dismissed",
            git_amaga_core::cmd_dismiss(dir, &users, &paths)?,
        )?,
        Command::ImportGitCrypt { names } => {
            render::print_imported(git_amaga_core::cmd_import_git_crypt(dir, &names)?)?
        }
        Command::Completions { shell } => render::print_script(&cli::completions(shell))?,
        Command::Status => return render::print_status(&git_amaga_core::cmd_status(dir)?),
    }
    Ok(ExitCode::SUCCESS)
}
