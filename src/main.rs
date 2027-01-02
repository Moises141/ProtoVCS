#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
mod commands;
mod config;
mod diff;
mod display;
mod fsutil;
mod gitimport;
mod hybrid;
mod identity;
mod ignore;
mod linemerge;
mod log;
mod members;
mod merge;
mod objects;
mod output;
mod proposals;
mod remote;
mod server;
mod repo;
mod secrets;
mod status;

use clap::{Parser, Subcommand};
use anyhow::Context;
use anyhow::Result;
use crate::display::safe_line;
use crate::output::Format;
use crate::commands::cat::cmd_cat;
use crate::repo::check_format;
use crate::repo::FORMAT;
use crate::commands::add::cmd_add;
use crate::commands::branch::cmd_branch_in_repo;
use crate::commands::checkout::cmd_checkout_in_repo;
use crate::commands::commit::cmd_commit;
use crate::commands::commit::cmd_verify;
use crate::commands::restore::cmd_reset_in_repo;
use crate::commands::restore::cmd_restore_in_repo;
use crate::objects::resolve_head;
use crate::repo::find_repo_root;
use crate::status::get_status;
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "proto", version, about = "ProtoVCS - The Decentralized VCS")]
struct Cli {
    /// Print JSON, for scripts and AI agents
    #[arg(long, global = true, conflicts_with = "markdown")]
    json: bool,
    /// Print Markdown, for AI agents and reports
    #[arg(long, global = true)]
    markdown: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Init,
    /// Read or set user.name and user.email for this repository
    Config {
        key: Option<String>,
        value: Option<String>,
        /// List settings
        #[arg(long)]
        list: bool,
        /// Remove a setting
        #[arg(long)]
        unset: bool,
        /// Use the global config instead of this repository
        #[arg(long)]
        global: bool,
    },
    /// Print any object in readable form
    Cat {
        id: String,
    },
    Add { paths: Vec<PathBuf> },
    /// Propose changes, vote on them and merge them into main
    Proposal {
        #[command(subcommand)]
        command: ProposalCommand,
    },
    /// Manage the signed list of the Host and Gates
    Members {
        #[command(subcommand)]
        command: MembersCommand,
    },
    Commit {
        /// The commit message (can be multi-word)
        #[arg(short = 'm', long = "message")]
        message: String,
    },
    /// Show changed lines that are not staged, or with --staged what is
    Diff {
        #[arg(long)]
        staged: bool,
    },
    Status,
    /// Unstage file(s) from the index (restore index entry to HEAD)
    Reset {
        paths: Vec<PathBuf>,
    },
    /// Restore working-tree file(s) from the index (or HEAD if not staged)
    Restore {
        paths: Vec<PathBuf>,
    },
    /// List branches or create a new branch at HEAD
    Branch {
        name: Option<String>,
        /// Delete a merged branch
        #[arg(short = 'd', long = "delete")]
        delete: bool,
        /// Delete a branch even if it is not merged
        #[arg(short = 'D')]
        force_delete: bool,
        /// Rename a branch: `-m [old] new`
        #[arg(short = 'm', long = "move")]
        rename: bool,
        /// Second name for `-m old new`
        new_name: Option<String>,
    },
    /// Import history from a Git repository, one way
    ImportGit {
        /// Git repository to read. Defaults to the current directory.
        path: Option<PathBuf>,
    },
    /// Upgrade this repository to the current on-disk format
    Migrate,
    /// Manage named community servers
    Remote {
        #[command(subcommand)]
        command: RemoteCommand,
    },
    /// Merge another line of history into the current branch
    Merge {
        /// A branch or commit
        target: Option<String>,
        /// Merge the community's approved main instead
        #[arg(long)]
        approved: bool,
        /// Give up on a merge that has conflicts
        #[arg(long, conflicts_with_all = ["target", "approved"])]
        abort: bool,
    },
    /// Switch to an existing branch or commit (detached HEAD)
    Checkout {
        target: String,
    },
    Log {
        /// Show a one-line summary per commit
        #[arg(short = '1', long = "oneline")]
        oneline: bool,
        /// Follow only the first parent of merges
        #[arg(long)]
        first_parent: bool,
    },
    /// Verify a commit's signature, tree hash, and referenced blobs
    Verify {
        /// Commit hash to verify (full 64-char SHA-256)
        commit: String,
    },
    Serve {
        #[arg(default_value = "3333")]
        port: u16,
        /// Address to bind. Defaults to localhost so the node is not exposed on all interfaces.
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Certificate chain (PEM). Serves HTTPS; needs --tls-key
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        /// Private key (PEM) for --tls-cert
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// Allow plain HTTP on an address other machines can reach, e.g. behind a proxy
        #[arg(long)]
        allow_http: bool,
        /// Reverse proxy whose X-Forwarded-For is believed. May be repeated
        #[arg(long)]
        trusted_proxy: Vec<std::net::IpAddr>,
    },
    /// Print this node's public key
    Whoami,
    /// Copy a community repository
    Clone {
        url: String,
        dir: PathBuf,
        /// The community's root ID, from a source you already trust
        #[arg(long)]
        trust: String,
    },
    /// Get the approved main, member list and approvals
    Pull {
        /// Accept a new root, after a fork
        #[arg(long)]
        trust: Option<String>,
        /// Named remote. Defaults to origin.
        #[arg(long, default_value = "origin")]
        remote: String,
    },
    /// Send a branch to the community as a proposal
    Push { branch: Option<String> },
}

#[derive(Subcommand)]
enum RemoteCommand {
    /// Record a community server URL
    Add { name: String, url: String },
    /// List named remotes
    List,
    /// Forget a named remote
    Remove { name: String },
}

#[derive(Subcommand)]
enum ProposalCommand {
    /// Propose a branch of this repository
    Create { branch: Option<String> },
    /// Write a branch or proposal, with its history and votes, to a file
    Export {
        target: Option<String>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read a proposal file. No branch changes.
    Import { file: PathBuf },
    /// List proposals and their vote counts
    List {
        /// Ask the community server
        #[arg(long)]
        remote: bool,
    },
    /// Show the lines a proposal would change on main
    Diff { id: String },
    /// Download a proposal from the community server
    Fetch { id: String },
    /// Remove a proposal from this repository
    Drop { id: String },
    /// Show commits, changed files and votes
    Show { id: String },
    /// Approve a proposal, or reject it with --reject
    Vote {
        id: String,
        #[arg(long)]
        reject: bool,
        #[arg(long, default_value = "")]
        comment: String,
        /// Send the vote to the community server
        #[arg(long)]
        remote: bool,
    },
    /// Move main to a proposal that a majority of Gates approved
    Merge {
        id: String,
        /// Ask the community server to merge
        #[arg(long)]
        remote: bool,
    },
    /// Check that main only moved with approval
    Verify,
    /// Put main back on the approved commit, saving local commits to a branch
    RestoreMain,
}

async fn cmd_proposal(command: ProposalCommand, format: Format) -> Result<()> {
    let root = find_repo_root()?;
    match command {
        ProposalCommand::Create { branch } => proposals::create(&root, branch),
        ProposalCommand::Export { target, output } => proposals::export(&root, target, &output),
        ProposalCommand::Import { file } => proposals::import(&root, &file),
        ProposalCommand::List { remote: false } => proposals::list(&root, format),
        ProposalCommand::List { remote: true } => remote::list(&root, format).await,
        ProposalCommand::Fetch { id } => remote::fetch(&root, &id).await,
        ProposalCommand::Drop { id } => proposals::drop_proposal(&root, &id),
        ProposalCommand::Show { id } => proposals::show(&root, &id, format),
        ProposalCommand::Diff { id } => proposals::diff(&root, &id, format),
        ProposalCommand::Vote { id, reject, comment, remote: false } => {
            proposals::vote(&root, &id, !reject, comment)
        }
        ProposalCommand::Vote { id, reject, comment, remote: true } => {
            remote::vote(&root, &id, !reject, comment).await
        }
        ProposalCommand::Merge { id, remote: false } => proposals::merge(&root, &id),
        ProposalCommand::Merge { id, remote: true } => remote::merge(&root, &id).await,
        ProposalCommand::Verify => proposals::verify_main(&root, format),
        ProposalCommand::RestoreMain => proposals::restore_main(&root),
    }
}

#[derive(Subcommand)]
enum MembersCommand {
    /// Register this identity's ML-DSA-65 key in the member list.
    Upgrade,
    /// Draft a rotation to a fresh ML-DSA-65 key.
    Rotate {
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Start the list, with this identity as Host and first Gate
    Init,
    /// Show the verified list and its history
    Show,
    /// Write the list to a file for another copy
    Export {
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read an exported list
    Import {
        file: PathBuf,
        /// Root ID to trust, needed the first time
        #[arg(long)]
        trust: Option<String>,
    },
    /// Write a change to a file for Gates to sign
    Propose {
        #[arg(long)]
        add: Vec<String>,
        #[arg(long)]
        remove: Vec<String>,
        /// Hand the Host role to this public key
        #[arg(long)]
        host: Option<String>,
        /// Emergency only: the Host alone replaces Gates, giving this reason
        #[arg(long)]
        reset_reason: Option<String>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Review a proposal and add your signature
    Sign { file: PathBuf },
    /// Apply a proposal that has enough signatures
    Apply { file: PathBuf },
    /// Start over with this identity as Host, keeping the history
    Fork {
        #[arg(long)]
        reason: String,
    },
}

fn cmd_members(command: MembersCommand, format: Format) -> Result<()> {
    let root = find_repo_root()?;
    match command {
        MembersCommand::Init => members::init(&root),
        MembersCommand::Upgrade => members::upgrade(&root),
        MembersCommand::Rotate { output } => members::rotate(&root, output),
        MembersCommand::Show => members::show(&root, format),
        MembersCommand::Export { output } => members::export(&root, &output),
        MembersCommand::Import { file, trust } => members::import(&root, &file, trust),
        MembersCommand::Propose {
            add,
            remove,
            host,
            reset_reason,
            output,
        } => {
            let proposal = members::Proposal {
                add,
                remove,
                host,
                reset_reason,
            };
            members::propose(&root, proposal, output)
        }
        MembersCommand::Sign { file } => members::sign(&root, &file),
        MembersCommand::Apply { file } => members::apply(&root, &file),
        MembersCommand::Fork { reason } => members::fork(&root, reason),
    }
}

/// The commands that only inspect the repository.
fn supports_format(command: &Commands) -> bool {
    match command {
        Commands::Status
        | Commands::Log { .. }
        | Commands::Diff { .. }
        | Commands::Verify { .. } => true,
        Commands::Branch {
            name,
            delete,
            force_delete,
            rename,
            ..
        } => name.is_none() && !delete && !force_delete && !rename,
        Commands::Members { command } => matches!(command, MembersCommand::Show),
        Commands::Proposal { command } => matches!(
            command,
            ProposalCommand::List { .. }
                | ProposalCommand::Show { .. }
                | ProposalCommand::Diff { .. }
                | ProposalCommand::Verify
        ),
        _ => false,
    }
}

fn print_status_markdown(branch: Option<&str>, status: &serde_json::Value) {
    println!("## Status\n");
    match branch {
        Some(branch) => println!("Branch: {}", output::code(branch)),
        None => println!("HEAD is detached."),
    }
    for (key, heading) in [
        ("staged", "Staged"),
        ("unstaged", "Not staged"),
        ("untracked", "Untracked"),
    ] {
        println!("\n### {heading}\n");
        let items = status[key].as_array().map(Vec::as_slice).unwrap_or_default();
        if items.is_empty() {
            println!("None.");
        }
        for item in items {
            match item.as_str() {
                Some(path) => println!("- {}", output::code(path)),
                None => println!(
                    "- {} {}",
                    item["change"].as_str().unwrap_or(""),
                    output::code(item["path"].as_str().unwrap_or(""))
                ),
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let format = match (cli.json, cli.markdown) {
        (true, _) => Format::Json,
        (_, true) => Format::Markdown,
        _ => Format::Text,
    };
    if format != Format::Text && !supports_format(&cli.command) {
        anyhow::bail!("This command does not support --json or --markdown");
    }
    match cli.command {
        Commands::Init => {
            let root = std::env::current_dir()?;
            let proto_dir = root.join(".protovcs");
            if proto_dir.join("HEAD").exists() {
                check_format(&root)?;
            }
            fs::create_dir_all(proto_dir.join("objects"))?;
            fs::create_dir_all(proto_dir.join("refs/heads"))?;
            let head_path = proto_dir.join("HEAD");
            if !head_path.exists() {
                fs::write(&head_path, "ref: refs/heads/main\n")?;
            }
            fs::write(proto_dir.join("format"), FORMAT)?;
            println!("Initialized empty ProtoVCS repository.");
            Ok(())
        }
        Commands::Add { paths } => cmd_add(paths),
        Commands::Members { command } => cmd_members(command, format),
        Commands::Proposal { command } => cmd_proposal(command, format).await,
        Commands::Config {
            key,
            value,
            list,
            unset,
            global,
        } => {
            let root = if global {
                None
            } else {
                Some(find_repo_root()?)
            };
            config::command(root.as_deref(), key.as_deref(), value, list, unset, global)
        }
        Commands::ImportGit { path } => {
            let root = find_repo_root()?;
            let git_repo = path.unwrap_or_else(|| PathBuf::from("."));
            gitimport::import(&root, &git_repo)
        }
        Commands::Migrate => {
            repo::migrate()?;
            let root = find_repo_root()?;
            match identity::upgrade_identity_key(&root)? {
                identity::IdentityUpgrade::Upgraded => println!(
                    "Upgraded identity.key to v2. Your Ed25519 identity is unchanged. Back up the new identity.key."
                ),
                identity::IdentityUpgrade::AlreadyCurrent => println!("identity.key is already v2."),
                identity::IdentityUpgrade::NoIdentity => {}
            }
            Ok(())
        }
        Commands::Remote { command } => {
            let root = find_repo_root()?;
            match command {
                RemoteCommand::Add { name, url } => remote::add_remote(&root, &name, &url),
                RemoteCommand::List => remote::list_remotes(&root),
                RemoteCommand::Remove { name } => remote::remove_remote(&root, &name),
            }
        }
        Commands::Cat { id } => cmd_cat(&find_repo_root()?, &id),
        Commands::Commit { message } => cmd_commit(message),
        Commands::Reset { paths } => {
            let root = find_repo_root()?;
            cmd_reset_in_repo(&root, paths)
        }
        Commands::Restore { paths } => {
            let root = find_repo_root()?;
            cmd_restore_in_repo(&root, paths)
        }
        Commands::Merge { abort: true, .. } => merge::abort(&find_repo_root()?),
        Commands::Merge {
            target, approved, ..
        } => merge::run(&find_repo_root()?, target, approved),
        Commands::Branch {
            name,
            delete,
            force_delete,
            rename,
            new_name,
        } => {
            let root = find_repo_root()?;
            if delete || force_delete {
                let name = name.context("Name the branch to delete")?;
                crate::commands::branch::cmd_branch_delete(&root, &name, force_delete)
            } else if rename {
                match (name, new_name) {
                    (Some(new), None) => {
                        crate::commands::branch::cmd_branch_rename(&root, None, &new)
                    }
                    (Some(old), Some(new)) => {
                        crate::commands::branch::cmd_branch_rename(&root, Some(&old), &new)
                    }
                    _ => anyhow::bail!("Use `branch -m [old] new`"),
                }
            } else {
                cmd_branch_in_repo(&root, name, format)
            }
        }
        Commands::Checkout { target } => {
            let root = find_repo_root()?;
            cmd_checkout_in_repo(&root, &target)
        }
        Commands::Log {
            oneline,
            first_parent,
        } => {
            let root = find_repo_root()?;
            let entries = log::get_log(&root, first_parent)?;
            match format {
                Format::Json => log::print_log_json(&entries)?,
                Format::Markdown => log::print_log_markdown(&entries),
                Format::Text => log::print_log(&entries, oneline),
            }
            Ok(())
        }
        Commands::Verify { commit } => {
            let root = find_repo_root()?;
            cmd_verify(&root, &commit, format)
        }
        Commands::Diff { staged } => {
            diff::print(&diff::working(&find_repo_root()?, staged)?, format)
        }
        Commands::Status => {
            let root = find_repo_root()
                .context("Must be inside a ProtoVCS repository to run status")?;

            if format != Format::Text {
                let status = get_status(&root)?;
                let (_head_hash, branch_opt) = resolve_head(&root)?;
                let detached = branch_opt.is_none();
                let to_change = |c: &status::Change| {
                    let change = match c.change_type {
                        status::ChangeType::New => "new",
                        status::ChangeType::Modified => "modified",
                        status::ChangeType::Deleted => "deleted",
                    };
                    serde_json::json!({"path": c.path, "change": change})
                };
                let mut staged: Vec<_> = status.staged.iter().map(to_change).collect();
                let mut unstaged: Vec<_> = status.unstaged.iter().map(to_change).collect();
                staged.sort_by(|a, b| a["path"].as_str().unwrap_or("").cmp(b["path"].as_str().unwrap_or("")));
                unstaged.sort_by(|a, b| a["path"].as_str().unwrap_or("").cmp(b["path"].as_str().unwrap_or("")));
                let mut untracked = status.untracked.clone();
                untracked.sort();
                let payload = serde_json::json!({
                    "branch": branch_opt,
                    "detached": detached,
                    "staged": staged,
                    "unstaged": unstaged,
                    "untracked": untracked
                });
                if format == Format::Json {
                    output::json(&payload)?;
                } else {
                    print_status_markdown(branch_opt.as_deref(), &payload);
                }
                return Ok(());
            }

            let (head_hash, branch_opt) = resolve_head(&root)?;
            match (branch_opt, head_hash) {
                (Some(branch), _) => println!("On branch {}", branch),
                (None, Some(hash)) => {
                    let short = hash.get(..8).unwrap_or(&hash);
                    println!("HEAD detached at {}", short);
                }
                (None, None) => println!("On branch main"),
            }

            let status = get_status(&root)?;
            let mut has_changes = false;

            if !status.staged.is_empty() {
                has_changes = true;
                println!("\nChanges to be committed:");
                println!("  (use \"proto reset <file>...\" to unstage)");
                for change in &status.staged {
                    let prefix = match change.change_type {
                        status::ChangeType::New => "new file:  ",
                        status::ChangeType::Modified => "modified: ",
                        status::ChangeType::Deleted => "deleted:  ",
                    };
                    println!("        {}{}", prefix, safe_line(&change.path));
                }
            }

            if !status.unstaged.is_empty() {
                has_changes = true;
                println!("\nChanges not staged for commit:");
                println!("  (use \"proto add <file>...\" to update what will be committed)");
                println!("  (use \"proto restore <file>...\" to discard changes)");
                for change in &status.unstaged {
                    let prefix = match change.change_type {
                        status::ChangeType::New => "new file:  ",
                        status::ChangeType::Modified => "modified: ",
                        status::ChangeType::Deleted => "deleted:  ",
                    };
                    println!("        {}{}", prefix, safe_line(&change.path));
                }
            }

            if !status.untracked.is_empty() {
                has_changes = true;
                println!("\nUntracked files:");
                println!("  (use \"proto add <file>...\" to include in what will be committed)");
                for path in &status.untracked {
                    println!("        {}", safe_line(path));
                }
            }

            if !has_changes {
                println!("\nnothing to commit, working tree clean");
            }

            Ok(())
        }
        Commands::Serve {
            port,
            bind,
            tls_cert,
            tls_key,
            allow_http,
            trusted_proxy,
        } => {
            let options = server::Options {
                tls: tls_cert.zip(tls_key),
                allow_http,
                trusted_proxies: trusted_proxy,
            };
            server::run(find_repo_root()?, &bind, port, options).await
        }
        Commands::Clone { url, dir, trust } => remote::clone(&url, &dir, trust).await,
        Commands::Pull { trust, remote } => {
            remote::pull_from(&find_repo_root()?, &remote, trust).await
        }
        Commands::Push { branch } => remote::push(&find_repo_root()?, branch).await,
        Commands::Whoami => {
            let id = identity::get_or_create_identity(&find_repo_root()?)?;
            println!("{}", hex::encode(id.verifying_key().to_bytes()));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
