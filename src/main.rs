mod client;
mod commands;
mod config;
mod display;
mod fsutil;
mod log;
mod members;
mod network;
mod objects;
mod proposals;
mod repo;
mod status;

use clap::{Parser, Subcommand};
use anyhow::Context;
use anyhow::Result;
use crate::client::check_http_response;
use crate::display::safe_line;
use crate::commands::cat::cmd_cat;
use crate::repo::check_format;
use crate::repo::FORMAT;
use crate::client::fetch_challenge;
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
use ed25519_dalek::Signer;
use sha2::Digest;
use sha2::Sha256;
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "proto", about = "ProtoVCS - The Decentralized VCS")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Init,
    /// Read or set user.name and user.email for this repository
    Config {
        key: String,
        value: Option<String>,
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
    Status {
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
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
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Switch to an existing branch or commit (detached HEAD)
    Checkout {
        target: String,
    },
    Log {
        /// Show a one-line summary per commit
        #[arg(short = '1', long = "oneline")]
        oneline: bool,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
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
    },
    Join { address: String },
    Vote {
        pub_key: String,
        #[arg(default_value = "http://127.0.0.1:3333")]
        address: String
    },
    Shutdown {
        #[arg(default_value = "http://127.0.0.1:3333")]
        address: String
    },
    Whoami,
    Permissions {
        #[arg(long)]
        allow_push: Option<bool>,
        #[arg(long)]
        allow_read: Option<bool>,
        #[arg(long)]
        allow_write: Option<bool>,
        #[arg(short, long, default_value = "http://127.0.0.1:3333")]
        address: String,
    },
    Push {
        file: PathBuf,
        #[arg(default_value = "http://127.0.0.1:3333")]
        address: String,
        #[arg(long, hide = true, default_value_t = false)]
        tamper: bool,
    },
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
    List,
    /// Show commits, changed files and votes
    Show { id: String },
    /// Approve a proposal, or reject it with --reject
    Vote {
        id: String,
        #[arg(long)]
        reject: bool,
        #[arg(long, default_value = "")]
        comment: String,
    },
    /// Move main to a proposal that a majority of Gates approved
    Merge { id: String },
    /// Check that main only moved with approval
    Verify,
    /// Put main back on the approved commit, saving local commits to a branch
    RestoreMain,
}

fn cmd_proposal(command: ProposalCommand) -> Result<()> {
    let root = find_repo_root()?;
    match command {
        ProposalCommand::Create { branch } => proposals::create(&root, branch),
        ProposalCommand::Export { target, output } => proposals::export(&root, target, &output),
        ProposalCommand::Import { file } => proposals::import(&root, &file),
        ProposalCommand::List => proposals::list(&root),
        ProposalCommand::Show { id } => proposals::show(&root, &id),
        ProposalCommand::Vote { id, reject, comment } => {
            proposals::vote(&root, &id, !reject, comment)
        }
        ProposalCommand::Merge { id } => proposals::merge(&root, &id),
        ProposalCommand::Verify => proposals::verify_main(&root),
        ProposalCommand::RestoreMain => proposals::restore_main(&root),
    }
}

#[derive(Subcommand)]
enum MembersCommand {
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

fn cmd_members(command: MembersCommand) -> Result<()> {
    let root = find_repo_root()?;
    match command {
        MembersCommand::Init => members::init(&root),
        MembersCommand::Show => members::show(&root),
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

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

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
        Commands::Members { command } => cmd_members(command),
        Commands::Proposal { command } => cmd_proposal(command),
        Commands::Config { key, value } => config::command(&find_repo_root()?, &key, value),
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
        Commands::Branch { name, json } => {
            let root = find_repo_root()?;
            cmd_branch_in_repo(&root, name, json)
        }
        Commands::Checkout { target } => {
            let root = find_repo_root()?;
            cmd_checkout_in_repo(&root, &target)
        }
        Commands::Log { oneline, json } => {
            let root = find_repo_root()?;
            let entries = log::get_log(&root)?;
            if json {
                log::print_log_json(&entries)?;
            } else {
                log::print_log(&entries, oneline);
            }
            Ok(())
        }
        Commands::Verify { commit } => {
            let root = find_repo_root()?;
            cmd_verify(&root, &commit)
        }
        Commands::Status { json } => {
            let root = find_repo_root()
                .context("Must be inside a ProtoVCS repository to run status")?;

            if json {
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
                println!("{}", serde_json::to_string(&payload)?);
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
        Commands::Serve { port, bind } => {
            let root = find_repo_root()?;
            network::run_server(root, &bind, port).await
        }
        Commands::Join { address } => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            let client = reqwest::Client::new();

            let nonce_hex = fetch_challenge(&client, &address).await?;
            let pub_key = hex::encode(id.verifying_key().to_bytes());
            let signature = id.sign(&network::join_signing_bytes(&nonce_hex, &pub_key));

            let my_info = network::NodeInfo {
                pub_key,
                role: network::NodeRole::Member,
                address: "127.0.0.1".into(),
                permissions: network::Permissions::default(),
            };

            let payload = network::JoinPayload {
                info: my_info,
                sig_hex: hex::encode(signature.to_bytes()),
                nonce_hex,
            };

            let response_text = check_http_response(
                client
                    .post(format!("{}/join", address))
                    .json(&payload)
                    .send()
                    .await?,
                "Join",
            )
            .await?;
            println!("Host Response: {}", response_text);
            Ok(())
        }
        Commands::Vote { pub_key, address } => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            let client = reqwest::Client::new();
            let nonce_hex = fetch_challenge(&client, &address).await?;
            let voter_pub_key = hex::encode(id.verifying_key().to_bytes());
            let signature = id.sign(&network::vote_signing_bytes(
                &nonce_hex,
                &pub_key,
                &voter_pub_key,
            ));

            let body = check_http_response(
                client
                    .post(format!("{}/vote", address))
                    .json(&network::VotePayload {
                        candidate: pub_key,
                        voter: voter_pub_key,
                        nonce_hex,
                        sig_hex: hex::encode(signature.to_bytes()),
                    })
                    .send()
                    .await?,
                "Vote",
            )
            .await?;
            println!("Vote Response: {}", body);
            Ok(())
        }
        Commands::Shutdown { address } => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            let client = reqwest::Client::new();
            let nonce_hex = fetch_challenge(&client, &address).await?;
            let requester_pub_key = hex::encode(id.verifying_key().to_bytes());
            let signature = id.sign(&network::shutdown_signing_bytes(
                &nonce_hex,
                &requester_pub_key,
            ));

            let body = check_http_response(
                client
                    .post(format!("{}/shutdown", address))
                    .json(&network::ShutdownPayload {
                        requester: requester_pub_key,
                        nonce_hex,
                        sig_hex: hex::encode(signature.to_bytes()),
                    })
                    .send()
                    .await?,
                "Shutdown",
            )
            .await?;
            println!("Server Response: {}", body);
            Ok(())
        }
        Commands::Whoami => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            println!("{}", hex::encode(id.verifying_key().to_bytes()));
            Ok(())
        }
        Commands::Permissions {
            allow_push,
            allow_read,
            allow_write,
            address,
        } => {
            let root = find_repo_root()?;
            let id = network::get_or_create_identity(&root)?;
            let requester_pub_key = hex::encode(id.verifying_key().to_bytes());
            let client = reqwest::Client::new();

            // Preserve the server's current permissions for any flag not explicitly provided.
            let mut perms = check_http_response(
                client
                    .get(format!(
                        "{}/permissions?pub_key={}",
                        address, requester_pub_key
                    ))
                    .send()
                    .await?,
                "Permissions query",
            )
            .await
            .and_then(|body| {
                serde_json::from_str::<network::Permissions>(&body)
                    .context("Invalid permissions response from host")
            })?;

            if let Some(v) = allow_push {
                perms.allow_remote_push = v;
            }
            if let Some(v) = allow_read {
                perms.allow_read = v;
            }
            if let Some(v) = allow_write {
                perms.allow_write = v;
            }

            let nonce_hex = fetch_challenge(&client, &address).await?;
            let signature = id.sign(&network::permissions_signing_bytes(
                &nonce_hex,
                &requester_pub_key,
                &perms,
            ));

            let body = check_http_response(
                client
                    .post(format!("{}/permissions", address))
                    .json(&network::PermissionsPayload {
                        requester: requester_pub_key,
                        permissions: perms,
                        nonce_hex,
                        sig_hex: hex::encode(signature.to_bytes()),
                    })
                    .send()
                    .await?,
                "Permissions",
            )
            .await?;
            println!("Permissions Response: {}", body);
            Ok(())
        }
        Commands::Push {
            file,
            address,
            tamper,
        } => {
            if !file.exists() {
                anyhow::bail!("File not found: {:?}", file);
            }

            let base_dir = find_repo_root()
                .context("Push must be run inside a ProtoVCS repository")?;
            let id = network::get_or_create_identity(&base_dir)?;
            let pub_key_hex = hex::encode(id.verifying_key().to_bytes());

            let content = fs::read(&file)?;
            let content_hash = hex::encode(Sha256::digest(&content));
            let filename = file
                .file_name()
                .context("Invalid filename")?
                .to_str()
                .context("Filename is not valid UTF-8")?
                .to_string();
            network::validate_filename(&filename)
                .map_err(|e| anyhow::anyhow!("Cannot push {:?}: {}", filename, e))?;

            let client = reqwest::Client::new();
            let nonce_hex = fetch_challenge(&client, &address).await?;
            let signature = id.sign(&network::push_signing_bytes(
                &nonce_hex,
                &filename,
                &content_hash,
            ));
            let sig_hex = hex::encode(signature.to_bytes());

            let content_to_send = if tamper {
                b"THIS IS POST-SIGN TAMPERED CONTENT - THE HASH CHECK SHOULD REJECT THIS!".to_vec()
            } else {
                content
            };

            let body = network::encode_push_body(&filename, &content_to_send)
                .map_err(|e| anyhow::anyhow!(e))?;

            let _ = check_http_response(
                client
                    .post(format!("{}/push", address))
                    .header("Content-Type", "application/octet-stream")
                    .header("X-ProtoVCS-PubKey", &pub_key_hex)
                    .header("X-ProtoVCS-Content-Hash", &content_hash)
                    .header("X-ProtoVCS-Nonce", &nonce_hex)
                    .header("X-ProtoVCS-Signature", &sig_hex)
                    .header("Content-Length", body.len().to_string())
                    .body(body)
                    .send()
                    .await?,
                "Push",
            )
            .await?;

            println!("File pushed successfully!");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
