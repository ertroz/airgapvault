use crate::dotenv;
use crate::runner;
use crate::vault::{self, VaultData, VaultError};
use clap::{Parser, Subcommand};
use std::fs::{self, File};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Parser)]
#[command(
    name = "airgapvault",
    version,
    about = "Offline-first encrypted secret & environment variable manager",
    long_about = "airgapvault eliminates plaintext .env files on disk by storing secrets in an Argon2id + XChaCha20-Poly1305 encrypted vault and injecting them directly into child process memory."
)]
pub struct Cli {
    /// Path to vault file (overrides AIRGAPVAULT_FILE and ~/.airgapvault/vault.agv)
    #[arg(long, global = true, value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Path to keyfile for non-interactive unlock
    #[arg(long, global = true, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize a new encrypted vault
    Init {
        /// Overwrite existing vault if present
        #[arg(long)]
        force: bool,
    },

    /// Add or update a secret in the vault
    Set {
        /// Target in <project>/<env> format
        target: String,
        /// Secret in KEY=VALUE or KEY (interactive masked prompt) format
        entry: String,
    },

    /// Retrieve a single secret value
    Get {
        /// Target in <project>/<env> format
        target: String,
        /// Secret key name
        key: String,
    },

    /// List projects, environments, or secret keys
    List {
        /// Optional <project> or <project>/<env>
        target: Option<String>,
        /// Reveal secret values when listing a <project>/<env>
        #[arg(long)]
        reveal: bool,
    },

    /// Remove a secret key, environment, or project
    Rm {
        /// Target <project> or <project>/<env>
        target: String,
        /// Optional secret key name
        key: Option<String>,
        /// Skip confirmation prompt when deleting an environment or project
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Import secrets from an existing .env file into the vault
    Import {
        /// Target in <project>/<env> format
        target: String,
        /// Path to the .env file to import
        dotenv_path: PathBuf,
        /// Delete the source .env file after successful import
        #[arg(long)]
        delete_source: bool,
    },

    /// Export secrets to stdout (fallback for manual .env generation)
    Export {
        /// Target in <project>/<env> format
        target: String,
        /// Output format (dotenv)
        #[arg(long, default_value = "dotenv")]
        format: String,
    },

    /// Decrypt secrets in memory and run a command with them injected
    Run {
        /// Project name
        #[arg(short = 'p', long)]
        project: String,
        /// Environment name
        #[arg(short = 'e', long)]
        env: String,
        /// Command and arguments to execute
        #[arg(
            required = true,
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        command: Vec<String>,
    },

    /// Change the master passphrase or keyfile and re-encrypt the vault
    Passwd {
        /// Path to new keyfile for re-encryption
        #[arg(long, value_name = "PATH")]
        new_keyfile: Option<PathBuf>,
    },

    /// Print version and vault format information
    Version,
}

pub fn execute(cli: Cli) -> i32 {
    let vault_flag = cli.vault.as_deref();
    let keyfile_flag = cli.keyfile.as_deref();

    match run_command(cli.command, vault_flag, keyfile_flag) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {err}");
            1
        }
    }
}

fn run_command(
    command: Commands,
    vault_flag: Option<&Path>,
    keyfile_flag: Option<&Path>,
) -> Result<i32, Box<dyn std::error::Error>> {
    match command {
        Commands::Init { force } => {
            let path = vault::resolve_path(vault_flag)?;
            if !force && path.exists() {
                return Err(VaultError::VaultExists(path).into());
            }

            let secret = if let Some(kf) = keyfile_flag {
                vault::read_keyfile(kf)?
            } else {
                vault::prompt_new_passphrase(
                    "Enter new master passphrase: ",
                    "Confirm master passphrase: ",
                )?
            };

            let v = VaultData::new();
            vault::save(&path, &v, &secret)?;
            println!("Initialized empty vault at {}", path.display());
            Ok(0)
        }

        Commands::Set { target, entry } => {
            let (project, env) = vault::parse_target(&target)?;
            let (key, value): (String, Zeroizing<String>) = if let Some((k, v)) =
                entry.split_once('=')
            {
                let trimmed = k.trim();
                if trimmed.is_empty() {
                    return Err(VaultError::InvalidInput("key must not be empty".into()).into());
                }
                (trimmed.to_string(), Zeroizing::new(v.to_string()))
            } else {
                let trimmed = entry.trim();
                if trimmed.is_empty() {
                    return Err(VaultError::InvalidInput("key must not be empty".into()).into());
                }
                let val_bytes = vault::prompt_passphrase(&format!("Enter value for {trimmed}: "))?;
                let val_str = String::from_utf8(val_bytes.to_vec())
                    .map_err(|_| VaultError::InvalidInput("value must be valid UTF-8".into()))?;
                (trimmed.to_string(), Zeroizing::new(val_str))
            };

            let path = vault::resolve_path(vault_flag)?;
            let secret = vault::resolve_auth(keyfile_flag, "Enter master passphrase: ")?;
            let mut v = vault::load(&path, &secret)?;
            v.set(project, env, &key, &value)?;
            vault::save(&path, &v, &secret)?;
            println!("Saved {key} in {project}/{env}");
            Ok(0)
        }

        Commands::Get { target, key } => {
            let (project, env) = vault::parse_target(&target)?;
            let path = vault::resolve_path(vault_flag)?;
            let secret = vault::resolve_auth(keyfile_flag, "Enter master passphrase: ")?;
            let v = vault::load(&path, &secret)?;

            let val = v
                .get(project, env, &key)
                .ok_or_else(|| VaultError::NotFound(format!("{project}/{env} {key}")))?;

            let mut stdout = io::stdout();
            if stdout.is_terminal() {
                writeln!(stdout, "{val}")?;
            } else {
                write!(stdout, "{val}")?;
            }
            stdout.flush()?;
            Ok(0)
        }

        Commands::List { target, reveal } => {
            let path = vault::resolve_path(vault_flag)?;
            let secret = vault::resolve_auth(keyfile_flag, "Enter master passphrase: ")?;
            let v = vault::load(&path, &secret)?;

            let Some(target) = target else {
                if v.projects.is_empty() {
                    println!("(vault is empty)");
                    return Ok(0);
                }
                for p in v.projects.keys() {
                    println!("{p}");
                }
                return Ok(0);
            };

            if !target.contains('/') {
                let proj = v
                    .projects
                    .get(&target)
                    .ok_or_else(|| VaultError::NotFound(format!("project {target:?}")))?;
                if proj.environments.is_empty() {
                    println!("(no environments in {target})");
                    return Ok(0);
                }
                for (env_name, secrets) in &proj.environments {
                    println!("{env_name} ({} keys)", secrets.len());
                }
                return Ok(0);
            }

            let (project, env) = vault::parse_target(&target)?;
            let secrets = v
                .get_env(project, env)
                .ok_or_else(|| VaultError::NotFound(format!("{project}/{env}")))?;
            if secrets.is_empty() {
                println!("(no secrets in {project}/{env})");
                return Ok(0);
            }
            for (k, val) in secrets {
                if reveal {
                    println!("{k}={val}");
                } else {
                    println!("{k}");
                }
            }
            Ok(0)
        }

        Commands::Rm { target, key, yes } => {
            let path = vault::resolve_path(vault_flag)?;
            let secret = vault::resolve_auth(keyfile_flag, "Enter master passphrase: ")?;
            let mut v = vault::load(&path, &secret)?;

            if let Some(key_name) = key {
                let (project, env) = vault::parse_target(&target)?;
                if !v.delete_key(project, env, &key_name) {
                    return Err(VaultError::NotFound(format!("{project}/{env} {key_name}")).into());
                }
                vault::save(&path, &v, &secret)?;
                println!("Removed {key_name} from {project}/{env}");
                return Ok(0);
            }

            if target.contains('/') {
                let (project, env) = vault::parse_target(&target)?;
                if v.get_env(project, env).is_none() {
                    return Err(VaultError::NotFound(format!("{project}/{env}")).into());
                }
                if !yes
                    && !confirm_prompt(&format!(
                        "Delete entire environment {project}/{env}? [y/N]: "
                    ))?
                {
                    println!("Aborted.");
                    return Ok(0);
                }
                v.delete_env(project, env);
                vault::save(&path, &v, &secret)?;
                println!("Removed environment {project}/{env}");
                return Ok(0);
            }

            if !v.projects.contains_key(&target) {
                return Err(VaultError::NotFound(format!("project {target:?}")).into());
            }
            if !yes
                && !confirm_prompt(&format!(
                    "Delete entire project {target:?} and all its environments? [y/N]: "
                ))?
            {
                println!("Aborted.");
                return Ok(0);
            }
            v.delete_project(&target);
            vault::save(&path, &v, &secret)?;
            println!("Removed project {target:?}");
            Ok(0)
        }

        Commands::Import {
            target,
            dotenv_path,
            delete_source,
        } => {
            let (project, env) = vault::parse_target(&target)?;
            let file = File::open(&dotenv_path)
                .map_err(|e| format!("failed to open {}: {e}", dotenv_path.display()))?;
            let mut parsed = dotenv::parse_dotenv(file)
                .map_err(|e| format!("failed to parse {}: {e}", dotenv_path.display()))?;

            let path = vault::resolve_path(vault_flag)?;
            let secret = vault::resolve_auth(keyfile_flag, "Enter master passphrase: ")?;
            let mut v = vault::load(&path, &secret)?;

            let count = parsed.len();
            for (k, val) in &parsed {
                v.set(project, env, k, val)?;
            }
            for val in parsed.values_mut() {
                val.zeroize();
            }

            vault::save(&path, &v, &secret)?;
            println!("Imported {count} secrets into {project}/{env}");

            if delete_source {
                fs::remove_file(&dotenv_path).map_err(|e| {
                    format!(
                        "imported successfully, but failed to delete source {}: {e}",
                        dotenv_path.display()
                    )
                })?;
                println!("Deleted source file {}", dotenv_path.display());
            }
            Ok(0)
        }

        Commands::Export { target, format } => {
            if format != "dotenv" {
                return Err(VaultError::InvalidInput(format!(
                    "unsupported format {format:?} (supported: dotenv)"
                ))
                .into());
            }

            let (project, env) = vault::parse_target(&target)?;
            let path = vault::resolve_path(vault_flag)?;
            let secret = vault::resolve_auth(keyfile_flag, "Enter master passphrase: ")?;
            let v = vault::load(&path, &secret)?;

            let secrets = v
                .get_env(project, env)
                .ok_or_else(|| VaultError::NotFound(format!("{project}/{env}")))?;

            let mut out = Zeroizing::new(dotenv::format_dotenv(secrets));
            let mut stdout = io::stdout();
            stdout.write_all(out.as_bytes())?;
            stdout.flush()?;
            out.zeroize();
            Ok(0)
        }

        Commands::Run {
            project,
            env,
            command,
        } => {
            if project.is_empty() || env.is_empty() {
                return Err(VaultError::InvalidInput(
                    "both --project (-p) and --env (-e) are required".into(),
                )
                .into());
            }

            let path = vault::resolve_path(vault_flag)?;
            let secret = vault::resolve_auth(keyfile_flag, "Enter master passphrase: ")?;
            let v = vault::load(&path, &secret)?;
            drop(secret);

            let mut secrets = v
                .get_env(&project, &env)
                .ok_or_else(|| VaultError::NotFound(format!("{project}/{env}")))?
                .clone();
            drop(v);

            let code = runner::run(&command, &secrets);
            for val in secrets.values_mut() {
                val.zeroize();
            }
            Ok(code)
        }

        Commands::Passwd { new_keyfile } => {
            let path = vault::resolve_path(vault_flag)?;
            let old_secret =
                vault::resolve_auth(keyfile_flag, "Enter current master passphrase: ")?;
            let v = vault::load(&path, &old_secret)?;
            drop(old_secret);

            let new_secret = if let Some(kf) = new_keyfile.as_deref() {
                vault::read_keyfile(kf)?
            } else {
                vault::prompt_new_passphrase(
                    "Enter new master passphrase: ",
                    "Confirm new master passphrase: ",
                )?
            };

            vault::save(&path, &v, &new_secret)?;
            println!("Vault re-encrypted successfully at {}", path.display());
            Ok(0)
        }

        Commands::Version => {
            println!(
                "{} {} (AGV2: Argon2id + XChaCha20-Poly1305)",
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION")
            );
            Ok(0)
        }
    }
}

fn confirm_prompt(prompt: &str) -> io::Result<bool> {
    let mut stderr = io::stderr();
    stderr.write_all(prompt.as_bytes())?;
    stderr.flush()?;

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let ans = line.trim().to_ascii_lowercase();
    Ok(ans == "y" || ans == "yes")
}
