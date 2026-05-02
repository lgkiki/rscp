mod alias;
mod auth;
mod cli;
mod config;
mod error;
mod host_key;
mod permissions;
mod ssh;
mod transfer;

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

use crate::alias::RemoteSpec;
use crate::auth::{AuthMethod, resolve_auth_method};
use crate::cli::{Cli, Commands, ConfigCommands};
use crate::config::{ConfigFile, ConfigHostInput, ConfigStore, ResolvedHost};
use crate::error::AppError;

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    run_cli(cli)
}

fn run_cli(cli: Cli) -> Result<()> {
    let store = ConfigStore::new(
        resolve_config_path(cli.config.as_ref())?,
        cli.allow_insecure_config,
    );

    match cli.command {
        Commands::Push {
            force,
            local,
            remote,
        } => prepare_push(&store, &local, &remote, force),
        Commands::Pull {
            force,
            remote,
            local,
        } => prepare_pull(&store, &remote, &local, force),
        Commands::Config { command } => match command {
            ConfigCommands::Add(args) => {
                let host_key = if args.trust_host_key {
                    Some(block_on_result(ssh::capture_host_key(
                        args.host.as_str(),
                        args.port.unwrap_or(22),
                    ))?)
                } else {
                    None
                };

                let password = if args.password {
                    Some(rpassword::prompt_password("Enter password: ")?)
                } else {
                    None
                };

                let input = ConfigHostInput {
                    hostname: args.host,
                    user: args.user,
                    port: args.port,
                    identity_file: args.key,
                    password,
                    host_key,
                };

                store.upsert_host(args.alias, input)?;
                println!("Saved to {}", store.path().display());
                Ok(())
            }
            ConfigCommands::List => {
                let config = store.load()?;
                print_config_list(&config);
                Ok(())
            }
            ConfigCommands::Show { alias } => {
                let config = store.load()?;
                let host = config
                    .hosts
                    .get(&alias)
                    .ok_or_else(|| AppError::AliasNotFound(alias.clone()))?;
                print_host(&alias, host);
                Ok(())
            }
            ConfigCommands::Remove { alias } => {
                store.remove_host(&alias)?;
                println!("Removed `{alias}`");
                Ok(())
            }
            ConfigCommands::Trust { alias, rotate } => {
                let host = store.resolve_host(&alias)?;
                host_key::ensure_can_trust_host(&host, rotate)?;
                let fingerprint =
                    block_on_result(ssh::capture_host_key(host.hostname.as_str(), host.port))
                        .with_context(|| format!("failed to trust host key for alias `{alias}`"))?;
                store.set_host_key(&alias, fingerprint.clone())?;
                println!("Saved host key for `{alias}`: {fingerprint}");
                Ok(())
            }
        },
    }
}

fn prepare_push(
    store: &ConfigStore,
    local: &std::path::Path,
    remote: &str,
    force: bool,
) -> Result<()> {
    let remote = RemoteSpec::parse(remote)?;
    let host = store.resolve_host(&remote.alias)?;
    let auth = resolve_auth_method(&host)?;

    validate_resolved_host(&host, &auth)?;

    block_on_result(async move {
        let connection = ssh::connect_authenticated(&host, &auth).await?;
        let transfer_result =
            transfer::push_file(&connection, &host, local, &remote.path, force).await;
        let disconnect_result = connection.disconnect().await;
        transfer_result?;
        disconnect_result?;
        Ok(())
    })
}

fn prepare_pull(
    store: &ConfigStore,
    remote: &str,
    local: &std::path::Path,
    force: bool,
) -> Result<()> {
    let remote = RemoteSpec::parse(remote)?;
    let host = store.resolve_host(&remote.alias)?;
    let auth = resolve_auth_method(&host)?;

    validate_resolved_host(&host, &auth)?;

    block_on_result(async move {
        let connection = ssh::connect_authenticated(&host, &auth).await?;
        let transfer_result =
            transfer::pull_file(&connection, &host, &remote.path, local, force).await;
        let disconnect_result = connection.disconnect().await;
        transfer_result?;
        disconnect_result?;
        Ok(())
    })
}

fn validate_resolved_host(host: &ResolvedHost, auth: &AuthMethod) -> Result<()> {
    if let AuthMethod::Key { identity_file } = auth {
        permissions::validate_private_key_path(identity_file)?;
    }

    if host.hostname.trim().is_empty() {
        return Err(AppError::InvalidConfig(format!(
            "host `{}` has an empty hostname",
            host.alias
        ))
        .into());
    }

    Ok(())
}

fn resolve_config_path(override_path: Option<&PathBuf>) -> Result<PathBuf> {
    if let Some(path) = override_path {
        return Ok(path.clone());
    }

    ConfigStore::default_path()
}

fn block_on<F>(future: F) -> Result<F::Output>
where
    F: std::future::Future,
{
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to create Tokio runtime")?;
    Ok(runtime.block_on(future))
}

fn block_on_result<F, T>(future: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    block_on(future)?
}

fn print_config_list(config: &ConfigFile) {
    if config.hosts.is_empty() {
        println!("No configured hosts.");
        return;
    }

    for (alias, host) in &config.hosts {
        let user = host
            .user
            .as_deref()
            .or(config.defaults.user.as_deref())
            .unwrap_or("-");
        let port = host.port.or(config.defaults.port).unwrap_or(22);
        let auth = if host.identity_file.is_some() {
            "key"
        } else if host.password.is_some() {
            "password"
        } else {
            "none"
        };
        let host_key = if host.host_key.is_some() {
            "set"
        } else {
            "missing"
        };

        println!(
            "{alias}\t{user}@{}\tport={port}\tauth={auth}\thost_key={host_key}",
            host.hostname
        );
    }
}

fn print_host(alias: &str, host: &config::HostConfig) {
    println!("alias = \"{alias}\"");
    println!("hostname = \"{}\"", host.hostname);
    if let Some(user) = &host.user {
        println!("user = \"{user}\"");
    }
    if let Some(port) = host.port {
        println!("port = {port}");
    }
    if let Some(identity_file) = &host.identity_file {
        println!("identity_file = \"{identity_file}\"");
    }
    if host.password.is_some() {
        println!("password = \"<redacted>\"");
    }
    if let Some(host_key) = &host.host_key {
        println!("host_key = \"{host_key}\"");
    }
}
