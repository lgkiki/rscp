use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "rscp", version, about = "Config-driven SSH file transfer tool")]
pub struct Cli {
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    #[arg(long, global = true, action = ArgAction::SetTrue)]
    pub no_color: bool,

    #[arg(long, global = true, action = ArgAction::SetTrue)]
    pub allow_insecure_config: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    Push {
        #[arg(long, action = ArgAction::SetTrue)]
        force: bool,
        local: PathBuf,
        remote: String,
    },
    Pull {
        #[arg(long, action = ArgAction::SetTrue)]
        force: bool,
        remote: String,
        local: PathBuf,
    },
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommands {
    Add(ConfigAddArgs),
    List,
    Show {
        alias: String,
    },
    Trust {
        alias: String,
        #[arg(long, action = ArgAction::SetTrue)]
        rotate: bool,
    },
    Remove {
        alias: String,
    },
}

#[derive(Debug, Args)]
pub struct ConfigAddArgs {
    pub alias: String,

    #[arg(long)]
    pub host: String,

    #[arg(long)]
    pub port: Option<u16>,

    #[arg(long)]
    pub user: Option<String>,

    #[arg(long, conflicts_with = "password")]
    pub key: Option<String>,

    #[arg(long, action = ArgAction::SetTrue, conflicts_with = "key")]
    pub password: bool,

    #[arg(long, action = ArgAction::SetTrue)]
    pub trust_host_key: bool,
}
