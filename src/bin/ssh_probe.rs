use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use clap::Parser;
use russh::client::{self, Handle};
use russh::keys::ssh_key::{HashAlg, PublicKey};
use russh_sftp::{client::SftpSession, protocol::OpenFlags};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

#[derive(Debug, Parser)]
#[command(
    name = "ssh_probe",
    about = "Technical probe for russh and russh-sftp connectivity"
)]
struct ProbeArgs {
    #[arg(long)]
    host: String,

    #[arg(long, default_value_t = 22)]
    port: u16,

    #[arg(long)]
    user: String,

    #[arg(long)]
    password: String,

    #[arg(long, default_value = "/tmp/rscp_probe.txt")]
    remote_path: String,

    #[arg(long, default_value = "rscp probe")]
    payload: String,

    #[arg(long, default_value_t = false)]
    keep_remote_file: bool,
}

#[derive(Clone, Debug)]
struct ProbeClient {
    server_key: Arc<Mutex<Option<PublicKey>>>,
}

impl ProbeClient {
    fn new(server_key: Arc<Mutex<Option<PublicKey>>>) -> Self {
        Self { server_key }
    }
}

impl client::Handler for ProbeClient {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let mut slot = self
            .server_key
            .lock()
            .map_err(|_| anyhow!("server key mutex was poisoned"))?;
        *slot = Some(server_public_key.clone());
        Ok(true)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = ProbeArgs::parse();
    run_probe(args).await
}

async fn run_probe(args: ProbeArgs) -> Result<()> {
    let server_key = Arc::new(Mutex::new(None));
    let client = ProbeClient::new(server_key.clone());
    let config = Arc::new(client::Config::default());
    let address = format!("{}:{}", args.host, args.port);

    let mut handle = client::connect(config, address, client)
        .await
        .context("failed to establish SSH connection")?;

    let authenticated = handle
        .authenticate_password(args.user.as_str(), args.password.clone())
        .await
        .context("password authentication failed")?;
    if !authenticated.success() {
        return Err(anyhow!("authentication was rejected by the server"));
    }

    let fingerprint = {
        let slot = server_key
            .lock()
            .map_err(|_| anyhow!("server key mutex was poisoned"))?;
        let key = slot
            .clone()
            .ok_or_else(|| anyhow!("server key was not captured during handshake"))?;
        key.fingerprint(HashAlg::Sha256).to_string()
    };

    println!("connected = true");
    println!("host_key_sha256 = {fingerprint}");

    let sftp = open_sftp(&mut handle).await?;
    let canonical_dot = sftp
        .canonicalize(".")
        .await
        .context("failed to canonicalize current remote path")?;
    println!("sftp_canonical_dot = {canonical_dot}");

    let mut file = sftp
        .open_with_flags(
            args.remote_path.as_str(),
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE | OpenFlags::READ,
        )
        .await
        .with_context(|| format!("failed to open remote file {}", args.remote_path))?;
    file.write_all(args.payload.as_bytes())
        .await
        .with_context(|| format!("failed to write remote file {}", args.remote_path))?;
    file.flush()
        .await
        .with_context(|| format!("failed to flush remote file {}", args.remote_path))?;
    file.rewind()
        .await
        .with_context(|| format!("failed to rewind remote file {}", args.remote_path))?;
    let mut downloaded = String::new();
    file.read_to_string(&mut downloaded)
        .await
        .with_context(|| format!("failed to read remote file {}", args.remote_path))?;
    file.shutdown()
        .await
        .with_context(|| format!("failed to close remote file {}", args.remote_path))?;

    println!("sftp_write = ok");
    println!("sftp_readback = {downloaded}");

    if !args.keep_remote_file {
        sftp.remove_file(args.remote_path.as_str())
            .await
            .with_context(|| format!("failed to remove remote file {}", args.remote_path))?;
        println!("sftp_cleanup = ok");
    }

    sftp.close().await.context("failed to close SFTP session")?;
    Ok(())
}

async fn open_sftp(handle: &mut Handle<ProbeClient>) -> Result<SftpSession> {
    let channel = handle
        .channel_open_session()
        .await
        .context("failed to open SSH session channel")?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .context("failed to request SFTP subsystem")?;
    SftpSession::new(channel.into_stream())
        .await
        .context("failed to initialize SFTP session")
}
