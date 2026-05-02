use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use russh::Disconnect;
use russh::client::{self, Handle};
use russh::keys::ssh_key::PublicKey;
use russh::keys::{PrivateKeyWithHashAlg, load_secret_key};
use russh_sftp::client::SftpSession;

use crate::auth::AuthMethod;
use crate::config::ResolvedHost;
use crate::error::AppError;
use crate::host_key;

#[derive(Debug, Clone)]
pub enum HostKeyCheck {
    Capture,
    Match(String),
}

#[derive(Clone, Debug)]
struct ClientHandler {
    observed_fingerprint: Arc<Mutex<Option<String>>>,
    host_key_check: HostKeyCheck,
}

impl ClientHandler {
    fn new(observed_fingerprint: Arc<Mutex<Option<String>>>, host_key_check: HostKeyCheck) -> Self {
        Self {
            observed_fingerprint,
            host_key_check,
        }
    }
}

impl client::Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let actual = host_key::fingerprint_string(server_public_key);
        let mut slot = self
            .observed_fingerprint
            .lock()
            .map_err(|_| anyhow!("host key mutex was poisoned"))?;
        *slot = Some(actual.clone());

        match &self.host_key_check {
            HostKeyCheck::Capture => Ok(true),
            HostKeyCheck::Match(expected) => Ok(actual == *expected),
        }
    }
}

pub struct SshConnection {
    handle: Handle<ClientHandler>,
    pub fingerprint: String,
}

impl SshConnection {
    pub async fn disconnect(self) -> Result<()> {
        self.handle
            .disconnect(Disconnect::ByApplication, "done", "en")
            .await
            .context("failed to disconnect SSH session")
    }

    pub async fn open_sftp(&self) -> Result<SftpSession> {
        let channel = self
            .handle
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
}

pub async fn capture_host_key(hostname: &str, port: u16) -> Result<String> {
    let observed = Arc::new(Mutex::new(None));
    let handler = ClientHandler::new(observed.clone(), HostKeyCheck::Capture);
    let config = Arc::new(client::Config::default());
    let address = format!("{hostname}:{port}");

    let handle = client::connect(config, address, handler)
        .await
        .context("failed to establish SSH connection")?;
    let fingerprint = observed_fingerprint(&observed)?;
    let _ = handle
        .disconnect(Disconnect::ByApplication, "captured host key", "en")
        .await;
    Ok(fingerprint)
}

pub async fn connect_authenticated(
    host: &ResolvedHost,
    auth: &AuthMethod,
) -> Result<SshConnection> {
    let expected = host_key::require_expected_host_key(host)?.to_string();
    let observed = Arc::new(Mutex::new(None));
    let handler = ClientHandler::new(observed.clone(), HostKeyCheck::Match(expected.clone()));
    let config = Arc::new(client::Config::default());
    let address = format!("{}:{}", host.hostname, host.port);

    let mut handle = client::connect(config, address, handler)
        .await
        .with_context(|| format!("failed to connect to {}", host.hostname))?;
    let fingerprint = observed_fingerprint(&observed)?;

    if fingerprint != expected {
        return Err(AppError::HostKeyMismatch {
            alias: host.alias.clone(),
            expected,
            actual: fingerprint,
        }
        .into());
    }

    let user = host
        .user
        .as_deref()
        .ok_or_else(|| AppError::MissingUser(host.alias.clone()))?;

    let auth_result = match auth {
        AuthMethod::Password => handle
            .authenticate_password(
                user,
                host.password
                    .as_deref()
                    .ok_or_else(|| AppError::MissingAuth(host.alias.clone()))?,
            )
            .await
            .context("password authentication failed")?,
        AuthMethod::Key { identity_file } => {
            let key = load_secret_key(identity_file, None).with_context(|| {
                format!("failed to load private key {}", identity_file.display())
            })?;
            let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
            handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg))
                .await
                .context("public key authentication failed")?
        }
    };

    if !auth_result.success() {
        return Err(AppError::AuthenticationRejected(host.alias.clone()).into());
    }

    Ok(SshConnection {
        handle,
        fingerprint,
    })
}

fn observed_fingerprint(observed: &Arc<Mutex<Option<String>>>) -> Result<String> {
    observed
        .lock()
        .map_err(|_| anyhow!("host key mutex was poisoned"))?
        .clone()
        .ok_or_else(|| anyhow!("server host key was not captured during handshake"))
}
