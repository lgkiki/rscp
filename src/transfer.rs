use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use russh_sftp::{
    client::SftpSession,
    protocol::{OpenFlags, StatusCode},
};
use tokio::{
    fs,
    io::{AsyncWriteExt, copy},
};

use crate::{config::ResolvedHost, error::AppError, ssh::SshConnection};

pub async fn push_file(
    connection: &SshConnection,
    host: &ResolvedHost,
    local: &Path,
    remote: &str,
    force: bool,
) -> Result<()> {
    let source_name = file_name_string(local)?;
    let local_meta = fs::metadata(local)
        .await
        .with_context(|| format!("failed to stat local file {}", local.display()))?;
    if !local_meta.is_file() {
        return Err(AppError::LocalPathNotFile(local.display().to_string()).into());
    }

    let sftp = connection.open_sftp().await?;
    let final_remote = resolve_remote_target(&sftp, remote, &source_name).await?;
    ensure_remote_overwrite_policy(&sftp, &final_remote, force).await?;
    let temp_remote = remote_temp_path(&final_remote);

    let mut local_file = fs::File::open(local)
        .await
        .with_context(|| format!("failed to open local file {}", local.display()))?;
    let mut remote_file = sftp
        .open_with_flags(
            temp_remote.as_str(),
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .with_context(|| format!("failed to open remote temp file {temp_remote}"))?;

    copy(&mut local_file, &mut remote_file)
        .await
        .with_context(|| format!("failed to upload file to {temp_remote}"))?;
    remote_file
        .shutdown()
        .await
        .with_context(|| format!("failed to close remote temp file {temp_remote}"))?;

    if force && sftp.try_exists(final_remote.as_str()).await? {
        sftp.remove_file(final_remote.as_str())
            .await
            .with_context(|| format!("failed to remove remote target {final_remote}"))?;
    }

    sftp.rename(temp_remote.as_str(), final_remote.as_str())
        .await
        .with_context(|| format!("failed to rename {temp_remote} to {final_remote}"))?;
    sftp.close().await.context("failed to close SFTP session")?;

    println!(
        "Uploaded {} to {}:{} (host key {})",
        local.display(),
        host.alias,
        final_remote,
        connection.fingerprint
    );
    Ok(())
}

pub async fn pull_file(
    connection: &SshConnection,
    host: &ResolvedHost,
    remote: &str,
    local: &Path,
    force: bool,
) -> Result<()> {
    let sftp = connection.open_sftp().await?;
    let remote_meta = sftp
        .metadata(remote)
        .await
        .with_context(|| format!("failed to stat remote path {remote}"))?;
    if remote_meta.is_dir() {
        return Err(AppError::RemotePathIsDirectory(remote.to_string()).into());
    }

    let remote_name = remote
        .rsplit('/')
        .find(|part| !part.is_empty())
        .ok_or_else(|| AppError::MissingFileName(remote.to_string()))?;
    let final_local = resolve_local_target(local, remote_name)?;
    ensure_local_overwrite_policy(&final_local, force).await?;
    if let Some(parent) = final_local.parent() {
        fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed to create local directory {}", parent.display()))?;
    }
    let temp_local = local_temp_path(&final_local);

    let mut remote_file = sftp
        .open(remote)
        .await
        .with_context(|| format!("failed to open remote file {remote}"))?;
    let mut local_file = fs::File::create(&temp_local)
        .await
        .with_context(|| format!("failed to create local temp file {}", temp_local.display()))?;

    copy(&mut remote_file, &mut local_file)
        .await
        .with_context(|| format!("failed to download remote file {remote}"))?;
    local_file
        .flush()
        .await
        .with_context(|| format!("failed to flush local temp file {}", temp_local.display()))?;
    remote_file
        .shutdown()
        .await
        .with_context(|| format!("failed to close remote file {remote}"))?;
    drop(local_file);

    if force && fs::try_exists(&final_local).await? {
        fs::remove_file(&final_local)
            .await
            .with_context(|| format!("failed to remove local target {}", final_local.display()))?;
    }

    fs::rename(&temp_local, &final_local)
        .await
        .with_context(|| {
            format!(
                "failed to rename {} to {}",
                temp_local.display(),
                final_local.display()
            )
        })?;
    sftp.close().await.context("failed to close SFTP session")?;

    println!(
        "Downloaded {}:{} to {} (host key {})",
        host.alias,
        remote,
        final_local.display(),
        connection.fingerprint
    );
    Ok(())
}

async fn resolve_remote_target(
    sftp: &SftpSession,
    remote: &str,
    source_name: &str,
) -> Result<String> {
    if remote.ends_with('/') {
        return Ok(format!("{remote}{source_name}"));
    }

    match sftp.metadata(remote).await {
        Ok(meta) if meta.is_dir() => Ok(join_remote(remote, source_name)),
        Ok(_) => Ok(remote.to_string()),
        Err(err) if is_no_such_file(&err) => Ok(remote.to_string()),
        Err(err) => Err(anyhow!(err).context(format!("failed to inspect remote path {remote}"))),
    }
}

fn resolve_local_target(local: &Path, remote_name: &str) -> Result<PathBuf> {
    if local.is_dir() {
        return Ok(local.join(remote_name));
    }

    Ok(local.to_path_buf())
}

async fn ensure_remote_overwrite_policy(
    sftp: &SftpSession,
    remote: &str,
    force: bool,
) -> Result<()> {
    if !force && sftp.try_exists(remote).await? {
        return Err(AppError::TargetExists(remote.to_string()).into());
    }
    Ok(())
}

async fn ensure_local_overwrite_policy(local: &Path, force: bool) -> Result<()> {
    if !force && fs::try_exists(local).await? {
        return Err(AppError::TargetExists(local.display().to_string()).into());
    }
    Ok(())
}

fn remote_temp_path(final_remote: &str) -> String {
    format!("{final_remote}.rscp.tmp.{}", std::process::id())
}

fn local_temp_path(final_local: &Path) -> PathBuf {
    let mut temp = final_local.as_os_str().to_os_string();
    temp.push(format!(".rscp.tmp.{}", std::process::id()));
    PathBuf::from(temp)
}

fn join_remote(base: &str, file_name: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    format!("{trimmed}/{file_name}")
}

fn file_name_string(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_string)
        .ok_or_else(|| AppError::MissingFileName(path.display().to_string()).into())
}

fn is_no_such_file(err: &russh_sftp::client::error::Error) -> bool {
    matches!(
        err,
        russh_sftp::client::error::Error::Status(status)
            if status.status_code == StatusCode::NoSuchFile
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{join_remote, local_temp_path, remote_temp_path, resolve_local_target};

    #[test]
    fn join_remote_trims_trailing_slash() {
        assert_eq!(join_remote("/tmp/", "file.txt"), "/tmp/file.txt");
    }

    #[test]
    fn remote_temp_path_uses_final_name_prefix() {
        let path = remote_temp_path("/tmp/file.txt");
        assert!(path.starts_with("/tmp/file.txt.rscp.tmp."));
    }

    #[test]
    fn resolve_local_target_uses_existing_file_path() {
        let path = PathBuf::from("/tmp/output.txt");
        assert_eq!(resolve_local_target(&path, "remote.txt").unwrap(), path);
    }

    #[test]
    fn local_temp_path_appends_suffix() {
        let temp = local_temp_path(PathBuf::from("/tmp/file.txt").as_path());
        assert!(temp.to_string_lossy().contains(".rscp.tmp."));
    }
}
