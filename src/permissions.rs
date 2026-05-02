use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::error::AppError;

pub fn validate_config_path(path: &Path, allow_insecure: bool) -> Result<()> {
    if allow_insecure {
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let parent = path
            .parent()
            .ok_or_else(|| AppError::InvalidConfigPath(path.display().to_string()))?;
        let dir_mode = fs::metadata(parent)?.permissions().mode() & 0o777;
        if dir_mode != 0o700 {
            return Err(AppError::InsecureConfig(format!(
                "directory {} must have mode 0700, found {:o}; rerun with --allow-insecure-config to override",
                parent.display(),
                dir_mode
            ))
            .into());
        }

        let file_mode = fs::metadata(path)?.permissions().mode() & 0o777;
        if file_mode != 0o600 {
            return Err(AppError::InsecureConfig(format!(
                "file {} must have mode 0600, found {:o}; rerun with --allow-insecure-config to override",
                path.display(),
                file_mode
            ))
            .into());
        }
    }

    Ok(())
}

pub fn ensure_config_dir(path: &Path) -> Result<()> {
    let existed = path.exists();
    fs::create_dir_all(path)?;
    match set_config_dir_mode(path) {
        Ok(()) => Ok(()),
        Err(err) if existed && is_permission_denied(&err) => Ok(()),
        Err(err) => Err(err),
    }
}

pub fn set_config_file_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

pub fn expand_tilde(path: &str) -> Result<PathBuf> {
    if path == "~" {
        return home_dir();
    }

    if let Some(rest) = path.strip_prefix("~/") {
        return Ok(home_dir()?.join(rest));
    }

    Ok(PathBuf::from(path))
}

pub fn validate_private_key_path(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = fs::metadata(path)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AppError::InsecurePrivateKey(path.display().to_string()).into());
        }
    }

    Ok(())
}

fn set_config_dir_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }

    Ok(())
}

fn home_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .ok_or_else(|| AppError::UnsupportedPlatform("HOME is not set".into()))?;
    Ok(PathBuf::from(home))
}

fn is_permission_denied(err: &anyhow::Error) -> bool {
    err.downcast_ref::<std::io::Error>()
        .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    #[cfg(unix)]
    fn validate_rejects_world_readable_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let config_dir = dir.path().join("rscp");
        fs::create_dir(&config_dir).unwrap();
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let config_file = config_dir.join("hosts.toml");
        fs::write(&config_file, "").unwrap();
        fs::set_permissions(&config_file, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(validate_config_path(&config_file, false).is_err());
    }

    #[test]
    fn expand_tilde_returns_home_relative_path() {
        let home = std::env::var_os("HOME").unwrap();
        let expected = PathBuf::from(home).join(".ssh/id_ed25519");
        assert_eq!(expand_tilde("~/.ssh/id_ed25519").unwrap(), expected);
    }

    #[test]
    #[cfg(unix)]
    fn validate_private_key_rejects_group_readable_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let key_path = dir.path().join("id_ed25519");
        fs::write(&key_path, "test").unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();

        assert!(validate_private_key_path(&key_path).is_err());
    }
}
