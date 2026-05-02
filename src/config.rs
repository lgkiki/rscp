use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::permissions;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigFile {
    #[serde(default, skip_serializing_if = "Defaults::is_empty")]
    pub defaults: Defaults,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hosts: BTreeMap<String, HostConfig>,
}

impl ConfigFile {
    pub fn validate(&self) -> Result<()> {
        for (alias, host) in &self.hosts {
            if alias.trim().is_empty() {
                return Err(AppError::InvalidConfig("host alias cannot be empty".into()).into());
            }
            if host.hostname.trim().is_empty() {
                return Err(AppError::InvalidConfig(format!(
                    "host `{alias}` has an empty hostname"
                ))
                .into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Defaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl Defaults {
    fn is_empty(&self) -> bool {
        self.user.is_none() && self.port.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostConfig {
    pub hostname: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ConfigHostInput {
    pub hostname: String,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_file: Option<String>,
    pub password: Option<String>,
    pub host_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHost {
    pub alias: String,
    pub hostname: String,
    pub user: Option<String>,
    pub port: u16,
    pub identity_file: Option<PathBuf>,
    pub password: Option<String>,
    pub host_key: Option<String>,
}

pub struct ConfigStore {
    path: PathBuf,
    allow_insecure: bool,
}

impl ConfigStore {
    pub fn new(path: PathBuf, allow_insecure: bool) -> Self {
        Self {
            path,
            allow_insecure,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn default_path() -> Result<PathBuf> {
        let dirs = ProjectDirs::from("", "", "rscp").ok_or_else(|| {
            AppError::UnsupportedPlatform("unable to determine a default config directory".into())
        })?;
        Ok(dirs.config_dir().join("hosts.toml"))
    }

    pub fn load(&self) -> Result<ConfigFile> {
        if !self.path.exists() {
            return Ok(ConfigFile::default());
        }

        permissions::validate_config_path(&self.path, self.allow_insecure)?;

        let raw = fs::read_to_string(&self.path)
            .with_context(|| format!("failed to read config file {}", self.path.display()))?;
        let config: ConfigFile = toml::from_str(&raw)
            .with_context(|| format!("failed to parse config file {}", self.path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn save(&self, config: &ConfigFile) -> Result<()> {
        config.validate()?;

        let parent = self
            .path
            .parent()
            .ok_or_else(|| AppError::InvalidConfigPath(self.path.display().to_string()))?;
        permissions::ensure_config_dir(parent)?;

        let rendered = toml::to_string_pretty(config).context("failed to serialize config")?;

        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&self.path)
            .with_context(|| format!("failed to open config file {}", self.path.display()))?;
        file.write_all(rendered.as_bytes())
            .with_context(|| format!("failed to write config file {}", self.path.display()))?;
        permissions::set_config_file_mode(&self.path)?;
        Ok(())
    }

    pub fn upsert_host(&self, alias: String, input: ConfigHostInput) -> Result<()> {
        if alias.trim().is_empty() {
            return Err(AppError::InvalidConfig("host alias cannot be empty".into()).into());
        }

        let mut config = self.load()?;
        config.hosts.insert(
            alias,
            HostConfig {
                hostname: input.hostname,
                user: input.user,
                port: input.port,
                identity_file: input.identity_file,
                password: input.password,
                host_key: input.host_key,
            },
        );
        self.save(&config)
    }

    pub fn remove_host(&self, alias: &str) -> Result<()> {
        let mut config = self.load()?;
        if config.hosts.remove(alias).is_none() {
            return Err(AppError::AliasNotFound(alias.to_string()).into());
        }
        self.save(&config)
    }

    pub fn resolve_host(&self, alias: &str) -> Result<ResolvedHost> {
        let config = self.load()?;
        resolve_host_config(&config, alias)
    }

    pub fn set_host_key(&self, alias: &str, host_key: String) -> Result<()> {
        let mut config = self.load()?;
        let host = config
            .hosts
            .get_mut(alias)
            .ok_or_else(|| AppError::AliasNotFound(alias.to_string()))?;
        host.host_key = Some(host_key);
        self.save(&config)
    }
}

pub fn resolve_host_config(config: &ConfigFile, alias: &str) -> Result<ResolvedHost> {
    let host = config
        .hosts
        .get(alias)
        .ok_or_else(|| AppError::AliasNotFound(alias.to_string()))?;

    let identity_file = host
        .identity_file
        .as_deref()
        .map(permissions::expand_tilde)
        .transpose()?;

    Ok(ResolvedHost {
        alias: alias.to_string(),
        hostname: host.hostname.clone(),
        user: host.user.clone().or_else(|| config.defaults.user.clone()),
        port: host.port.or(config.defaults.port).unwrap_or(22),
        identity_file,
        password: host.password.clone(),
        host_key: host.host_key.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_rejects_empty_hostname() {
        let mut config = ConfigFile::default();
        config.hosts.insert(
            "web".into(),
            HostConfig {
                hostname: String::new(),
                user: None,
                port: None,
                identity_file: None,
                password: None,
                host_key: None,
            },
        );

        assert!(config.validate().is_err());
    }

    #[test]
    fn resolve_host_applies_defaults_and_expands_key() {
        let mut config = ConfigFile {
            defaults: Defaults {
                user: Some("ubuntu".into()),
                port: Some(2222),
            },
            hosts: BTreeMap::new(),
        };
        config.hosts.insert(
            "web".into(),
            HostConfig {
                hostname: "example.com".into(),
                user: None,
                port: None,
                identity_file: Some("~/.ssh/id_ed25519".into()),
                password: None,
                host_key: None,
            },
        );

        let resolved = resolve_host_config(&config, "web").unwrap();
        assert_eq!(resolved.user.as_deref(), Some("ubuntu"));
        assert_eq!(resolved.port, 2222);
        assert!(
            resolved
                .identity_file
                .unwrap()
                .to_string_lossy()
                .contains(".ssh/id_ed25519")
        );
    }
}
