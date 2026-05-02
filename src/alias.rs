use std::fmt;

use anyhow::Result;

use crate::error::AppError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSpec {
    pub alias: String,
    pub path: String,
}

impl RemoteSpec {
    pub fn parse(value: &str) -> Result<Self> {
        let (alias, path) = value
            .split_once(':')
            .ok_or_else(|| AppError::InvalidRemoteSpec(value.to_string()))?;

        if alias.trim().is_empty() || path.trim().is_empty() {
            return Err(AppError::InvalidRemoteSpec(value.to_string()).into());
        }

        Ok(Self {
            alias: alias.to_string(),
            path: path.to_string(),
        })
    }
}

impl fmt::Display for RemoteSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.alias, self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::RemoteSpec;

    #[test]
    fn parses_alias_remote_path() {
        let spec = RemoteSpec::parse("web:/tmp/file.txt").unwrap();
        assert_eq!(spec.alias, "web");
        assert_eq!(spec.path, "/tmp/file.txt");
    }

    #[test]
    fn rejects_missing_colon() {
        assert!(RemoteSpec::parse("web").is_err());
    }

    #[test]
    fn rejects_empty_alias() {
        assert!(RemoteSpec::parse(":/tmp/file.txt").is_err());
    }

    #[test]
    fn rejects_empty_path() {
        assert!(RemoteSpec::parse("web:").is_err());
    }
}
