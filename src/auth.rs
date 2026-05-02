use std::path::PathBuf;

use anyhow::Result;

use crate::config::ResolvedHost;
use crate::error::AppError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMethod {
    Key { identity_file: PathBuf },
    Password,
}

pub fn resolve_auth_method(host: &ResolvedHost) -> Result<AuthMethod> {
    if let Some(identity_file) = &host.identity_file {
        return Ok(AuthMethod::Key {
            identity_file: identity_file.clone(),
        });
    }

    if host.password.is_some() {
        return Ok(AuthMethod::Password);
    }

    Err(AppError::MissingAuth(host.alias.clone()).into())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{AuthMethod, resolve_auth_method};
    use crate::config::ResolvedHost;

    fn host() -> ResolvedHost {
        ResolvedHost {
            alias: "web".into(),
            hostname: "example.com".into(),
            user: None,
            port: 22,
            identity_file: None,
            password: None,
            host_key: None,
        }
    }

    #[test]
    fn prefers_key_over_password() {
        let mut host = host();
        host.identity_file = Some(PathBuf::from("/tmp/id_ed25519"));
        host.password = Some("secret".into());

        let method = resolve_auth_method(&host).unwrap();
        assert_eq!(
            method,
            AuthMethod::Key {
                identity_file: PathBuf::from("/tmp/id_ed25519")
            }
        );
    }

    #[test]
    fn returns_password_when_no_key() {
        let mut host = host();
        host.password = Some("secret".into());

        let method = resolve_auth_method(&host).unwrap();
        assert_eq!(method, AuthMethod::Password);
    }

    #[test]
    fn rejects_missing_auth() {
        let host = host();
        assert!(resolve_auth_method(&host).is_err());
    }
}
