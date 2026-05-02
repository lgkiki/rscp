use anyhow::Result;
use russh::keys::ssh_key::{HashAlg, PublicKey};

use crate::config::ResolvedHost;
use crate::error::AppError;

pub fn fingerprint_string(public_key: &PublicKey) -> String {
    public_key.fingerprint(HashAlg::Sha256).to_string()
}

pub fn require_expected_host_key(host: &ResolvedHost) -> Result<&str> {
    host.host_key
        .as_deref()
        .ok_or_else(|| AppError::MissingHostKey(host.alias.clone()).into())
}

pub fn ensure_can_trust_host(host: &ResolvedHost, rotate: bool) -> Result<()> {
    if host.host_key.is_some() && !rotate {
        return Err(AppError::HostKeyAlreadyTrusted(host.alias.clone()).into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ensure_can_trust_host, require_expected_host_key};
    use crate::config::ResolvedHost;

    fn host() -> ResolvedHost {
        ResolvedHost {
            alias: "web".into(),
            hostname: "example.com".into(),
            user: Some("ubuntu".into()),
            port: 22,
            identity_file: None,
            password: None,
            host_key: None,
        }
    }

    #[test]
    fn require_expected_host_key_rejects_missing_value() {
        assert!(require_expected_host_key(&host()).is_err());
    }

    #[test]
    fn ensure_can_trust_host_rejects_existing_value_without_rotate() {
        let mut host = host();
        host.host_key = Some("SHA256:abc".into());
        assert!(ensure_can_trust_host(&host, false).is_err());
    }
}
