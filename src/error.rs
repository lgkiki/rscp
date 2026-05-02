use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("alias `{0}` was not found")]
    AliasNotFound(String),

    #[error("invalid config: {0}")]
    InvalidConfig(String),

    #[error("invalid remote spec `{0}`; expected <alias>:<remote-path>")]
    InvalidRemoteSpec(String),

    #[error("invalid config path: {0}")]
    InvalidConfigPath(String),

    #[error("insecure config permissions: {0}")]
    InsecureConfig(String),

    #[error("missing authentication for alias `{0}`; configure --key or --password")]
    MissingAuth(String),

    #[error("missing user for alias `{0}`; configure --user or defaults.user")]
    MissingUser(String),

    #[error("missing trusted host key for alias `{0}`; run `rscp config trust {0}` first")]
    MissingHostKey(String),

    #[error("host key for alias `{alias}` does not match; expected `{expected}`, got `{actual}`")]
    HostKeyMismatch {
        alias: String,
        expected: String,
        actual: String,
    },

    #[error("host key is already trusted for alias `{0}`; rerun with `--rotate` to replace it")]
    HostKeyAlreadyTrusted(String),

    #[error("authentication was rejected for alias `{0}`")]
    AuthenticationRejected(String),

    #[error("path `{0}` already exists; rerun with --force to overwrite")]
    TargetExists(String),

    #[error("local path `{0}` is not a regular file")]
    LocalPathNotFile(String),

    #[error("remote path `{0}` is a directory; specify a file path or a local target directory")]
    RemotePathIsDirectory(String),

    #[error("path `{0}` does not contain a file name")]
    MissingFileName(String),

    #[error("private key `{0}` must have mode 0600 or stricter")]
    InsecurePrivateKey(String),

    #[error("unsupported platform: {0}")]
    UnsupportedPlatform(String),
}
