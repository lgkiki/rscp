# rscp

`rscp` is a config-driven SSH file transfer CLI built in Rust. It provides an `scp`-like command line while using SSH + SFTP under the hood.

## Current scope

Implemented:

- Host alias configuration in TOML
- Password and private key authentication
- Strict host key trust and verification
- Single-file `push` and `pull`
- Default overwrite protection, with `--force` to replace targets

Not implemented yet:

- Recursive directory transfer
- Resume / partial transfer recovery
- Progress bars
- Batch transfer to multiple hosts

## Build

```bash
cargo build
```

## Config file

Default path:

- Linux: `~/.config/rscp/hosts.toml`
- macOS: `~/Library/Application Support/rscp/hosts.toml`

Example:

```toml
[defaults]
user = "ubuntu"
port = 22

[hosts.web01]
hostname = "192.168.3.176"
password = "liguo0737"
host_key = "SHA256:IqwOUeOPaNzAM1DBdHHCg6wRUM9RIs9W06yh/mxI9zI"
```

## Commands

Trust a host key:

```bash
rscp config trust web01
```

Add a host and capture the host key immediately:

```bash
rscp config add web01 --host 192.168.3.176 --user liguo --password --trust-host-key
```

Upload a file:

```bash
rscp push ./local.txt web01:/home/liguo/remote.txt
```

Download a file:

```bash
rscp pull web01:/home/liguo/remote.txt ./downloaded.txt
```

Overwrite an existing target:

```bash
rscp push --force ./local.txt web01:/home/liguo/remote.txt
```

Use a custom config path:

```bash
rscp --config /tmp/hosts.toml config list
```

## Safety behavior

- Host key verification is strict by default.
- Transfers fail if the host key is missing or changed.
- Unix config files are expected to use `0600`.
- Unix config directories are expected to use `0700`.
- Private key files must not be group/world readable.
- Existing targets are not overwritten unless `--force` is set.

## Verification

Development verification:

```bash
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

Manual verification flow is documented in [manual_test.md](/Users/liguo/code/codelet/tools/rscp/manual_test.md:1).
Release steps are documented in [release_checklist.md](/Users/liguo/code/codelet/tools/rscp/release_checklist.md:1).
