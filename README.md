# pgp-key-info

A command-line tool that shows the details of an OpenPGP key as styled cards in the terminal: fingerprint, validity period, User IDs, primary key and subkeys, key flags, preferred algorithms and warnings.

```text
╭─ Keys 3 ─────────────────────────────────────────────────────────────────────────╮
│  ◆ EdDSA (Ed25519)                                                      ✔ valid  │
│    58CB65B61E8669E26143842E861ACA2156F618D0                                      │
│    Primary key · 2026-12-10 → 2036-12-07                                         │
│    ▪ certify (C)  ▪ sign (S)  ○ secret key: absent                               │
│  │                                                                               │
│  ├─ ◇ ECDH (Curve25519)                                                 ✔ valid  │
│  │    09B18712C7925C53F0182187C53F157BD0E28E9E                                   │
│  │    Subkey · 2026-12-10 → 2028-12-09                                           │
│  │    ▪ encrypt messages (E)  ▪ encrypt storage (E)  ○ secret key: absent        │
│  │                                                                               │
│  ╰─ ◇ EdDSA (Ed25519)                                                   ✔ valid  │
│       177DE2BF2917D448CBDE8202B7855071D783E63A                                   │
│       Subkey · 2026-12-10 → 2027-12-10                                           │
│       ▪ authenticate (A)  ○ secret key: absent                                   │
╰──────────────────────────────────────────────────────────────────────────────────╯
```

Dates, key flags and statuses come only from self-signatures that pass cryptographic verification.

## Usage

```text
pgp-key-info [OPTIONS] [FILE|QUERY]
```

### Read a file or standard input

Both ASCII-armored and binary keys work, public or secret. The input may hold several keys.

```sh
pgp-key-info cert.asc
curl -s https://example.org/key.asc | pgp-key-info
gpg --armor --export alice@example.org | pgp-key-info
```

`-` also means standard input.

### Look up a key you already have

```sh
# By fingerprint or Key ID, of the primary key or a subkey
pgp-key-info --key 58CB65B61E8669E26143842E861ACA2156F618D0
pgp-key-info --key 861ACA2156F618D0

# --key can be repeated
pgp-key-info --key 861ACA2156F618D0 --key 653909A2F0E37C106F5FAF546C8857E0D8E8F074

# By User ID (GnuPG keyring only)
pgp-key-info alice@example.org
```

`--key` searches the Sequoia certificate store first, then the GnuPG keyring.

A positional argument is read as a file if a file with that name exists. Otherwise it is treated as a fingerprint or Key ID, and failing that as a GnuPG User ID query.

Short 8-character Key IDs are rejected because they are easy to forge. Use a 16-character Key ID or the full fingerprint.

### Options

| Option | Description |
| --- | --- |
| `--key <FINGERPRINT\|KEYID>` | Inspect a key from the Sequoia store or the GnuPG keyring. |
| `--color <auto\|always\|never>` | When to use colors. Default: `auto`. |
| `-h`, `--help` | Print help. |
| `-V`, `--version` | Print version. |

In `auto` mode, colors are off when the output is not a terminal, when `NO_COLOR` is set or when `TERM=dumb`. True color is used when `COLORTERM` is `truecolor` or `24bit`, and 256 colors otherwise.

### GnuPG and Sequoia (optional)

Reading files and standard input needs no other software. [GnuPG](https://gnupg.org/) (`gpg`) or [Sequoia](https://sequoia-pgp.org/) (`sq`) is needed only to look up keys, and to show whether you hold the secret key.

### Secret keys

Lookups export public keys only, so no passphrase is asked for. To report whether a secret key is present, the tool reads the key listings of `gpg` and `sq`; no secret key material is exported.

You can also pass a secret key file directly. The tool never prints secret key material, and it warns if that material is not encrypted.

## Building

You need [Rust](https://rustup.rs/) 1.88 or newer. All dependencies are pure Rust, so no C libraries (OpenSSL, Nettle and so on) are required.

To install straight from the repository into `~/.cargo/bin`:

```sh
cargo install --locked --git https://github.com/rednez/pgp-key-info.git
```

To build from a clone:

```sh
git clone https://github.com/rednez/pgp-key-info.git
cd pgp-key-info
cargo build --release      # the binary is in target/release/
cargo install --path .     # or install it into ~/.cargo/bin
```

### Linux

Install a linker and Rust:

```sh
# Debian, Ubuntu
sudo apt install build-essential curl
# Fedora
sudo dnf install gcc curl

curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
cargo build --release
```

For a statically linked binary that runs on any distribution:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

The binary is in `target/x86_64-unknown-linux-musl/release/`. On ARM64, use `aarch64-unknown-linux-musl`.

### macOS

```sh
xcode-select --install
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
cargo build --release
```

This builds for the processor of your Mac. To make a universal binary for both Apple silicon and Intel:

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin
lipo -create -output pgp-key-info \
  target/aarch64-apple-darwin/release/pgp-key-info \
  target/x86_64-apple-darwin/release/pgp-key-info
```

### Windows

1. Install Rust with [`rustup-init.exe`](https://rustup.rs/). Let it install the Visual Studio C++ Build Tools when it offers to.
2. In a new terminal, run `cargo build --release`.

The binary is `target\release\pgp-key-info.exe`.

To look up keys, install [Gpg4win](https://www.gpg4win.org/) and make sure `gpg` is on `PATH`.

Use [Windows Terminal](https://aka.ms/terminal) so that colors and box-drawing characters display correctly. In older consoles, add `--color never` if you see escape codes. Older PowerShell versions can corrupt binary data in a pipe, so pass binary keys as a file path.

### Cross-compiling

A static Linux binary can be built from macOS or Windows with the linker that ships with Rust:

```sh
# macOS, Linux
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release --target x86_64-unknown-linux-musl
```

```powershell
# Windows (PowerShell)
rustup target add x86_64-unknown-linux-musl
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "rust-lld"
cargo build --release --target x86_64-unknown-linux-musl
```

For other targets, build on the target system or use a tool such as [`cross`](https://github.com/cross-rs/cross).

## Development

```sh
cargo test                     # all tests
cargo clippy --all-targets     # lint
cargo fmt                      # format
```

Snapshot tests compare the full output with the files in `tests/snapshots/`. After an intended output change, update them and review the diff:

```sh
UPDATE_SNAPSHOTS=1 cargo test snapshots
```

## License

[MIT](LICENSE)
