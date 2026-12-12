//! Where the key comes from: a file, stdin, the Sequoia certificate store or the GnuPG keyring.

mod parse;
mod secrets;

use std::{
    fs,
    io::{self, IsTerminal, Read},
    path::Path,
    process::{Command, Output, Stdio},
};

use anyhow::{Context, Result, bail};

pub use self::{parse::parse, secrets::keyring_secrets};

/// Reads the raw key data; without a target, or with `-`, it comes from stdin.
pub fn read(target: Option<&str>) -> Result<Vec<u8>> {
    match target {
        None if io::stdin().is_terminal() => {
            bail!("no input given; try `pgp-key-info --help`")
        }
        None | Some("-") => {
            let mut data = Vec::new();
            io::stdin()
                .lock()
                .read_to_end(&mut data)
                .context("failed to read stdin")?;
            Ok(data)
        }
        Some(path) if Path::new(path).is_file() => {
            fs::read(path).with_context(|| format!("failed to read '{path}'"))
        }
        Some(path) if Path::new(path).is_dir() => bail!("'{path}' is a directory"),
        Some(query) => match parse_handle(query) {
            Ok(handle) => lookup_cert(&handle),
            // GnuPG would read these as a Key ID too, short (forgeable) ones included.
            Err(e) if looks_like_key_id(query) => bail!("'{query}': {e}"),
            Err(_) => match from_gnupg(query)? {
                Lookup::Found(data) => Ok(data),
                Lookup::NotFound => bail!("'{query}': no such file or key in the GnuPG keyring"),
                Lookup::NotInstalled => {
                    bail!("'{query}': no such file, and gpg is not installed to look up the key")
                }
            },
        },
    }
}

/// Validates a fingerprint or Key ID. Short (32-bit) IDs are rejected: they are easy to forge.
pub fn parse_handle(text: &str) -> Result<String, String> {
    let hex: String = text.split_whitespace().collect();
    let hex = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(&hex);
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("not a hexadecimal fingerprint or Key ID".into());
    }
    match hex.len() {
        16 | 32 | 40 | 64 => Ok(hex.to_uppercase()),
        n => Err(format!(
            "not a fingerprint or Key ID: v4 fingerprints are 40 hex characters, \
             v6 fingerprints are 64, Key IDs are 16; got {n}"
        )),
    }
}

/// Whether GnuPG will read this query as a Key ID: hex digits with a `0x` prefix
/// or exactly 8 digits (a short ID).
fn looks_like_key_id(query: &str) -> bool {
    let query = query.trim();
    let (hex, prefixed) = match query
        .strip_prefix("0x")
        .or_else(|| query.strip_prefix("0X"))
    {
        Some(rest) => (rest, true),
        None => (query, false),
    };
    !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()) && (prefixed || hex.len() == 8)
}

/// Looks up a certificate by fingerprint or Key ID (of the primary key or a subkey).
pub fn lookup_cert(handle: &str) -> Result<Vec<u8>> {
    // The Sequoia store, as in `sq inspect --cert`; an sq failure does not stop us from trying GnuPG.
    let sq = from_sequoia(handle);
    if let Ok(Lookup::Found(data)) = sq {
        return Ok(data);
    }
    let gpg = from_gnupg(handle);
    if let Ok(Lookup::Found(data)) = gpg {
        return Ok(data);
    }
    let (sq, gpg) = (sq?, gpg?);
    bail!(not_found(
        handle,
        !matches!(sq, Lookup::NotInstalled),
        !matches!(gpg, Lookup::NotInstalled),
    ))
}

fn not_found(handle: &str, has_sq: bool, has_gpg: bool) -> String {
    match (has_sq, has_gpg) {
        (true, true) => {
            format!("key {handle} not found in the Sequoia certificate store or the GnuPG keyring")
        }
        (true, false) => format!(
            "key {handle} not found in the Sequoia certificate store (gpg is not installed)"
        ),
        (false, true) => {
            format!("key {handle} not found in the GnuPG keyring (sq is not installed)")
        }
        (false, false) => format!("cannot look up key {handle}: neither sq nor gpg is installed"),
    }
}

enum Lookup {
    Found(Vec<u8>),
    NotFound,
    NotInstalled,
}

impl Lookup {
    fn exported(data: Vec<u8>) -> Self {
        if data.is_empty() {
            Lookup::NotFound
        } else {
            Lookup::Found(data)
        }
    }
}

fn from_sequoia(handle: &str) -> Result<Lookup> {
    let Some(output) = run("sq", &["cert", "export", "--cert", handle])? else {
        return Ok(Lookup::NotInstalled);
    };
    if output.status.success() {
        return Ok(Lookup::exported(output.stdout));
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("not found") {
        return Ok(Lookup::NotFound);
    }
    bail!("sq failed: {}", one_line(&stderr))
}

/// Exports only the public part, so a password is never needed.
fn from_gnupg(query: &str) -> Result<Lookup> {
    let args = ["--batch", "--quiet", "--export", "--", query];
    let Some(output) = run("gpg", &args)? else {
        return Ok(Lookup::NotInstalled);
    };
    if !output.status.success() {
        bail!(
            "gpg failed: {}",
            one_line(&String::from_utf8_lossy(&output.stderr))
        );
    }
    Ok(Lookup::exported(output.stdout))
}

/// `None` if the program is not installed.
fn run(program: &str, args: &[&str]) -> Result<Option<Output>> {
    match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => Ok(Some(output)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("failed to run {program}")),
    }
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_handles() {
        let id = Ok("861ACA2156F618D0".to_string());
        assert_eq!(parse_handle("861aca2156f618d0"), id);
        assert_eq!(parse_handle("0x861A CA21 56F6 18D0"), id);
        for bad in ["", "1234", "56F618D0", "olena@example.org"] {
            assert!(parse_handle(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn not_found_names_missing_tools() {
        assert!(!not_found("ID", true, true).contains("installed"));
        assert!(not_found("ID", true, false).ends_with("(gpg is not installed)"));
        assert!(not_found("ID", false, true).ends_with("(sq is not installed)"));
        assert!(not_found("ID", false, false).ends_with("neither sq nor gpg is installed"));
    }

    #[test]
    fn short_key_ids_are_not_queried() {
        for id in ["56F618D0", "0x56F618D0", "0X1234"] {
            assert!(looks_like_key_id(id), "{id}");
            assert!(read(Some(id)).is_err(), "{id}");
        }
        for query in ["Abba", "olena@example.org", "deadbeefcafe"] {
            assert!(!looks_like_key_id(query), "{query}");
        }
    }
}
