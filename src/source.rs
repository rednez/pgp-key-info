//! Where the key comes from: a file, stdin, the Sequoia certificate store or the GnuPG keyring.

use std::{
    collections::HashMap,
    fs,
    io::{self, IsTerminal, Read},
    path::Path,
    process::{Command, Output, Stdio},
};

use anyhow::{Context, Result, bail};
use pgp::composed::PublicOrSecret;

use crate::model::Secret;

/// Reads the raw key data; without a target, or with `-`, it comes from stdin.
pub fn read(target: Option<&str>) -> Result<Vec<u8>> {
    match target {
        None if io::stdin().is_terminal() => {
            bail!("no input given; try `pgpinfo --help`")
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
            Err(_) => from_gnupg(query)?.with_context(|| {
                format!("'{query}': no such file or certificate in the GnuPG keyring")
            }),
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
    if let Ok(Some(data)) = sq {
        return Ok(data);
    }
    let gpg = from_gnupg(handle);
    if let Ok(Some(data)) = gpg {
        return Ok(data);
    }
    sq?;
    gpg?;
    bail!("certificate {handle} not found in the Sequoia certificate store or the GnuPG keyring")
}

fn from_sequoia(handle: &str) -> Result<Option<Vec<u8>>> {
    let Some(output) = run("sq", &["cert", "export", "--cert", handle])? else {
        return Ok(None);
    };
    if output.status.success() {
        return Ok(Some(output.stdout).filter(|d| !d.is_empty()));
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("not found") {
        return Ok(None);
    }
    bail!("sq failed: {}", one_line(&stderr))
}

/// Exports only the public part, so a password is never needed.
fn from_gnupg(query: &str) -> Result<Option<Vec<u8>>> {
    let args = ["--batch", "--quiet", "--export", "--", query];
    let Some(output) = run("gpg", &args)? else {
        return Ok(None);
    };
    if !output.status.success() {
        bail!(
            "gpg failed: {}",
            one_line(&String::from_utf8_lossy(&output.stderr))
        );
    }
    Ok(Some(output.stdout).filter(|d| !d.is_empty()))
}

/// Fingerprints of keys whose secret is in the local GnuPG and Sequoia keystores.
///
/// We read only metadata listings (`gpg --list-secret-keys`, `sq key list`):
/// no secret material is exported, no password is needed, and the key data
/// never reaches those commands. A failure or a missing program is not an error:
/// we simply know nothing about that keystore.
pub fn keyring_secrets() -> HashMap<String, Secret> {
    let mut found = HashMap::new();
    if let Ok(Some(out)) = run(
        "gpg",
        &["--batch", "--quiet", "--with-colons", "--list-secret-keys"],
    ) && out.status.success()
    {
        found.extend(parse_gpg_secrets(&String::from_utf8_lossy(&out.stdout)));
    }
    if let Ok(Some(out)) = run("sq", &["key", "list"])
        && out.status.success()
    {
        for fp in parse_sq_secrets(&String::from_utf8_lossy(&out.stdout)) {
            found.insert(fp, Secret::Keyring);
        }
    }
    found
}

/// `sec`/`ssb` lines mark a key; the `fpr` line that follows gives the fingerprint.
/// Fifteenth field: `#` is a stub, a serial number means a key on a smartcard.
fn parse_gpg_secrets(colons: &str) -> Vec<(String, Secret)> {
    let (mut result, mut pending) = (Vec::new(), None);
    for line in colons.lines() {
        let f: Vec<&str> = line.split(':').collect();
        match f[0] {
            "sec" | "ssb" => {
                pending = Some(match f.get(14).copied().unwrap_or("") {
                    "" | "+" => Secret::Keyring,
                    _ => Secret::Stub,
                });
            }
            "fpr" => {
                if let (Some(state), Some(fp)) = (pending.take(), f.get(9)) {
                    result.push((fp.to_uppercase(), state));
                }
            }
            _ => {}
        }
    }
    result
}

/// The output of `sq key list` is meant for humans, not machines. We take fingerprints from
/// lines of the form `- <HEX>` and keep those with an “…: available” entry beneath them.
fn parse_sq_secrets(text: &str) -> Vec<String> {
    let (mut result, mut current): (Vec<String>, Option<String>) = (Vec::new(), None);
    for line in text.lines() {
        let item = line.trim().strip_prefix("- ").unwrap_or("");
        if matches!(item.len(), 40 | 64) && item.chars().all(|c| c.is_ascii_hexdigit()) {
            current = Some(item.to_uppercase());
        } else if line.contains(": available")
            && let Some(fp) = &current
        {
            result.push(fp.clone());
        }
    }
    result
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

/// Parses all keys in the input (binary or ASCII armor).
/// The second element holds errors for keys that could not be read.
pub fn parse(data: &[u8]) -> Result<(Vec<PublicOrSecret>, Vec<String>)> {
    let mut keys = Vec::new();
    let mut errors = Vec::new();

    for block in blocks(data) {
        match PublicOrSecret::from_reader_many(block) {
            Ok((parsed, _headers)) => {
                for key in parsed {
                    match key {
                        Ok(key) => keys.push(key),
                        Err(e) => errors.push(e.to_string()),
                    }
                }
            }
            Err(e) => errors.push(e.to_string()),
        }
    }

    if keys.is_empty() {
        match errors.first() {
            Some(e) => bail!("not an OpenPGP certificate ({e})"),
            None => bail!("no OpenPGP certificates found in the input"),
        }
    }
    Ok((keys, errors))
}

/// Splits text into armor blocks: rPGP reads only the first one.
fn blocks(data: &[u8]) -> Vec<&[u8]> {
    const MARKER: &[u8] = b"-----BEGIN PGP ";

    // A binary OpenPGP packet always starts with the high bit set; so does a UTF-8 BOM.
    if data
        .first()
        .is_none_or(|b| b & 0x80 != 0 && !data.starts_with(b"\xEF\xBB\xBF"))
    {
        return if data.is_empty() { vec![] } else { vec![data] };
    }
    let starts: Vec<usize> = data
        .windows(MARKER.len())
        .enumerate()
        .filter(|(i, w)| *w == MARKER && (*i == 0 || data[i - 1] != b' '))
        .map(|(i, _)| i)
        .collect();
    if starts.is_empty() {
        return vec![data];
    }
    let ends = starts.iter().skip(1).copied().chain([data.len()]);
    starts.iter().zip(ends).map(|(&s, e)| &data[s..e]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpg_secret_listing() {
        let fpr = |c: char| c.to_string().repeat(40);
        let text = format!(
            "sec:u:255:22:AAAA:1:::u:::scSC:::+::ed25519:::0:\nfpr:::::::::{}:\n\
             uid:u::::1::X::G <g@example.org>::::::::::0:\n\
             ssb:u:255:18:BBBB:1::::::e:::#::cv25519::\nfpr:::::::::{}:\n\
             ssb:u:255:18:CCCC:1::::::e:::D2760001240100000006000000010000::cv25519::\nfpr:::::::::{}:\n",
            fpr('a'),
            fpr('b'),
            fpr('c')
        );
        assert_eq!(
            parse_gpg_secrets(&text),
            [
                (fpr('A'), Secret::Keyring),
                (fpr('B'), Secret::Stub),
                (fpr('C'), Secret::Stub),
            ]
        );
    }

    #[test]
    fn sq_secret_listing() {
        let (a, b) = ("A".repeat(40), "B".repeat(40));
        let text = format!(
            " - {a}\n   - user IDs:\n   - @softkeys/{a}: available, unlocked\n\n\
             - {b}\n   - created 2026-12-10\n"
        );
        assert_eq!(parse_sq_secrets(&text), [a]);
    }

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
