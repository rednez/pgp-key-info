use std::collections::HashMap;

use super::run;
use crate::model::Secret;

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
}
