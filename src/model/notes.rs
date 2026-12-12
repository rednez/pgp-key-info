use std::iter;

use pgp::packet::Signature;

use super::{
    Cap, DAY, Identity, Key, Level, Note, Secret, Status, algorithm::is_deprecated_hash,
    expires_soon,
};

/// Runs after the primary key's status has been passed down to subkeys and User IDs.
pub(super) fn notes(
    primary: &Key,
    subkeys: &[Key],
    identities: &[Identity],
    self_sigs: &[&Signature],
    has_revocation: bool,
    now: i64,
) -> Vec<Note> {
    let mut out = Vec::new();
    out.extend(primary_status(primary, now));
    out.extend(unverified_revocation(primary, has_revocation));
    out.extend(future_creation(primary, now));
    out.extend(weak_keys(primary, subkeys));
    out.extend(deprecated_hash(self_sigs));
    out.extend(no_encryption(primary, subkeys));
    out.extend(unverified_identities(primary, identities));
    out.extend(unencrypted_secret(primary, subkeys));
    out
}

fn danger(text: impl Into<String>) -> Note {
    Note {
        level: Level::Danger,
        text: text.into(),
    }
}

fn warning(text: impl Into<String>) -> Note {
    Note {
        level: Level::Warning,
        text: text.into(),
    }
}

fn all_keys<'a>(primary: &'a Key, subkeys: &'a [Key]) -> impl Iterator<Item = &'a Key> {
    iter::once(primary).chain(subkeys)
}

fn valid_keys<'a>(primary: &'a Key, subkeys: &'a [Key]) -> impl Iterator<Item = &'a Key> {
    all_keys(primary, subkeys).filter(|k| k.status == Status::Valid)
}

fn primary_status(primary: &Key, now: i64) -> Option<Note> {
    match &primary.status {
        Status::Revoked {
            reason: Some(reason),
        } => Some(danger(format!(
            "This certificate has been revoked: {reason}."
        ))),
        Status::Revoked { reason: None } => {
            Some(danger("This certificate has been revoked. Do not use it."))
        }
        Status::Unverified => Some(danger(
            "No valid self-signature: the contents of this certificate cannot be trusted.",
        )),
        Status::Expired => Some(danger("The primary key has expired.")),
        Status::Valid => expires_soon(primary, now)
            .then(|| warning("The primary key expires in less than 30 days.")),
    }
}

fn unverified_revocation(primary: &Key, has_revocation: bool) -> Option<Note> {
    let revoked = matches!(primary.status, Status::Revoked { .. });
    (has_revocation && !revoked).then(|| {
        warning("A Key Revocation signature is present, but the primary key does not verify it.")
    })
}

fn future_creation(primary: &Key, now: i64) -> Option<Note> {
    (primary.created > now + DAY)
        .then(|| warning("The primary key creation time is in the future."))
}

fn weak_keys(primary: &Key, subkeys: &[Key]) -> Vec<Note> {
    valid_keys(primary, subkeys)
        .filter_map(|key| {
            let why = key.weak?;
            Some(warning(format!(
                "{} ({}): {why}.",
                key.algorithm, key.key_id
            )))
        })
        .collect()
}

fn deprecated_hash(self_sigs: &[&Signature]) -> Option<Note> {
    is_deprecated_hash(self_sigs.first()?.hash_alg()?)
        .then(|| warning("The self-signature uses a deprecated hash algorithm."))
}

fn no_encryption(primary: &Key, subkeys: &[Key]) -> Option<Note> {
    let can_encrypt = |k: &Key| {
        k.caps
            .iter()
            .any(|c| matches!(c, Cap::EncryptComms | Cap::EncryptStorage))
    };
    (primary.status == Status::Valid && !valid_keys(primary, subkeys).any(can_encrypt)).then(|| {
        warning(
            "No valid encryption-capable key: messages cannot be encrypted to this certificate.",
        )
    })
}

fn unverified_identities(primary: &Key, identities: &[Identity]) -> Option<Note> {
    (primary.status == Status::Valid && identities.iter().any(|i| i.status == Status::Unverified))
        .then(|| warning("Some User IDs or User Attributes have no valid self-signature."))
}

fn unencrypted_secret(primary: &Key, subkeys: &[Key]) -> Option<Note> {
    all_keys(primary, subkeys)
        .any(|k| k.secret == Some(Secret::Plain))
        .then(|| danger("Secret key material is not encrypted."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key {
        Key {
            fingerprint: String::new(),
            key_id: "ID".into(),
            algorithm: "RSA 1024".into(),
            caps: vec![Cap::Sign],
            created: 0,
            expires: None,
            status: Status::Valid,
            secret: None,
            weak: None,
        }
    }

    fn texts(primary: &Key, subkeys: &[Key], has_revocation: bool) -> Vec<String> {
        notes(primary, subkeys, &[], &[], has_revocation, 0)
            .into_iter()
            .map(|n| n.text)
            .collect()
    }

    #[test]
    fn independent_checks_accumulate_in_order() {
        let primary = Key {
            created: 2 * DAY,
            weak: Some("key size is too small"),
            secret: Some(Secret::Plain),
            ..key()
        };
        assert_eq!(
            texts(&primary, &[], true),
            [
                "A Key Revocation signature is present, but the primary key does not verify it.",
                "The primary key creation time is in the future.",
                "RSA 1024 (ID): key size is too small.",
                "No valid encryption-capable key: messages cannot be encrypted to this certificate.",
                "Secret key material is not encrypted.",
            ]
        );
    }

    #[test]
    fn only_valid_subkeys_can_encrypt() {
        let subkey = |status| Key {
            caps: vec![Cap::EncryptComms],
            status,
            ..key()
        };
        assert!(texts(&key(), &[subkey(Status::Valid)], false).is_empty());
        assert_eq!(texts(&key(), &[subkey(Status::Expired)], false).len(), 1);
    }
}
