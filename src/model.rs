//! Turns a parsed key into data ready for display.
//!
//! Only self-signatures that passed cryptographic verification are trusted: dates,
//! capabilities and revocations from unverified signatures are ignored.

mod algorithm;
mod identity;
mod key;
mod notes;
mod secret;
mod signature;

use std::{borrow::Cow, collections::HashMap};

use pgp::{
    composed::{PublicOrSecret, SignedPublicKey},
    types::KeyDetails,
};

use self::{
    algorithm::preferences,
    identity::identities,
    key::{describe_primary, describe_subkey, self_signatures},
    notes::notes,
    secret::embedded,
};

pub const DAY: i64 = 86_400;
const EXPIRY_WARNING: i64 = 30 * DAY;

pub fn expires_soon(key: &Key, now: i64) -> bool {
    key.status == Status::Valid && key.expires.is_some_and(|e| e - now < EXPIRY_WARNING)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Valid,
    Expired,
    Revoked {
        reason: Option<String>,
    },
    /// No valid self-signature.
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cap {
    Certify,
    Sign,
    EncryptComms,
    EncryptStorage,
    Auth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Secret {
    Encrypted,
    Plain,
    /// The file holds no secret: it is on a smartcard or stored elsewhere.
    Stub,
    /// The data holds no secret, but one exists in a local keystore (GnuPG or Sequoia).
    Keyring,
}

#[derive(Debug)]
pub struct Key {
    pub fingerprint: String,
    pub key_id: String,
    pub algorithm: String,
    pub caps: Vec<Cap>,
    pub created: i64,
    pub expires: Option<i64>,
    pub status: Status,
    pub secret: Option<Secret>,
    /// Why the algorithm or key size is no longer considered safe.
    pub weak: Option<&'static str>,
}

#[derive(Debug)]
pub struct Identity {
    pub name: String,
    pub email: Option<String>,
    pub comment: Option<String>,
    pub is_photo: bool,
    pub primary: bool,
    pub status: Status,
    /// How many distinct foreign keys certified the identity (signatures not verified).
    pub certifications: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Danger,
    Warning,
}

#[derive(Debug)]
pub struct Note {
    pub level: Level,
    pub text: String,
}

#[derive(Debug)]
pub struct Report {
    pub is_secret: bool,
    pub version: u8,
    pub primary: Key,
    pub subkeys: Vec<Key>,
    pub identities: Vec<Identity>,
    /// Group name and algorithms in order of preference.
    pub preferences: Vec<(&'static str, Vec<String>)>,
    pub notes: Vec<Note>,
}

/// `keyring` — secrets from the local keystore, by fingerprint (uppercase);
/// they supplement only the keys whose secret is absent from the data itself.
pub fn analyze(key: &PublicOrSecret, now: i64, keyring: &HashMap<String, Secret>) -> Report {
    let public: Cow<SignedPublicKey> = match key {
        PublicOrSecret::Public(k) => Cow::Borrowed(k),
        PublicOrSecret::Secret(k) => Cow::Owned(k.to_public_key()),
    };
    let pk = &public.primary_key;
    let details = &public.details;
    let mut secrets = keyring.clone();
    secrets.extend(embedded(key));

    let (mut identities, user_sig) = identities(details, pk, now);
    let self_sigs = self_signatures(pk, &details.direct_signatures, user_sig, now);
    let revocations = &details.revocation_signatures;
    let primary = describe_primary(pk, &self_sigs, revocations, now, &secrets);
    let mut subkeys: Vec<Key> = public
        .public_subkeys
        .iter()
        .map(|sub| describe_subkey(sub, pk, now, &secrets))
        .collect();
    inherit_status(&primary.status, &mut subkeys, &mut identities);

    let notes = notes(
        &primary,
        &subkeys,
        &identities,
        &self_sigs,
        !revocations.is_empty(),
        now,
    );
    Report {
        is_secret: matches!(key, PublicOrSecret::Secret(_)),
        version: pk.version().into(),
        preferences: preferences(&self_sigs),
        primary,
        subkeys,
        identities,
        notes,
    }
}

/// An invalid primary key invalidates everything bound to it.
fn inherit_status(primary: &Status, subkeys: &mut [Key], identities: &mut [Identity]) {
    let inherited = match primary {
        Status::Valid => return,
        Status::Revoked { .. } => Status::Revoked { reason: None },
        other => other.clone(),
    };
    subkeys
        .iter_mut()
        .map(|k| &mut k.status)
        .chain(identities.iter_mut().map(|i| &mut i.status))
        .filter(|s| **s == Status::Valid)
        .for_each(|s| *s = inherited.clone());
}

/// A key's content is controlled by its author, so control characters (ANSI sequences,
/// text direction overrides) must not reach the terminal.
pub fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{061C}'
            | '\u{FEFF}' => '\u{FFFD}',
            c if c.is_control() => '\u{FFFD}',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{EXPIRED, MODERN, REVOKED, report, tampered};

    #[test]
    fn modern_key() {
        let r = report(MODERN);
        assert_eq!(r.primary.status, Status::Valid);
        assert_eq!(r.primary.algorithm, "EdDSALegacy (Ed25519Legacy)");
        assert_eq!(r.primary.caps, [Cap::Certify, Cap::Sign]);
        assert_eq!(r.subkeys[0].caps, [Cap::EncryptComms, Cap::EncryptStorage]);
        assert_eq!(r.subkeys[1].caps, [Cap::Auth]);
        let old = r.identities.iter().find(|i| i.name == "Old").unwrap();
        assert!(matches!(old.status, Status::Revoked { .. }));
        assert_eq!(r.identities.iter().filter(|i| i.primary).count(), 1);
    }

    #[test]
    fn expired_key() {
        let r = report(EXPIRED);
        assert_eq!(r.primary.status, Status::Expired);
        assert_eq!(r.primary.algorithm, "RSA 1024");
    }

    #[test]
    fn revoked_key() {
        assert!(matches!(
            report(REVOKED).primary.status,
            Status::Revoked { .. }
        ));
    }

    #[test]
    fn tampered_identity_is_not_trusted() {
        assert_eq!(report(&tampered()).primary.status, Status::Unverified);
    }

    #[test]
    fn strips_terminal_escapes() {
        assert_eq!(sanitize("a\x1b[31mb\u{202E}c"), "a\u{FFFD}[31mb\u{FFFD}c");
    }
}
