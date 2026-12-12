//! Turns a parsed key into data ready for display.
//!
//! Only self-signatures that passed cryptographic verification are trusted: dates,
//! capabilities and revocations from unverified signatures are ignored.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

use pgp::{
    composed::{PublicOrSecret, SignedPublicKey, SignedPublicSubKey},
    crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm, sym::SymmetricKeyAlgorithm},
    packet::{
        KeyFlags, PublicKey, RevocationCode, Signature, SignatureType, SubpacketData, UserAttribute,
    },
    ser::Serialize,
    types::{
        CompressionAlgorithm, ExpirationDuration, KeyDetails, KeyVersion, PublicParams, S2kParams,
        SecretParams, StringToKey, Tag,
    },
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
    let mut secrets = HashMap::new();
    let public: Cow<SignedPublicKey> = match key {
        PublicOrSecret::Public(k) => Cow::Borrowed(k),
        PublicOrSecret::Secret(k) => {
            let primary = k.primary_key.public_key().fingerprint().to_string();
            secrets.insert(
                primary.to_uppercase(),
                secret_state(k.primary_key.secret_params()),
            );
            for sub in &k.secret_subkeys {
                let fp = sub.key.public_key().fingerprint().to_string();
                secrets.insert(fp.to_uppercase(), secret_state(sub.key.secret_params()));
            }
            Cow::Owned(k.to_public_key())
        }
    };
    let pk = &public.primary_key;
    let details = &public.details;
    // `fp` is upper case, like the keys of both maps.
    let secret_of = |fp: &str| secrets.get(fp).or_else(|| keyring.get(fp)).copied();

    let mut identities = Vec::new();
    let mut user_sigs = Vec::new();
    for user in &details.users {
        let check = check_identity(&user.signatures, pk, Tag::UserId, &user.id, now);
        let text = sanitize(&String::from_utf8_lossy(user.id.id()));
        let (name, comment, email) = split_user_id(&text);
        identities.push(Identity {
            name,
            email,
            comment,
            is_photo: false,
            primary: false,
            status: check.status,
            certifications: check.certifications,
        });
        user_sigs.push(check.binding);
    }
    for attr in &details.user_attributes {
        let check = check_identity(&attr.signatures, pk, Tag::UserAttribute, &attr.attr, now);
        let name = match &attr.attr {
            UserAttribute::Image { data, .. } => {
                format!("User Attribute: image ({} KiB)", data.len().div_ceil(1024))
            }
            UserAttribute::Unknown { .. } => "User Attribute: unknown type".to_string(),
        };
        identities.push(Identity {
            name,
            email: None,
            comment: None,
            is_photo: true,
            primary: false,
            status: check.status,
            certifications: check.certifications,
        });
    }

    // Primary identity: valid, preferably marked primary, the most recent.
    let primary_user = user_sigs
        .iter()
        .enumerate()
        .filter_map(|(i, sig)| sig.map(|s| (i, s)))
        .filter(|(i, _)| identities[*i].status == Status::Valid)
        .max_by_key(|(i, s)| (s.is_primary(), created(s), std::cmp::Reverse(*i)));
    if let Some((i, _)) = primary_user {
        identities[i].primary = true;
        let chosen = identities.remove(i);
        identities.insert(0, chosen);
    }

    let direct = latest(details.direct_signatures.iter().filter(|s| {
        s.typ() == Some(SignatureType::Key) && s.verify_key(pk).is_ok() && is_live(s, now)
    }));
    // If every identity is revoked, take properties from any self-signature.
    let user_sig = primary_user
        .map(|(_, s)| s)
        .or_else(|| latest(user_sigs.iter().flatten().copied()));
    let self_sigs: Vec<&Signature> = if pk.version() == KeyVersion::V6 {
        direct.into_iter().chain(user_sig).collect()
    } else {
        user_sig.into_iter().chain(direct).collect()
    };

    let mut primary = describe(
        pk,
        self_sigs.iter().copied().find_map(flags),
        vec![Cap::Certify, Cap::Sign],
        // The first self-signature that states a lifetime decides, «never» included.
        self_sigs.iter().find_map(|s| lifetime(s)).flatten(),
        now,
        &secret_of,
    );
    let legacy = pk.version() < KeyVersion::V4;
    if self_sigs.is_empty() && !legacy {
        primary.status = Status::Unverified;
    }
    if let Some(sig) = details
        .revocation_signatures
        .iter()
        .find(|s| s.verify_key(pk).is_ok())
    {
        primary.status = revoked(sig);
    }

    let mut subkeys: Vec<Key> = public
        .public_subkeys
        .iter()
        .map(|sub| describe_subkey(sub, pk, now, &secret_of))
        .collect();

    // An invalid primary key invalidates everything bound to it.
    if primary.status != Status::Valid {
        let inherited = match &primary.status {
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
    let has_revocation = !details.revocation_signatures.is_empty();
    let notes = notes(
        &primary,
        &subkeys,
        &identities,
        &self_sigs,
        has_revocation,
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

fn created(sig: &Signature) -> i64 {
    sig.created().map_or(0, |t| i64::from(t.as_secs()))
}

fn latest<'a>(sigs: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    sigs.max_by_key(|s| created(s))
}

/// False once the signature itself (not the key) has expired.
fn is_live(sig: &Signature, now: i64) -> bool {
    match sig.signature_expiration_time() {
        Some(ExpirationDuration::Expiring { duration }) => {
            created(sig) + i64::from(duration.get()) > now
        }
        _ => true,
    }
}

/// Key lifetime in seconds from its creation: `None` if the signature says nothing
/// about it, `Some(None)` if the key is explicitly non-expiring.
fn lifetime(sig: &Signature) -> Option<Option<i64>> {
    sig.key_expiration_time()
        .map(|d| d.as_secs().map(i64::from))
}

/// Unlike `Signature::key_flags`, distinguishes “no flags” from “flags empty”.
fn flags(sig: &Signature) -> Option<KeyFlags> {
    sig.config()?
        .hashed_subpackets()
        .find_map(|p| match &p.data {
            SubpacketData::KeyFlags(f) => Some(f.clone()),
            _ => None,
        })
}

fn revoked(sig: &Signature) -> Status {
    let code = sig.revocation_reason_code().and_then(|c| match c {
        RevocationCode::KeySuperseded => Some("key is superseded"),
        RevocationCode::KeyCompromised => Some("key material has been compromised"),
        RevocationCode::KeyRetired => Some("key is retired and no longer used"),
        RevocationCode::CertUserIdInvalid => Some("User ID information is no longer valid"),
        _ => None,
    });
    let comment = sig
        .revocation_reason_string()
        .map(|s| sanitize(String::from_utf8_lossy(s).trim()))
        .filter(|s| !s.is_empty());
    let reason = match (code, comment) {
        (Some(code), Some(comment)) => Some(format!("{code}: {comment}")),
        (Some(code), None) => Some(code.to_string()),
        (None, comment) => comment,
    };
    Status::Revoked { reason }
}

struct IdentityCheck<'a> {
    binding: Option<&'a Signature>,
    status: Status,
    certifications: usize,
}

fn check_identity<'a>(
    sigs: &'a [Signature],
    pk: &PublicKey,
    tag: Tag,
    id: &impl Serialize,
    now: i64,
) -> IdentityCheck<'a> {
    let is_revocation = |s: &Signature| s.typ() == Some(SignatureType::CertRevocation);
    let valid: Vec<&Signature> = sigs
        .iter()
        .filter(|s| s.verify_certification(pk, tag, id).is_ok())
        .collect();
    let binding = latest(
        valid
            .iter()
            .copied()
            .filter(|s| !is_revocation(s) && is_live(s, now)),
    );
    let revocation = latest(valid.iter().copied().filter(|s| is_revocation(s)));

    // A newer self-signature cancels an earlier identity revocation.
    let status = match (binding, revocation) {
        (Some(b), Some(r)) if created(b) > created(r) => Status::Valid,
        (_, Some(r)) => revoked(r),
        (Some(_), None) => Status::Valid,
        (None, None) => Status::Unverified,
    };

    let (own_id, own_fp) = (pk.legacy_key_id(), pk.fingerprint());
    let issuers: HashSet<String> = sigs
        .iter()
        .filter(|s| s.is_certification())
        .filter_map(|s| {
            let fp = s.issuer_fingerprint().first().copied().cloned();
            let id = s.issuer_key_id().first().copied().copied();
            match (fp, id) {
                (Some(fp), _) if fp == own_fp => None,
                (_, Some(id)) if id == own_id => None,
                (_, Some(id)) => Some(id.to_string()),
                (Some(fp), None) => Some(fp.to_string()),
                (None, None) => None,
            }
        })
        .collect();

    IdentityCheck {
        binding,
        status,
        certifications: issuers.len(),
    }
}

fn describe(
    key: &impl KeyDetails,
    flags: Option<KeyFlags>,
    default_caps: Vec<Cap>,
    lifetime: Option<i64>,
    now: i64,
    secret_of: &impl Fn(&str) -> Option<Secret>,
) -> Key {
    let created = i64::from(key.created_at().as_secs());
    let lifetime = match key.legacy_v3_expiration_days() {
        Some(days) if days > 0 => Some(i64::from(days) * DAY),
        _ => lifetime,
    };
    let expires = lifetime.map(|l| created + l);
    let fingerprint = key.fingerprint().to_string().to_uppercase();
    Key {
        key_id: key.legacy_key_id().to_string().to_uppercase(),
        algorithm: algorithm(key),
        caps: flags.map_or(default_caps, |f| caps(&f)),
        created,
        expires,
        status: match expires {
            Some(e) if e <= now => Status::Expired,
            _ => Status::Valid,
        },
        secret: secret_of(&fingerprint),
        weak: weakness(key),
        fingerprint,
    }
}

fn describe_subkey(
    sub: &SignedPublicSubKey,
    pk: &PublicKey,
    now: i64,
    secret_of: &impl Fn(&str) -> Option<Secret>,
) -> Key {
    let is = |s: &Signature, typ| s.typ() == Some(typ);
    let valid: Vec<&Signature> = sub
        .signatures
        .iter()
        .filter(|s| {
            (is(s, SignatureType::SubkeyBinding) || is(s, SignatureType::SubkeyRevocation))
                && s.verify_subkey_binding(pk, &sub.key).is_ok()
        })
        .collect();
    let default_caps = match sub.key.algorithm() {
        PublicKeyAlgorithm::RSA => vec![Cap::Sign, Cap::EncryptComms, Cap::EncryptStorage],
        PublicKeyAlgorithm::RSASign
        | PublicKeyAlgorithm::DSA
        | PublicKeyAlgorithm::ECDSA
        | PublicKeyAlgorithm::EdDSALegacy
        | PublicKeyAlgorithm::Ed25519
        | PublicKeyAlgorithm::Ed448
        | PublicKeyAlgorithm::MlDsa65Ed25519
        | PublicKeyAlgorithm::MlDsa87Ed448 => vec![Cap::Sign],
        _ => vec![Cap::EncryptComms, Cap::EncryptStorage],
    };
    // Without flags a key gets the default capabilities, so check against those.
    let signs = |s: &Signature| flags(s).map_or(default_caps.contains(&Cap::Sign), |f| f.sign());
    let binding = latest(valid.iter().copied().filter(|s| {
        is(s, SignatureType::SubkeyBinding)
            && is_live(s, now)
            && (!signs(s) || has_backsig(s, sub, pk))
    }));
    let revocation = valid
        .iter()
        .copied()
        .find(|s| is(s, SignatureType::SubkeyRevocation));

    let mut key = describe(
        &sub.key,
        binding.and_then(flags),
        default_caps,
        binding.and_then(lifetime).flatten(),
        now,
        secret_of,
    );
    if binding.is_none() {
        key.status = Status::Unverified;
    }
    if let Some(sig) = revocation {
        key.status = revoked(sig);
    }
    key
}

/// A signing key must itself prove it belongs to the primary key.
fn has_backsig(sig: &Signature, sub: &SignedPublicSubKey, pk: &PublicKey) -> bool {
    sig.embedded_signature()
        .is_some_and(|b| b.verify_primary_key_binding(&sub.key, pk).is_ok())
}

fn caps(f: &KeyFlags) -> Vec<Cap> {
    [
        (f.certify(), Cap::Certify),
        (f.sign(), Cap::Sign),
        (f.encrypt_comms(), Cap::EncryptComms),
        (f.encrypt_storage(), Cap::EncryptStorage),
        (f.authentication(), Cap::Auth),
    ]
    .into_iter()
    .filter_map(|(on, cap)| on.then_some(cap))
    .collect()
}

fn secret_state(params: &SecretParams) -> Secret {
    match params {
        SecretParams::Plain(_) => Secret::Plain,
        SecretParams::Encrypted(e) => match e.string_to_key_params() {
            // GnuPG extensions “gnu-dummy” and “divert-to-card”.
            S2kParams::Cfb {
                s2k: StringToKey::Private { typ: 101, .. },
                ..
            }
            | S2kParams::MalleableCfb {
                s2k: StringToKey::Private { typ: 101, .. },
                ..
            } => Secret::Stub,
            _ => Secret::Encrypted,
        },
    }
}

fn algorithm(key: &impl KeyDetails) -> String {
    match key.public_params() {
        PublicParams::RSA(_) => format!("RSA {}", bits(key)),
        PublicParams::DSA(_) => format!("DSA {}", bits(key)),
        PublicParams::Elgamal(_) => format!("Elgamal {}", bits(key)),
        PublicParams::ECDSA(p) => format!("ECDSA ({})", p.curve().name()),
        PublicParams::ECDH(p) => format!("ECDH ({})", p.curve().name()),
        PublicParams::EdDSALegacy(p) => format!("EdDSALegacy ({})", p.curve().name()),
        _ => match key.algorithm() {
            PublicKeyAlgorithm::MlKem768X25519 => "ML-KEM-768 + X25519".to_string(),
            PublicKeyAlgorithm::MlKem1024X448 => "ML-KEM-1024 + X448".to_string(),
            PublicKeyAlgorithm::MlDsa65Ed25519 => "ML-DSA-65 + Ed25519".to_string(),
            PublicKeyAlgorithm::MlDsa87Ed448 => "ML-DSA-87 + Ed448".to_string(),
            other => format!("{other:?}"),
        },
    }
}

/// Length of the first MPI (RSA modulus or prime p): the MPI prefix is the bit count.
fn bits(key: &impl KeyDetails) -> u16 {
    let mut buf = Vec::new();
    match key.public_params().to_writer(&mut buf) {
        Ok(()) if buf.len() >= 2 => u16::from_be_bytes([buf[0], buf[1]]),
        _ => 0,
    }
}

fn preferences(sigs: &[&Signature]) -> Vec<(&'static str, Vec<String>)> {
    fn pick<T>(
        sigs: &[&Signature],
        get: impl Fn(&Signature) -> &[T],
        name: impl Fn(&T) -> String,
    ) -> Vec<String> {
        sigs.iter()
            .map(|s| get(s))
            .find(|list| !list.is_empty())
            .map(|list| list.iter().map(name).collect())
            .unwrap_or_default()
    }
    let aead = |(sym, mode): &(SymmetricKeyAlgorithm, _)| {
        format!("{}-{}", symmetric(sym), format!("{mode:?}").to_uppercase())
    };
    [
        (
            "Symmetric",
            pick(sigs, Signature::preferred_symmetric_algs, symmetric),
        ),
        ("AEAD", pick(sigs, Signature::preferred_aead_algs, aead)),
        ("Hash", pick(sigs, Signature::preferred_hash_algs, hash)),
        (
            "Compression",
            pick(sigs, Signature::preferred_compression_algs, |c| match c {
                CompressionAlgorithm::Uncompressed => "Uncompressed".to_string(),
                c => format!("{c:?}"),
            }),
        ),
    ]
    .into_iter()
    .filter(|(_, list)| !list.is_empty())
    .collect()
}

/// Names from RFC 9580, section 9.5.
fn hash(alg: &HashAlgorithm) -> String {
    match alg {
        HashAlgorithm::Sha1 => "SHA-1".to_string(),
        HashAlgorithm::Ripemd160 => "RIPEMD-160".to_string(),
        HashAlgorithm::Sha224 => "SHA2-224".to_string(),
        HashAlgorithm::Sha256 => "SHA2-256".to_string(),
        HashAlgorithm::Sha384 => "SHA2-384".to_string(),
        HashAlgorithm::Sha512 => "SHA2-512".to_string(),
        other => other.to_string(),
    }
}

fn symmetric(alg: &SymmetricKeyAlgorithm) -> String {
    match alg {
        SymmetricKeyAlgorithm::AES128 => "AES-128".to_string(),
        SymmetricKeyAlgorithm::AES192 => "AES-192".to_string(),
        SymmetricKeyAlgorithm::AES256 => "AES-256".to_string(),
        SymmetricKeyAlgorithm::Camellia128 => "Camellia-128".to_string(),
        SymmetricKeyAlgorithm::Camellia192 => "Camellia-192".to_string(),
        SymmetricKeyAlgorithm::Camellia256 => "Camellia-256".to_string(),
        other => format!("{other:?}"),
    }
}

/// Runs after the primary key's status has been passed down to subkeys and User IDs.
fn notes(
    primary: &Key,
    subkeys: &[Key],
    identities: &[Identity],
    self_sigs: &[&Signature],
    has_revocation: bool,
    now: i64,
) -> Vec<Note> {
    let mut out = Vec::new();
    let mut add = |level, text: String| out.push(Note { level, text });

    match &primary.status {
        Status::Revoked {
            reason: Some(reason),
        } => {
            add(
                Level::Danger,
                format!("This certificate has been revoked: {reason}."),
            );
        }
        Status::Revoked { reason: None } => {
            add(
                Level::Danger,
                "This certificate has been revoked. Do not use it.".into(),
            );
        }
        Status::Unverified => add(
            Level::Danger,
            "No valid self-signature: the contents of this certificate cannot be trusted.".into(),
        ),
        Status::Expired => add(Level::Danger, "The primary key has expired.".into()),
        Status::Valid => {
            if expires_soon(primary, now) {
                add(
                    Level::Warning,
                    "The primary key expires in less than 30 days.".into(),
                );
            }
        }
    }

    if !matches!(primary.status, Status::Revoked { .. }) && has_revocation {
        add(
            Level::Warning,
            "A Key Revocation signature is present, but the primary key does not verify it.".into(),
        );
    }
    if primary.created > now + DAY {
        add(
            Level::Warning,
            "The primary key creation time is in the future.".into(),
        );
    }

    let live = || {
        std::iter::once(primary)
            .chain(subkeys)
            .filter(|k| k.status == Status::Valid)
    };
    for key in live() {
        if let Some(why) = key.weak {
            add(
                Level::Warning,
                format!("{} ({}): {why}.", key.algorithm, key.key_id),
            );
        }
    }
    if self_sigs.first().is_some_and(|s| {
        matches!(
            s.hash_alg(),
            Some(HashAlgorithm::Sha1 | HashAlgorithm::Md5 | HashAlgorithm::Ripemd160)
        )
    }) {
        add(
            Level::Warning,
            "The self-signature uses a deprecated hash algorithm.".into(),
        );
    }
    if primary.status == Status::Valid {
        if !live().any(|k| {
            k.caps
                .iter()
                .any(|c| matches!(c, Cap::EncryptComms | Cap::EncryptStorage))
        }) {
            add(
                Level::Warning,
                "No valid encryption-capable key: messages cannot be encrypted to this certificate.".into(),
            );
        }
        if identities.iter().any(|i| i.status == Status::Unverified) {
            add(
                Level::Warning,
                "Some User IDs or User Attributes have no valid self-signature.".into(),
            );
        }
    }
    if std::iter::once(primary)
        .chain(subkeys)
        .any(|k| k.secret == Some(Secret::Plain))
    {
        add(
            Level::Danger,
            "Secret key material is not encrypted.".into(),
        );
    }
    out
}

fn weakness(key: &impl KeyDetails) -> Option<&'static str> {
    match key.public_params() {
        PublicParams::RSA(_) if bits(key) < 2048 => Some("key size is too small"),
        PublicParams::DSA(_) | PublicParams::Elgamal(_) => Some("deprecated algorithm"),
        _ => None,
    }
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

/// `Name (comment) <email>` → components.
fn split_user_id(id: &str) -> (String, Option<String>, Option<String>) {
    let id = id.trim();
    let (rest, email) = match id.strip_suffix('>').and_then(|s| s.rsplit_once('<')) {
        Some((rest, email)) if !email.is_empty() => (rest.trim(), Some(email.to_string())),
        _ => (id, None),
    };
    let (name, comment) = match rest.strip_suffix(')').and_then(|s| s.rsplit_once('(')) {
        Some((name, comment)) if !name.trim().is_empty() => {
            (name.trim(), Some(comment.to_string()))
        }
        _ => (rest, None),
    };
    match (name.is_empty(), email) {
        (true, Some(email)) => (email, comment, None),
        (true, None) => ("(empty User ID)".into(), comment, None),
        (false, email) => (name.to_string(), comment, email),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_user_ids() {
        let s = |t: &str| Some(t.to_string());
        assert_eq!(
            split_user_id("Олена (робота) <o@x.org>"),
            ("Олена".into(), s("робота"), s("o@x.org"))
        );
        assert_eq!(split_user_id("<o@x.org>"), ("o@x.org".into(), None, None));
        assert_eq!(split_user_id("o@x.org"), ("o@x.org".into(), None, None));
    }

    #[test]
    fn strips_terminal_escapes() {
        assert_eq!(sanitize("a\x1b[31mb\u{202E}c"), "a\u{FFFD}[31mb\u{FFFD}c");
    }
}
