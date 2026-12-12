use std::collections::HashMap;

use pgp::{
    composed::SignedPublicSubKey,
    crypto::public_key::PublicKeyAlgorithm,
    packet::{KeyFlags, PublicKey, Signature, SignatureType},
    types::{KeyDetails, KeyVersion},
};

use super::{
    Cap, DAY, Key, Secret, Status,
    algorithm::{algorithm, weakness},
    signature::{flags, is_live, latest, lifetime, revoked},
};

/// The valid self-signatures that state the properties of the primary key, in order
/// of precedence.
pub(super) fn self_signatures<'a>(
    pk: &PublicKey,
    direct: &'a [Signature],
    user_sig: Option<&'a Signature>,
    now: i64,
) -> Vec<&'a Signature> {
    let direct = latest(direct.iter().filter(|s| {
        s.typ() == Some(SignatureType::Key) && s.verify_key(pk).is_ok() && is_live(s, now)
    }));
    if pk.version() == KeyVersion::V6 {
        direct.into_iter().chain(user_sig).collect()
    } else {
        user_sig.into_iter().chain(direct).collect()
    }
}

pub(super) fn describe_primary(
    pk: &PublicKey,
    self_sigs: &[&Signature],
    revocations: &[Signature],
    now: i64,
    secrets: &HashMap<String, Secret>,
) -> Key {
    let mut key = describe(
        pk,
        self_sigs
            .iter()
            .find_map(|s| flags(s))
            .map_or_else(|| vec![Cap::Certify, Cap::Sign], |f| caps(&f)),
        // The first self-signature that states a lifetime decides, «never» included.
        self_sigs.iter().find_map(|s| lifetime(s)).flatten(),
        now,
        secrets,
    );
    let legacy = pk.version() < KeyVersion::V4;
    if self_sigs.is_empty() && !legacy {
        key.status = Status::Unverified;
    }
    if let Some(sig) = revocations.iter().find(|s| s.verify_key(pk).is_ok()) {
        key.status = revoked(sig);
    }
    key
}

pub(super) fn fingerprint(key: &impl KeyDetails) -> String {
    key.fingerprint().to_string().to_uppercase()
}

/// What the key says about itself; the status reflects only its expiration.
fn describe(
    key: &impl KeyDetails,
    caps: Vec<Cap>,
    lifetime: Option<i64>,
    now: i64,
    secrets: &HashMap<String, Secret>,
) -> Key {
    let created = i64::from(key.created_at().as_secs());
    let lifetime = match key.legacy_v3_expiration_days() {
        Some(days) if days > 0 => Some(i64::from(days) * DAY),
        _ => lifetime,
    };
    let expires = lifetime.map(|l| created + l);
    let fingerprint = fingerprint(key);
    Key {
        key_id: key.legacy_key_id().to_string().to_uppercase(),
        algorithm: algorithm(key),
        caps,
        created,
        expires,
        status: match expires {
            Some(e) if e <= now => Status::Expired,
            _ => Status::Valid,
        },
        secret: secrets.get(&fingerprint).copied(),
        weak: weakness(key),
        fingerprint,
    }
}

pub(super) fn describe_subkey(
    sub: &SignedPublicSubKey,
    pk: &PublicKey,
    now: i64,
    secrets: &HashMap<String, Secret>,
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
    let default_caps = default_subkey_caps(sub.key.algorithm());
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
        binding.and_then(flags).map_or(default_caps, |f| caps(&f)),
        binding.and_then(lifetime).flatten(),
        now,
        secrets,
    );
    if binding.is_none() {
        key.status = Status::Unverified;
    }
    if let Some(sig) = revocation {
        key.status = revoked(sig);
    }
    key
}

/// Capabilities of a subkey whose binding signature has no key flags.
fn default_subkey_caps(algorithm: PublicKeyAlgorithm) -> Vec<Cap> {
    match algorithm {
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
    }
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
