//! Facts stated by a single signature. Nothing here verifies it: callers must pass
//! only signatures they have already checked.

use pgp::{
    packet::{KeyFlags, RevocationCode, Signature, SubpacketData},
    types::ExpirationDuration,
};

use super::{Status, sanitize};

pub(super) fn created(sig: &Signature) -> i64 {
    sig.created().map_or(0, |t| i64::from(t.as_secs()))
}

pub(super) fn latest<'a>(sigs: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    sigs.max_by_key(|s| created(s))
}

/// False once the signature itself (not the key) has expired.
pub(super) fn is_live(sig: &Signature, now: i64) -> bool {
    match sig.signature_expiration_time() {
        Some(ExpirationDuration::Expiring { duration }) => {
            created(sig) + i64::from(duration.get()) > now
        }
        _ => true,
    }
}

/// Key lifetime in seconds from its creation: `None` if the signature says nothing
/// about it, `Some(None)` if the key is explicitly non-expiring.
pub(super) fn lifetime(sig: &Signature) -> Option<Option<i64>> {
    sig.key_expiration_time()
        .map(|d| d.as_secs().map(i64::from))
}

/// Unlike `Signature::key_flags`, distinguishes “no flags” from “flags empty”.
pub(super) fn flags(sig: &Signature) -> Option<KeyFlags> {
    sig.config()?
        .hashed_subpackets()
        .find_map(|p| match &p.data {
            SubpacketData::KeyFlags(f) => Some(f.clone()),
            _ => None,
        })
}

pub(super) fn revoked(sig: &Signature) -> Status {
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
