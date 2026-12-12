use std::{cmp::Reverse, collections::HashSet};

use pgp::{
    composed::SignedKeyDetails,
    packet::{PublicKey, Signature, SignatureType, UserAttribute},
    ser::Serialize,
    types::{KeyDetails, SignedUser, SignedUserAttribute, Tag},
};

use super::{
    Identity, Status, sanitize,
    signature::{created, is_live, latest, revoked},
};

/// All identities, the primary one first, and the User ID self-signature that
/// states the properties of the key.
pub(super) fn identities<'a>(
    details: &'a SignedKeyDetails,
    pk: &PublicKey,
    now: i64,
) -> (Vec<Identity>, Option<&'a Signature>) {
    let (mut identities, bindings): (Vec<_>, Vec<_>) = details
        .users
        .iter()
        .map(|user| user_id(user, pk, now))
        .unzip();

    // Primary identity: valid, preferably marked primary, the most recent.
    let primary = bindings
        .iter()
        .enumerate()
        .filter_map(|(i, sig)| sig.map(|s| (i, s)))
        .filter(|(i, _)| identities[*i].status == Status::Valid)
        .max_by_key(|(i, s)| (s.is_primary(), created(s), Reverse(*i)));
    if let Some((i, _)) = primary {
        identities[i].primary = true;
        identities[..=i].rotate_right(1);
    }

    identities.extend(
        details
            .user_attributes
            .iter()
            .map(|attr| user_attribute(attr, pk, now)),
    );
    // If every identity is revoked, take properties from any self-signature.
    let self_sig = primary
        .map(|(_, s)| s)
        .or_else(|| latest(bindings.into_iter().flatten()));
    (identities, self_sig)
}

fn user_id<'a>(
    user: &'a SignedUser,
    pk: &PublicKey,
    now: i64,
) -> (Identity, Option<&'a Signature>) {
    let (status, binding) = check_binding(&user.signatures, pk, Tag::UserId, &user.id, now);
    let text = sanitize(&String::from_utf8_lossy(user.id.id()));
    let (name, comment, email) = split_user_id(&text);
    let identity = Identity {
        name,
        email,
        comment,
        is_photo: false,
        primary: false,
        status,
        certifications: count_certifiers(&user.signatures, pk),
    };
    (identity, binding)
}

fn user_attribute(attr: &SignedUserAttribute, pk: &PublicKey, now: i64) -> Identity {
    let (status, _) = check_binding(&attr.signatures, pk, Tag::UserAttribute, &attr.attr, now);
    let name = match &attr.attr {
        UserAttribute::Image { data, .. } => {
            format!("User Attribute: image ({} KiB)", data.len().div_ceil(1024))
        }
        UserAttribute::Unknown { .. } => "User Attribute: unknown type".to_string(),
    };
    Identity {
        name,
        email: None,
        comment: None,
        is_photo: true,
        primary: false,
        status,
        certifications: count_certifiers(&attr.signatures, pk),
    }
}

/// The status of an identity and the latest valid self-signature that binds it.
fn check_binding<'a>(
    sigs: &'a [Signature],
    pk: &PublicKey,
    tag: Tag,
    id: &impl Serialize,
    now: i64,
) -> (Status, Option<&'a Signature>) {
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
    (status, binding)
}

fn count_certifiers(sigs: &[Signature], pk: &PublicKey) -> usize {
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
    issuers.len()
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
}
