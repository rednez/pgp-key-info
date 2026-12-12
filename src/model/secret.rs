use std::collections::HashMap;

use pgp::{
    composed::PublicOrSecret,
    types::{S2kParams, SecretParams, StringToKey},
};

use super::{Secret, key::fingerprint};

pub(super) fn embedded(key: &PublicOrSecret) -> HashMap<String, Secret> {
    let PublicOrSecret::Secret(key) = key else {
        return HashMap::new();
    };
    let primary = &key.primary_key;
    let mut secrets = HashMap::from([(
        fingerprint(primary.public_key()),
        secret_state(primary.secret_params()),
    )]);
    for sub in &key.secret_subkeys {
        secrets.insert(
            fingerprint(sub.key.public_key()),
            secret_state(sub.key.secret_params()),
        );
    }
    secrets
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
