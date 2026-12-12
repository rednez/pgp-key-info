use pgp::{
    crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm, sym::SymmetricKeyAlgorithm},
    packet::Signature,
    ser::Serialize,
    types::{CompressionAlgorithm, KeyDetails, PublicParams},
};

pub(super) fn algorithm(key: &impl KeyDetails) -> String {
    match key.public_params() {
        PublicParams::RSA(_) => format!("RSA {}", bits(key)),
        PublicParams::DSA(_) => format!("DSA {}", bits(key)),
        PublicParams::Elgamal(_) => format!("Elgamal {}", bits(key)),
        PublicParams::ECDSA(p) => format!("ECDSA ({})", p.curve().name()),
        PublicParams::ECDH(p) => format!("ECDH ({})", plain_curve(p.curve().name())),
        PublicParams::EdDSALegacy(p) => format!("EdDSA ({})", plain_curve(p.curve().name())),
        _ => match key.algorithm() {
            PublicKeyAlgorithm::MlKem768X25519 => "ML-KEM-768 + X25519".to_string(),
            PublicKeyAlgorithm::MlKem1024X448 => "ML-KEM-1024 + X448".to_string(),
            PublicKeyAlgorithm::MlDsa65Ed25519 => "ML-DSA-65 + Ed25519".to_string(),
            PublicKeyAlgorithm::MlDsa87Ed448 => "ML-DSA-87 + Ed448".to_string(),
            other => format!("{other:?}"),
        },
    }
}

/// RFC 9580 appends “Legacy” to the curves of v4 keys; GnuPG does not use that name.
fn plain_curve(name: &str) -> &str {
    name.strip_suffix("Legacy").unwrap_or(name)
}

/// Length of the first MPI (RSA modulus or prime p): the MPI prefix is the bit count.
fn bits(key: &impl KeyDetails) -> u16 {
    let mut buf = Vec::new();
    match key.public_params().to_writer(&mut buf) {
        Ok(()) if buf.len() >= 2 => u16::from_be_bytes([buf[0], buf[1]]),
        _ => 0,
    }
}

pub(super) fn weakness(key: &impl KeyDetails) -> Option<&'static str> {
    match key.public_params() {
        PublicParams::RSA(_) if bits(key) < 2048 => Some("key size is too small"),
        PublicParams::DSA(_) | PublicParams::Elgamal(_) => Some("deprecated algorithm"),
        _ => None,
    }
}

pub(super) fn is_deprecated_hash(alg: HashAlgorithm) -> bool {
    matches!(
        alg,
        HashAlgorithm::Sha1 | HashAlgorithm::Md5 | HashAlgorithm::Ripemd160
    )
}

pub(super) fn preferences(sigs: &[&Signature]) -> Vec<(&'static str, Vec<String>)> {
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
