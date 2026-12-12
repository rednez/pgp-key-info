use crate::{
    model::{Report, analyze},
    source,
};

// Fixtures were created on 2026-12-10.
pub const NOW: i64 = 1_797_000_000;

pub const MODERN: &[u8] = include_bytes!("../tests/fixtures/modern.asc");
pub const EXPIRED: &[u8] = include_bytes!("../tests/fixtures/expired.gpg");
pub const REVOKED: &[u8] = include_bytes!("../tests/fixtures/revoked.asc");

pub fn report(data: &[u8]) -> Report {
    analyze(&source::parse(data).unwrap().0[0], NOW, &Default::default())
}

/// `EXPIRED` with its User ID altered, so the self-signature no longer matches.
pub fn tampered() -> Vec<u8> {
    let mut data = EXPIRED.to_vec();
    let at = data.windows(6).position(|w| w == b"Legacy").unwrap();
    data[at] = b'X';
    data
}
