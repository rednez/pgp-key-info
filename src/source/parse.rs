use anyhow::{Result, bail};
use pgp::composed::PublicOrSecret;

/// Parses all keys in the input (binary or ASCII armor).
/// The second element holds errors for keys that could not be read.
pub fn parse(data: &[u8]) -> Result<(Vec<PublicOrSecret>, Vec<String>)> {
    let mut keys = Vec::new();
    let mut errors = Vec::new();

    for block in blocks(data) {
        match PublicOrSecret::from_reader_many(block) {
            Ok((parsed, _headers)) => {
                for key in parsed {
                    match key {
                        Ok(key) => keys.push(key),
                        Err(e) => errors.push(e.to_string()),
                    }
                }
            }
            Err(e) => errors.push(e.to_string()),
        }
    }

    if keys.is_empty() {
        match errors.first() {
            Some(e) => bail!("not an OpenPGP certificate ({e})"),
            None => bail!("no OpenPGP certificates found in the input"),
        }
    }
    Ok((keys, errors))
}

/// Splits text into armor blocks: rPGP reads only the first one.
fn blocks(data: &[u8]) -> Vec<&[u8]> {
    const MARKER: &[u8] = b"-----BEGIN PGP ";

    // A binary OpenPGP packet always starts with the high bit set; so does a UTF-8 BOM.
    if data
        .first()
        .is_none_or(|b| b & 0x80 != 0 && !data.starts_with(b"\xEF\xBB\xBF"))
    {
        return if data.is_empty() { vec![] } else { vec![data] };
    }
    let starts: Vec<usize> = data
        .windows(MARKER.len())
        .enumerate()
        .filter(|(i, w)| *w == MARKER && (*i == 0 || data[i - 1] != b' '))
        .map(|(i, _)| i)
        .collect();
    if starts.is_empty() {
        return vec![data];
    }
    let ends = starts.iter().skip(1).copied().chain([data.len()]);
    starts.iter().zip(ends).map(|(&s, e)| &data[s..e]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{MODERN, REVOKED};

    #[test]
    fn several_armored_blocks() {
        let data = [MODERN, b"\n", REVOKED].concat();
        assert_eq!(parse(&data).unwrap().0.len(), 2);
    }
}
