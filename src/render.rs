//! Layout of the key report.

mod cards;
mod format;
mod header;
mod identities;
mod keys;

use self::{
    cards::{fingerprint, lifetime, notes, preferences},
    header::header,
    identities::identities,
    keys::keys,
};
use crate::{
    model::{Level, Report},
    ui::{ACCENT, AMBER, Canvas, Depth, RED},
};

pub const MIN_WIDTH: usize = 44;
pub const MAX_WIDTH: usize = 84;

pub fn render(report: &Report, now: i64, depth: Depth, width: usize) -> String {
    let mut c = Canvas::new(depth, width.clamp(MIN_WIDTH, MAX_WIDTH));
    c.blank();
    header(&mut c, report);
    c.blank();
    if !report.notes.is_empty() {
        let danger = report.notes.iter().any(|n| n.level == Level::Danger);
        let color = if danger { RED } else { AMBER };
        let body = notes(report, c.inner());
        c.card("Warnings", None, color, body);
    }
    let body = fingerprint(report, c.inner());
    c.card("Fingerprint", None, ACCENT, body);
    let body = lifetime(&report.primary, now, c.inner());
    c.card("Validity", None, ACCENT, body);
    if !report.identities.is_empty() {
        let body = identities(&report.identities, c.inner());
        c.card("User IDs", Some(report.identities.len()), ACCENT, body);
    }
    let body = keys(report, c.inner());
    c.card("Keys", Some(1 + report.subkeys.len()), ACCENT, body);
    if !report.preferences.is_empty() {
        let body = preferences(&report.preferences, c.inner());
        c.card("Preferred algorithms", None, ACCENT, body);
    }
    c.blank();
    c.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fixtures::{EXPIRED, MODERN, NOW, REVOKED, report, tampered},
        ui::span,
    };

    #[test]
    fn unverified_user_id_does_not_name_the_certificate() {
        let r = report(&tampered());
        let out = render(&r, NOW, Depth::None, MAX_WIDTH);
        let header: String = out.lines().take(6).collect();
        assert!(
            header.contains(&format!("Key ID {}", r.primary.key_id)),
            "{header}"
        );
        assert!(!header.contains("Xegacy"), "{header}");
    }

    #[test]
    fn layout_fits_any_width() {
        for data in [MODERN, EXPIRED, REVOKED] {
            let r = report(data);
            for w in MIN_WIDTH..=MAX_WIDTH {
                for line in render(&r, NOW, Depth::None, w).lines() {
                    assert!(span(line).width() <= w, "{w}: {line}");
                }
            }
        }
    }

    #[test]
    fn snapshots() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/snapshots");
        let variants = [
            (Depth::None, MIN_WIDTH),
            (Depth::None, 60),
            (Depth::None, MAX_WIDTH),
            (Depth::Ansi256, MAX_WIDTH),
            (Depth::True, MAX_WIDTH),
        ];
        for (name, data) in [
            ("modern", MODERN),
            ("expired", EXPIRED),
            ("revoked", REVOKED),
        ] {
            let r = report(data);
            for (depth, width) in variants {
                let depth_name = format!("{depth:?}").to_lowercase();
                let path = format!("{dir}/{name}-{depth_name}-{width}.txt");
                let actual = render(&r, NOW, depth, width);
                if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
                    std::fs::write(&path, &actual).unwrap();
                }
                let expected = std::fs::read_to_string(&path).unwrap();
                assert!(
                    actual == expected,
                    "{path}:\n{actual}\nexpected:\n{expected}"
                );
            }
        }
    }
}
