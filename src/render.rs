//! Layout of the key report.

use chrono::DateTime;

use crate::{
    model::{Cap, DAY, Identity, Key, Level, Report, Secret, Status, expires_soon},
    ui::{
        ACCENT, AMBER, CYAN, Canvas, Depth, GREEN, Line, MUTED, PINK, RED, Rgb, Span, flow,
        justify, pill, span, width, words,
    },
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

fn header(c: &mut Canvas, report: &Report) {
    let icon = identicon(&report.primary.fingerprint);
    let (margin, gap) = (span("  "), span("   "));
    let icon_width = width(&icon[0]);
    let max = c.width - margin.width() - icon_width - gap.width();

    // Only a User ID with a verified self-signature may name the certificate.
    let (name, email) = match report.identities.iter().find(|i| i.primary) {
        Some(i) => (i.name.clone(), i.email.clone()),
        None => (format!("Key ID {}", report.primary.key_id), None),
    };
    let mut text = flow(words(&name, Span::bold), max);
    if let Some(email) = email {
        text.extend(flow([span(email).fg(CYAN)], max));
    }
    text.push(vec![]);

    let (kind, color) = if report.is_secret {
        ("Transferable Secret Key", AMBER)
    } else {
        ("OpenPGP Certificate", MUTED)
    };
    let dot = || span("·").muted();
    let mut about = words(kind, |s| s.fg(color));
    about.push(dot());
    about.extend(words(&report.primary.algorithm, Span::muted));
    about.push(dot());
    about.push(span(format!("v{}", report.version)).muted());
    text.extend(flow(about, max));

    let (label, color) = status(&report.primary.status, "Valid", "Expired", "Revoked");
    text.push(vec![pill(label, color)]);

    for i in 0..icon.len().max(text.len()) {
        let mut line = vec![margin.clone()];
        match icon.get(i) {
            Some(row) => line.extend(row.iter().cloned()),
            None => line.push(span(" ".repeat(icon_width))),
        }
        line.push(gap.clone());
        line.extend(text.get(i).into_iter().flatten().cloned());
        c.line(&line);
    }
}

fn notes(report: &Report, max: usize) -> Vec<Line> {
    let mut out = Vec::new();
    for note in &report.notes {
        let (mark, color) = match note.level {
            Level::Danger => ("✖", RED),
            Level::Warning => ("▲", AMBER),
        };
        let mark = span(format!("{mark} ")).fg(color).bold();
        out.extend(hang(mark, max, |max| flow(words(&note.text, |s| s), max)));
    }
    out
}

fn fingerprint(report: &Report, max: usize) -> Vec<Line> {
    let fp = &report.primary.fingerprint;
    let groups: Vec<&str> = (0..fp.len())
        .step_by(4)
        .map(|i| &fp[i..(i + 4).min(fp.len())])
        .collect();
    // The key ID is the end of the fingerprint in v4 and the start in v6; highlight exactly that.
    let in_id = |i: usize| match report.version {
        4 => i + 4 >= groups.len(),
        6 => i < 4,
        _ => false,
    };
    let styled = groups.iter().enumerate().map(|(i, g)| match in_id(i) {
        true => span(*g).fg(ACCENT).bold(),
        false => span(*g),
    });
    let mut out = flow(styled, max);
    out.push(vec![]);
    out.push(vec![
        span("Key ID  ").muted(),
        span(&report.primary.key_id).fg(ACCENT).bold(),
    ]);
    out
}

fn lifetime(key: &Key, now: i64, max: usize) -> Vec<Line> {
    let row = |label: &str, value: String, hint: String| -> Vec<Line> {
        let mut body = vec![span(value)];
        body.extend(words(&hint, Span::muted));
        hang(span(format!("{label:<10}")).muted(), max, |max| {
            flow(body, max)
        })
    };
    let mut out = row("Created", date(key.created), relative(key.created, now));
    let Some(expires) = key.expires else {
        out.extend(row("Expires", "never".into(), String::new()));
        return out;
    };
    let label = if expires <= now { "Expired" } else { "Expires" };
    out.extend(row(label, date(expires), relative(expires, now)));

    let total = (expires - key.created).max(1);
    let used = ((now - key.created) as f64 / total as f64).clamp(0.0, 1.0);
    let color = match &key.status {
        Status::Valid if expires_soon(key, now) => RED,
        Status::Valid if used > 0.8 => AMBER,
        Status::Valid => GREEN,
        _ => RED,
    };
    let percent = format!(" {:>3.0}%", used * 100.0);
    let bar = max - percent.len();
    let full = (used * bar as f64).round() as usize;
    out.push(vec![]);
    out.push(vec![
        span("━".repeat(full)).fg(color),
        span("─".repeat(bar - full)).fg(MUTED),
        span(percent).muted(),
    ]);
    out
}

fn identities(list: &[Identity], max: usize) -> Vec<Line> {
    let mut out = Vec::new();
    for (i, id) in list.iter().enumerate() {
        if i > 0 {
            out.push(vec![]);
        }
        let alive = id.status == Status::Valid;
        let mark = match (id.primary, id.is_photo) {
            (true, _) => span("★ ").fg(AMBER),
            (_, true) => span("▣ ").fg(MUTED),
            _ => span("● ").fg(if alive { ACCENT } else { MUTED }),
        };
        let name = words(&id.name, |s| if alive { s.bold() } else { s.muted() });
        let badge = badge(&id.status);
        out.extend(hang(mark, max, |max| justify(name, badge, max)));

        if let Some(email) = &id.email {
            let email = span(email).fg(if alive { CYAN } else { MUTED });
            out.extend(hang(span("  "), max, |max| flow([email], max)));
        }
        let mut extra = Vec::new();
        if id.primary {
            extra.push("Primary User ID".to_string());
        }
        if let Some(comment) = &id.comment {
            extra.push(comment.clone());
        }
        if id.certifications > 0 {
            extra.push(plural(
                id.certifications as i64,
                "unverified third-party certification",
            ));
        }
        if let Status::Revoked {
            reason: Some(reason),
        } = &id.status
        {
            extra.push(reason.clone());
        }
        if !extra.is_empty() {
            let text = words(&extra.join(" · "), Span::muted);
            out.extend(hang(span("  "), max, |max| flow(text, max)));
        }
    }
    out
}

fn keys(report: &Report, max: usize) -> Vec<Line> {
    let mut out = key_row(&report.primary, "Primary key", "◆ ", max);
    for (i, sub) in report.subkeys.iter().enumerate() {
        let last = i + 1 == report.subkeys.len();
        out.push(vec![span("│").muted()]);
        let branch_width = span("├─ ").width();
        for (n, row) in key_row(sub, "Subkey", "◇ ", max - branch_width)
            .into_iter()
            .enumerate()
        {
            let branch = match (n, last) {
                (0, false) => "├─ ",
                (0, true) => "╰─ ",
                (_, false) => "│  ",
                (_, true) => "   ",
            };
            let mut line = vec![span(branch).muted()];
            line.extend(row);
            out.push(line);
        }
    }
    out
}

fn key_row(key: &Key, role: &str, mark: &str, max: usize) -> Vec<Line> {
    let alive = key.status == Status::Valid;
    let dim = |s: Span| if alive { s } else { s.muted() };
    let mark = span(mark).fg(if alive { ACCENT } else { MUTED });
    hang(mark, max, |max| key_body(key, role, alive, dim, max))
}

fn key_body(
    key: &Key,
    role: &str,
    alive: bool,
    dim: impl Fn(Span) -> Span,
    max: usize,
) -> Vec<Line> {
    let title = words(&key.algorithm, |s| dim(s.bold()));
    let badge = badge(&key.status);
    let mut body = justify(title, badge, max);

    body.extend(flow([dim(span(&key.fingerprint))], max));
    let mut meta = words(role, Span::muted);
    meta.push(span("·").muted());
    meta.push(span(date(key.created)).muted());
    meta.push(span("→").muted());
    meta.push(match key.expires {
        Some(e) => span(date(e)).muted(),
        None => span("no expiration").muted(),
    });
    body.extend(flow(meta, max));

    let mut tags: Vec<Span> = key
        .caps
        .iter()
        .map(|cap| {
            let (label, color) = match cap {
                Cap::Certify => ("certification", PINK),
                Cap::Sign => ("signing", ACCENT),
                Cap::EncryptComms => ("transport encryption", CYAN),
                Cap::EncryptStorage => ("data-at-rest encryption", CYAN),
                Cap::Auth => ("authentication", GREEN),
            };
            span(format!("▪ {label} ")).fg(if alive { color } else { MUTED })
        })
        .collect();
    tags.push(match key.secret {
        Some(Secret::Encrypted) => span("● secret key: encrypted").fg(GREEN),
        Some(Secret::Plain) => span("▲ secret key: unencrypted").fg(RED),
        Some(Secret::Stub) => span("◐ secret key: not in this file").fg(AMBER),
        Some(Secret::Keyring) => span("◉ secret key: in keyring").fg(GREEN),
        None => span("○ secret key: absent").fg(MUTED),
    });
    body.extend(flow(tags, max));
    if let Status::Revoked {
        reason: Some(reason),
    } = &key.status
    {
        body.extend(flow(words(reason, Span::muted), max));
    }
    body
}

fn preferences(groups: &[(&str, Vec<String>)], max: usize) -> Vec<Line> {
    let mut out = Vec::new();
    for (label, items) in groups {
        let mut body = Vec::new();
        for (i, item) in items.iter().enumerate() {
            if i == 0 {
                body.push(span(item).bold());
            } else {
                body.push(span("›").muted());
                body.push(span(item));
            }
        }
        let label = span(format!("{label:<13}")).muted();
        out.extend(hang(label, max, |max| flow(body, max)));
    }
    out
}

/// Prefix on the first line, an indent of the same width on the rest.
/// `body` gets the width left after the prefix.
fn hang(prefix: Span, max: usize, body: impl FnOnce(usize) -> Vec<Line>) -> Vec<Line> {
    let indent = span(" ".repeat(prefix.width()));
    body(max - prefix.width())
        .into_iter()
        .enumerate()
        .map(|(i, line)| {
            let first = if i == 0 {
                prefix.clone()
            } else {
                indent.clone()
            };
            std::iter::once(first).chain(line).collect()
        })
        .collect()
}

fn status(
    status: &Status,
    valid: &'static str,
    expired: &'static str,
    revoked: &'static str,
) -> (&'static str, Rgb) {
    match status {
        Status::Valid => (valid, GREEN),
        Status::Expired => (expired, AMBER),
        Status::Revoked { .. } => (revoked, RED),
        Status::Unverified => ("Invalid", RED),
    }
}

fn badge(s: &Status) -> Line {
    let mark = match s {
        Status::Valid => "✔",
        Status::Expired => "◷",
        Status::Revoked { .. } => "✖",
        Status::Unverified => "?",
    };
    let (label, color) = status(s, "valid", "expired", "revoked");
    vec![span(format!("{mark} {label}")).fg(color)]
}

/// Symmetric 10×10 pattern from the fingerprint, to recognize a key by eye.
fn identicon(fingerprint: &str) -> Vec<Line> {
    const FG: [Rgb; 6] = [ACCENT, CYAN, GREEN, AMBER, PINK, RED];
    let bytes: Vec<usize> = (0..fingerprint.len() / 2)
        .map(|i| usize::from_str_radix(&fingerprint[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    let byte = |i: usize| bytes.get(i % bytes.len().max(1)).copied().unwrap_or(0);
    let first = byte(7) % FG.len();
    let second = (first + 1 + byte(8) % (FG.len() - 1)) % FG.len();
    // 5 columns × 10 rows, two bits per pixel: filled or not, and which of the colors.
    let pixel = |x: usize, y: usize| -> Option<Rgb> {
        let x = if x < 5 { x } else { 9 - x };
        let bit = (y * 5 + x) * 2;
        match byte(bit / 8) >> (bit % 8) & 3 {
            0 | 1 => None,
            2 => Some(FG[first]),
            _ => Some(FG[second]),
        }
    };
    (0..5)
        .map(|row| {
            (0..10)
                .map(|x| match (pixel(x, row * 2), pixel(x, row * 2 + 1)) {
                    (None, None) => span(" "),
                    (Some(a), None) => span("▀").fg(a),
                    (None, Some(b)) => span("▄").fg(b),
                    (Some(a), Some(b)) if a == b => span("█").fg(a),
                    (Some(a), Some(b)) => span("▀").fg(a).bg(b),
                })
                .collect()
        })
        .collect()
}

fn date(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0).map_or_else(|| "?".into(), |d| d.format("%Y-%m-%d").to_string())
}

fn relative(ts: i64, now: i64) -> String {
    let days = (ts - now).abs() / DAY;
    let amount = match days {
        0 => return "· today".into(),
        1..60 => plural(days, "day"),
        60..730 => plural((days + 15) / 30, "month"),
        _ => plural((days + 182) / 365, "year"),
    };
    if ts > now {
        format!("· in {amount}")
    } else {
        format!("· {amount} ago")
    }
}

fn plural(n: i64, noun: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{n} {noun}{s}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::analyze, source};

    // Fixtures were created on 2026-12-10.
    const NOW: i64 = 1_797_000_000;

    fn report(data: &[u8]) -> Report {
        analyze(&source::parse(data).unwrap().0[0], NOW, &Default::default())
    }
    const MODERN: &[u8] = include_bytes!("../tests/fixtures/modern.asc");
    const EXPIRED: &[u8] = include_bytes!("../tests/fixtures/expired.gpg");
    const REVOKED: &[u8] = include_bytes!("../tests/fixtures/revoked.asc");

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
        let mut data = EXPIRED.to_vec();
        let at = data.windows(6).position(|w| w == b"Legacy").unwrap();
        data[at] = b'X';
        assert_eq!(report(&data).primary.status, Status::Unverified);
    }

    #[test]
    fn unverified_user_id_does_not_name_the_certificate() {
        let mut data = EXPIRED.to_vec();
        let at = data.windows(6).position(|w| w == b"Legacy").unwrap();
        data[at] = b'X';
        let r = report(&data);
        let out = render(&r, NOW, Depth::None, MAX_WIDTH);
        let header: String = out.lines().take(6).collect();
        assert!(
            header.contains(&format!("Key ID {}", r.primary.key_id)),
            "{header}"
        );
        assert!(!header.contains("Xegacy"), "{header}");
    }

    #[test]
    fn several_armored_blocks() {
        let data = [MODERN, b"\n", REVOKED].concat();
        assert_eq!(source::parse(&data).unwrap().0.len(), 2);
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
    fn plurals() {
        assert_eq!(plural(1, "day"), "1 day");
        assert_eq!(plural(21, "day"), "21 days");
    }
}
