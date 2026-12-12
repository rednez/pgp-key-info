use super::format::status;
use crate::{
    model::Report,
    ui::{
        ACCENT, AMBER, CYAN, Canvas, GREEN, Line, MUTED, PINK, RED, Rgb, Span, flow, pill, span,
        width, words,
    },
};

pub(super) fn header(c: &mut Canvas, report: &Report) {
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
        ("OpenPGP secret key", AMBER)
    } else {
        ("OpenPGP public key (certificate)", MUTED)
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
