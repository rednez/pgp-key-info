use super::format::{badge, date};
use crate::{
    model::{Cap, Key, Report, Secret, Status},
    ui::{
        ACCENT, AMBER, CYAN, GREEN, Line, MUTED, PINK, RED, Span, flow, hang, justify, span, words,
    },
};

pub(super) fn keys(report: &Report, max: usize) -> Vec<Line> {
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
    let mark = span(mark).fg(if alive { ACCENT } else { MUTED });
    hang(mark, max, |max| key_body(key, role, max))
}

fn key_body(key: &Key, role: &str, max: usize) -> Vec<Line> {
    let alive = key.status == Status::Valid;
    let dim = |s: Span| if alive { s } else { s.muted() };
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

    let mut tags: Vec<Span> = key.caps.iter().map(|cap| cap_tag(cap, alive)).collect();
    tags.push(secret_tag(key.secret));
    body.extend(flow(tags, max));
    if let Status::Revoked {
        reason: Some(reason),
    } = &key.status
    {
        body.extend(flow(words(reason, Span::muted), max));
    }
    body
}

fn cap_tag(cap: &Cap, alive: bool) -> Span {
    let (label, color) = match cap {
        Cap::Certify => ("certification", PINK),
        Cap::Sign => ("signing", ACCENT),
        Cap::EncryptComms => ("transport encryption", CYAN),
        Cap::EncryptStorage => ("data-at-rest encryption", CYAN),
        Cap::Auth => ("authentication", GREEN),
    };
    span(format!("▪ {label} ")).fg(if alive { color } else { MUTED })
}

fn secret_tag(secret: Option<Secret>) -> Span {
    match secret {
        Some(Secret::Encrypted) => span("● secret key: encrypted").fg(GREEN),
        Some(Secret::Plain) => span("▲ secret key: unencrypted").fg(RED),
        Some(Secret::Stub) => span("◐ secret key: not in this file").fg(AMBER),
        Some(Secret::Keyring) => span("◉ secret key: in keyring").fg(GREEN),
        None => span("○ secret key: absent").fg(MUTED),
    }
}
