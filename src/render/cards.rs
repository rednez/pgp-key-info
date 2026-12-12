use super::format::{date, relative};
use crate::{
    model::{Key, Level, Report, Status, expires_soon},
    ui::{ACCENT, AMBER, GREEN, Line, MUTED, RED, Span, flow, hang, span, words},
};

pub(super) fn notes(report: &Report, max: usize) -> Vec<Line> {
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

pub(super) fn fingerprint(report: &Report, max: usize) -> Vec<Line> {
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

pub(super) fn lifetime(key: &Key, now: i64, max: usize) -> Vec<Line> {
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

pub(super) fn preferences(groups: &[(&str, Vec<String>)], max: usize) -> Vec<Line> {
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
