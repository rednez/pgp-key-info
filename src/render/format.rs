use chrono::DateTime;

use crate::{
    model::{DAY, Status},
    ui::{AMBER, GREEN, Line, RED, Rgb, span},
};

pub(super) fn status(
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

pub(super) fn badge(s: &Status) -> Line {
    let mark = match s {
        Status::Valid => "✔",
        Status::Expired => "◷",
        Status::Revoked { .. } => "✖",
        Status::Unverified => "?",
    };
    let (label, color) = status(s, "valid", "expired", "revoked");
    vec![span(format!("{mark} {label}")).fg(color)]
}

pub(super) fn date(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0).map_or_else(|| "?".into(), |d| d.format("%Y-%m-%d").to_string())
}

pub(super) fn relative(ts: i64, now: i64) -> String {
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

pub(super) fn plural(n: i64, noun: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{n} {noun}{s}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plurals() {
        assert_eq!(plural(1, "day"), "1 day");
        assert_eq!(plural(21, "day"), "21 days");
    }
}
