use super::format::{badge, plural};
use crate::{
    model::{Identity, Status},
    ui::{ACCENT, AMBER, CYAN, Line, MUTED, Span, flow, hang, justify, span, words},
};

pub(super) fn identities(list: &[Identity], max: usize) -> Vec<Line> {
    let mut out = Vec::new();
    for (i, id) in list.iter().enumerate() {
        if i > 0 {
            out.push(vec![]);
        }
        out.extend(identity(id, max));
    }
    out
}

fn identity(id: &Identity, max: usize) -> Vec<Line> {
    let alive = id.status == Status::Valid;
    let mark = match (id.primary, id.is_photo) {
        (true, _) => span("★ ").fg(AMBER),
        (_, true) => span("▣ ").fg(MUTED),
        _ => span("● ").fg(if alive { ACCENT } else { MUTED }),
    };
    let name = words(&id.name, |s| if alive { s.bold() } else { s.muted() });
    let badge = badge(&id.status);
    let mut out = hang(mark, max, |max| justify(name, badge, max));

    if let Some(email) = &id.email {
        let email = span(email).fg(if alive { CYAN } else { MUTED });
        out.extend(hang(span("  "), max, |max| flow([email], max)));
    }
    let remarks = remarks(id);
    if !remarks.is_empty() {
        let text = words(&remarks.join(" · "), Span::muted);
        out.extend(hang(span("  "), max, |max| flow(text, max)));
    }
    out
}

fn remarks(id: &Identity) -> Vec<String> {
    let mut out = Vec::new();
    if id.primary {
        out.push("Primary User ID".to_string());
    }
    if let Some(comment) = &id.comment {
        out.push(comment.clone());
    }
    if id.certifications > 0 {
        out.push(plural(
            id.certifications as i64,
            "unverified third-party certification",
        ));
    }
    if let Status::Revoked {
        reason: Some(reason),
    } = &id.status
    {
        out.push(reason.clone());
    }
    out
}
