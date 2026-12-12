//! Drawing primitives: colors, lines, wrapping and cards.

use std::{
    env,
    fmt::Write as _,
    io::{self, IsTerminal},
};

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

// Mid-brightness shades so they read on both dark and light backgrounds.
pub const ACCENT: Rgb = Rgb(124, 108, 240);
pub const CYAN: Rgb = Rgb(34, 160, 190);
pub const GREEN: Rgb = Rgb(38, 166, 91);
pub const AMBER: Rgb = Rgb(214, 137, 16);
pub const RED: Rgb = Rgb(226, 72, 77);
pub const PINK: Rgb = Rgb(208, 90, 170);
pub const MUTED: Rgb = Rgb(128, 134, 148);
pub const BORDER: Rgb = Rgb(104, 110, 128);
const ON_PILL: Rgb = Rgb(255, 255, 255);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    None,
    Ansi256,
    True,
}

impl Depth {
    /// `forced`: `Some(true)` — always color, `Some(false)` — never, `None` — auto.
    pub fn detect(forced: Option<bool>) -> Self {
        let set = |name| env::var_os(name).is_some_and(|v| !v.is_empty());
        let dumb = env::var("TERM").is_ok_and(|t| t == "dumb");
        let on = forced.unwrap_or_else(|| io::stdout().is_terminal() && !set("NO_COLOR") && !dumb);
        match env::var("COLORTERM").as_deref() {
            _ if !on => Depth::None,
            Ok("truecolor" | "24bit") => Depth::True,
            _ => Depth::Ansi256,
        }
    }

    fn push_color(self, out: &mut String, layer: u8, Rgb(r, g, b): Rgb) {
        let _ = match self {
            Depth::None => Ok(()),
            Depth::True => write!(out, "\x1b[{layer};2;{r};{g};{b}m"),
            Depth::Ansi256 => {
                let q = |v: u8| match v {
                    0..48 => 0u16,
                    48..115 => 1,
                    v => (u16::from(v) - 35) / 40,
                };
                write!(out, "\x1b[{layer};5;{}m", 16 + 36 * q(r) + 6 * q(g) + q(b))
            }
        };
    }
}

#[derive(Debug, Clone, Default)]
pub struct Span {
    pub text: String,
    fg: Option<Rgb>,
    bg: Option<Rgb>,
    bold: bool,
}

pub type Line = Vec<Span>;

pub fn span(text: impl Into<String>) -> Span {
    Span {
        text: text.into(),
        ..Span::default()
    }
}

/// A colored “pill”; stays readable as plain text without colors.
pub fn pill(text: &str, color: Rgb) -> Span {
    span(format!(" {text} ")).fg(ON_PILL).bg(color).bold()
}

impl Span {
    pub fn fg(self, color: Rgb) -> Self {
        Span {
            fg: Some(color),
            ..self
        }
    }
    pub fn bg(self, color: Rgb) -> Self {
        Span {
            bg: Some(color),
            ..self
        }
    }
    pub fn bold(self) -> Self {
        Span { bold: true, ..self }
    }
    pub fn muted(self) -> Self {
        self.fg(MUTED)
    }
    pub fn width(&self) -> usize {
        self.text.width()
    }
}

pub fn width(line: &[Span]) -> usize {
    line.iter().map(Span::width).sum()
}

/// Lays out space-separated words, wrapping them by width; words that are too long are broken.
pub fn flow(words: impl IntoIterator<Item = Span>, max: usize) -> Vec<Line> {
    let max = max.max(2);
    let mut lines: Vec<Line> = vec![vec![]];
    let mut used = 0;
    for word in words {
        let gap = usize::from(used > 0);
        if used + gap + word.width() <= max {
            let line = lines.last_mut().expect("never empty");
            if gap > 0 {
                line.push(span(" "));
            }
            used += gap + word.width();
            line.push(word);
            continue;
        }
        if used > 0 {
            lines.push(vec![]);
        }
        // Measure the whole chunk, not the sum of its characters: a sequence such as
        // U+2764 U+FE0F takes two cells, although the characters separately give one.
        let mut piece = String::new();
        for c in word.text.chars() {
            let mut next = format!("{piece}{c}");
            if next.width() > max && !piece.is_empty() {
                // Do not detach an invisible modifier from the preceding character.
                let carried = match c.width() {
                    Some(0) => piece.pop(),
                    _ => None,
                };
                if !piece.is_empty() {
                    let full = Span {
                        text: std::mem::take(&mut piece),
                        ..word.clone()
                    };
                    lines.last_mut().expect("never empty").push(full);
                    lines.push(vec![]);
                }
                next = carried.into_iter().chain([c]).collect();
            }
            piece = next;
        }
        used = piece.width();
        lines.last_mut().expect("never empty").push(Span {
            text: piece,
            ..word
        });
    }
    lines
}

pub fn words(text: &str, style: impl Fn(Span) -> Span) -> Vec<Span> {
    text.split_whitespace().map(|w| style(span(w))).collect()
}

/// A left part with wrapping and a right part pushed to the edge.
pub fn justify(left: Vec<Span>, right: Line, max: usize) -> Vec<Line> {
    let right_width = width(&right);
    let natural: usize = width(&left) + left.len().saturating_sub(1);
    let side_by_side = natural + 2 + right_width <= max || right_width + 22 <= max;
    let left_max = if side_by_side {
        max - right_width - 2
    } else {
        max
    };
    let mut lines = flow(left, left_max);
    if !side_by_side {
        lines.push(vec![]);
    }
    let target = if side_by_side { 0 } else { lines.len() - 1 };
    let line = &mut lines[target];
    line.push(span(
        " ".repeat(max.saturating_sub(width(line) + right_width)),
    ));
    line.extend(right);
    lines
}

/// Prefix on the first line, an indent of the same width on the rest.
/// `body` gets the width left after the prefix.
pub fn hang(prefix: Span, max: usize, body: impl FnOnce(usize) -> Vec<Line>) -> Vec<Line> {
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

pub struct Canvas {
    out: String,
    depth: Depth,
    pub width: usize,
}

impl Canvas {
    pub fn new(depth: Depth, width: usize) -> Self {
        Canvas {
            out: String::new(),
            depth,
            width,
        }
    }

    pub fn finish(self) -> String {
        self.out
    }

    pub fn line(&mut self, spans: &[Span]) {
        let mut text = String::new();
        for s in spans {
            let styled = self.depth != Depth::None && (s.fg.is_some() || s.bg.is_some() || s.bold);
            if styled {
                if s.bold {
                    text.push_str("\x1b[1m");
                }
                if let Some(c) = s.fg {
                    self.depth.push_color(&mut text, 38, c);
                }
                if let Some(c) = s.bg {
                    self.depth.push_color(&mut text, 48, c);
                }
            }
            text.push_str(&s.text);
            if styled {
                text.push_str("\x1b[0m");
            }
        }
        self.out.push_str(text.trim_end_matches(' '));
        self.out.push('\n');
    }

    pub fn blank(&mut self) {
        self.out.push('\n');
    }

    /// Room for text inside the card.
    pub fn inner(&self) -> usize {
        self.width - 6
    }

    pub fn card(&mut self, title: &str, count: Option<usize>, color: Rgb, body: Vec<Line>) {
        let edge = |s: &str| span(s).fg(BORDER);
        let mut head = vec![edge("╭─ "), span(title).fg(color).bold()];
        if let Some(n) = count {
            head.push(span(format!(" {n}")).muted());
        }
        head.push(span(" "));
        let fill = self.width.saturating_sub(width(&head) + 1);
        head.push(edge(&"─".repeat(fill)));
        head.push(edge("╮"));
        self.line(&head);
        for content in body {
            let pad = self.inner().saturating_sub(width(&content));
            let mut line = vec![edge("│"), span("  ")];
            line.extend(content);
            line.push(span(" ".repeat(pad + 2)));
            line.push(edge("│"));
            self.line(&line);
        }
        self.line(&[edge(&format!("╰{}╯", "─".repeat(self.width - 2)))]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_never_exceeds_width() {
        let hearts = "\u{2764}\u{FE0F}".repeat(12);
        let text =
            format!("коротко надзвичайнодовгесловобезпробілів 漢字漢字漢字漢字 {hearts} кінець");
        for max in 2..40 {
            for line in flow(words(&text, |s| s), max) {
                let joined: String = line.iter().map(|s| s.text.as_str()).collect();
                assert!(width(&line) <= max, "{max}: {line:?}");
                assert!(joined.width() <= max, "{max}: {joined}");
            }
        }
    }

    #[test]
    fn justify_never_exceeds_width() {
        for max in 12..60 {
            for line in justify(
                words("доволі довгий лівий текст", |s| s),
                vec![span("праворуч")],
                max,
            ) {
                assert!(width(&line) <= max, "{max}: {line:?}");
            }
        }
    }
}
