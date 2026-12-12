#[cfg(test)]
mod fixtures;
mod model;
mod render;
mod source;
mod ui;

use std::{
    io::{self, Write},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use clap::{Parser, ValueEnum};

/// Inspect OpenPGP keys (certificates) in the terminal
#[derive(Parser)]
#[command(
    version,
    after_help = "Examples:
  pgp-key-info cert.asc
  pgp-key-info --key 653909A2F0E37C106F5FAF546C8857E0D8E8F074
  pgp-key-info alice@example.org
  curl -s https://example.org/key.asc | pgp-key-info"
)]
struct Args {
    /// File to read ('-' for stdin); if there is no such file, look it up as a
    /// fingerprint, Key ID or User ID
    #[arg(value_name = "FILE|QUERY")]
    input: Option<String>,

    /// Inspect the key (certificate) with this fingerprint or Key ID, from the Sequoia
    /// certificate store or the GnuPG keyring (can be repeated)
    #[arg(
        long,
        value_name = "FINGERPRINT|KEYID",
        value_parser = source::parse_handle,
        conflicts_with = "input"
    )]
    key: Vec<String>,

    /// When to use colors
    #[arg(long, value_enum, default_value_t = Color::Auto, value_name = "WHEN")]
    color: Color,
}

#[derive(Clone, Copy, ValueEnum)]
enum Color {
    Auto,
    Always,
    Never,
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // The text may contain content from a foreign file, so sanitize it too.
            eprintln!("pgp-key-info: {}", model::sanitize(&format!("{e:#}")));
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<()> {
    let inputs = match args.key.as_slice() {
        [] => vec![source::read(args.input.as_deref())?],
        handles => handles
            .iter()
            .map(|handle| source::lookup_cert(handle))
            .collect::<Result<_>>()?,
    };
    let (mut keys, mut errors) = (Vec::new(), Vec::new());
    for data in &inputs {
        let (k, e) = source::parse(data)?;
        keys.extend(k);
        errors.extend(e);
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    let depth = ui::Depth::detect(match args.color {
        Color::Auto => None,
        Color::Always => Some(true),
        Color::Never => Some(false),
    });
    let width = terminal_size::terminal_size().map_or(80, |(w, _)| usize::from(w.0));

    let keyring = source::keyring_secrets();
    let out: String = keys
        .iter()
        .map(|key| render::render(&model::analyze(key, now, &keyring), now, depth, width))
        .collect();
    match io::stdout().lock().write_all(out.as_bytes()) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
        result => result?,
    }
    for error in errors {
        eprintln!(
            "pgp-key-info: skipped a malformed key: {}",
            model::sanitize(&error)
        );
    }
    Ok(())
}
