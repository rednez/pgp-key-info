# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

`pgp-key-info` is a Rust CLI (edition 2024) that shows the details of an OpenPGP key as styled cards in the terminal. UI text is in English and must be clear to both PGP and GnuPG users: prefer words both know (key, primary key, subkey, User ID, fingerprint) over RFC 9580-only (EdDSALegacy, Transferable Secret Key) or gpg-only ones, and show gpg letters next to key flags (`sign (S)`).

Pipeline: `source` → `model` → `render`, drawn with the primitives in `ui.rs` (colors, wrapping, cards).

- `source.rs`: file / stdin / certificate lookup via `sq cert export`, then `gpg --export`. `source/parse.rs`: bytes → keys via the `pgp` crate. `source/secrets.rs`: which secret keys the local keystores hold.
- `model.rs`: the `Report` types, `analyze` (key → `Report`) and `sanitize`. Submodules: `signature` (facts stated by one signature), `identity`, `key`, `secret`, `algorithm`, `notes` (one function per warning).
- `render.rs`: `Report` → cards, in order. Submodules: `header`, `identities`, `keys`, `cards` (the small ones), `format` (wording of dates, counts and statuses).

Rules that are easy to break:

- Only cryptographically verified self-signatures may influence dates, capabilities or status (`model/identity.rs`, `model/key.rs`).
- All text originating from a key must go through `model::sanitize` (terminal escape injection).
- No line may exceed the canvas width; `layout_fits_any_width` checks this.
- Lookups (`--cert`, queries) export public certificates only, never secret ones.

`tests/fixtures/` holds public keys of throwaway identities. `tests/snapshots/` holds the full `render` output for them; after an intended output change run `UPDATE_SNAPSHOTS=1 cargo test snapshots` and review the diff.

When running lookups by hand, point `GNUPGHOME` and `SEQUOIA_HOME` at throwaway directories.

## Comments

Comments are the exception, not the default: no restating what the code already says, no narrating the change, no section labels.

Before writing one, search the repo for where the reason is already written (this file, the `model` and `source` modules, the tests). If it is there, write nothing — not a shorter copy, not a "see X".

A comment stays only if deleting it loses a fact that exists nowhere else: a spec or external tool constraint (RFC 9580, `gpg`, `sq`), a library bug (e.g. in the `pgp` crate), or a trap the next reader would fall into.

## Git Commits

Follow the `git-commits` skill. History uses Conventional Commits, scoped by module where one applies (`fix(model): …`, `fix(render): …`, `docs: …`).

### Other rules

- **Commit only when the user explicitly asks in the current message — and do not offer or ask to.** Rules about how to commit apply once a commit is requested; they are not a cue to commit.
- **Never add `Co-Authored-By` trailers.**
- **Always sign commits with GPG** (`git commit -S`). Sign with the user's own keyring, never with a throwaway `GNUPGHOME` left over from running lookups. If signing fails, report it; do not commit unsigned.
- **Never create a new branch without asking the user first.** If committing would need a new branch (for example, because the current one is `main`), ask for approval and the branch name before creating it.

## Commands

```sh
cargo run -- <args>            # build and run
cargo test                     # all tests
cargo test <name_substring>    # a single test
cargo clippy --all-targets     # lint
cargo fmt                      # format
```
