# AGENTS.md file

This document describes how to work with the project.
Follow these notes when writing code or submitting pull requests.

## Setup

Install the Rust toolchain:

```bash
rustup default nightly
rustup component add rustfmt
rustup component add clippy
```

## Formatting

Format all code before committing:

```bash
cargo fmt --all
cargo clippy --fix --allow-dirty --allow-staged --all-features --all-targets
```

## Testing

Run the full test suite:

```bash
cargo test --all-targets --all-features
```

## Linting

Lint all code before committing:

```bash
cargo clippy --all-features --all-targets -- -D warnings -A unknown-lints
```

## Style Guide

- Write commit messages using [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
- Rust files use LF line endings.
- Inline comments should be in the format `// <comment>` and start with uppercase.
- Inline comments should be written as in "Add support for X" rather than "Adds support for X" or "Added support for X".
- Always run the format and testing commands after changes.
- Document each Rust module with module-level documentation comments (`//!`).
- Try to avoid super single letter variable names like `e`, even in the context of `map` and `map_err` closures - use a bit more descriptive names like `error`, `line`, `part`, etc.
- Don't use co-author in the commit messages, mentioning the agent is not needed.

## License

Tutti-Proxy is licensed under the [Apache License, Version 2.0](http://www.apache.org/licenses/).
