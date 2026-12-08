# RootAsRole — project instructions for Claude

## Language
- Always think, reason, write code, comments, doc, commit messages and PR descriptions in **English**.
- The maintainer may chat in French; answer in the language of the message, but every artifact that lands in the repo is in English.

## What this project is
RootAsRole (RaR) is a Linux privilege-delegation tool (alternative to sudo/sudo-rs/su) based on RBAC and Linux capabilities.
It runs with elevated privileges: **every change is security-sensitive**. Treat this like sudo-rs: correctness and least privilege first, features second.

## Repository layout (adjust if outdated)
- `src/` — main binaries (`sr` / `chsr`)
- `core/` — shared library (policy model, config, auth)
- `exec/` — command execution path
- `sudoers-reader/` — sudoers parsing/migration
- `xtask/` — build/install tasks (`cargo xtask ...`)
- `tests/` — integration tests
- `book/` — mdBook documentation
- `supply-chain/` — cargo-vet audits
- Code reused from sudo-rs: `cutils.rs`, `securemem.rs`, `rpassword.rs` — keep upstream behaviour, note any divergence.

## Commands (TODO: verify / complete)
- Build: `cargo build`
- Lint: `cargo clippy --all-targets --all-features -- -D warnings` (see `clippy.toml`)
- Format: `cargo fmt --all`
- Tests: `cargo test --workspace`
- Install / packaging: `cargo xtask <...>`

## Rules
- Read `AI_LETTER.md` and respect the project's AI policy (e.g. README and human-written parts must not be AI-generated). Also if the maintainer asks you to write a section in the book, it must never create a Caroot blockquote, it must be human-written. Just write it as a draft with a clear disclaimer for each line that is a DRAFT.
- Never run commands with `sudo`/`dosr`, never modify `/etc`, PAM config or installed binaries without explicit permission.
- New dependencies: justify them, prefer audited crates, mention that `cargo vet` must be updated.
- No `unsafe` without a `// SAFETY:` comment explaining the invariant.
- No `unwrap()`/`expect()` on paths reachable by untrusted input (env, argv, config, tty).
- If you develop a new feature that implies new compile-time configuration, attempt to avoid `option_env!` in favor of `env!`. If you must use `option_env!`, give a clear rationale for why it's necessary.
- If you have to change a default behavior that enhances security, you are not entitled to make a Migration change for a less secure solution. This means that any Migration change must improve the security of the system, not regress from the previous behavior.
- When unsure how to handle a privileged-execution edge case, check how sudo-rs does it (`../sudo-rs` if added with `/add-dir`) and cite the file. `sudo-rs` IS NOT a reference for functionalities. Use it only to understand how it handles certain edge cases, and make it into perspective for the RootAsRole design.
- Do not push code to the git. This is only a manual action.
- When you are working on a task, you must work on a card in the kanban board in .claude/kanban. Follow the kanban management instructions in `.claude/kanban/README.md`.
- Work on the `dev` branch. You can exceptionally work on a feature branch if the state of the branch is not ready, but you must merge it into `dev` in the end.

## Known pitfall areas
Environment sanitization (PATH, LD_*, locale, HOME), TOCTOU on config/timestamp files, file permission/ownership checks,
PAM conversation and error handling, TTY handling (TIOCSTI, job control, signal forwarding), fd leaks across exec,
password zeroization in memory, capability/ambient set handling, umask and rlimits inheritance.
Installation and packaging: don't be too restrictive on policy version, older policy files should still work, but warn in the logs.
