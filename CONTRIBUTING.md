# Contributing

Thanks for improving Cerberus.

## Proposing changes

- Open an issue (bug report or feature request template) before larger work.
- Keep changes focused: one concern per pull request.
- New gate behavior must be deny-by-default and covered by tests.

## Development setup

```bash
cargo build --release --offline
cargo test --offline
./tests/smoke.sh
```

## Coding style

- Idiomatic Rust, no new dependencies without a stated reason.
- Security-relevant paths (gate, scope, audit) need a unit test that would
  fail if the check were removed.
- Never print secrets, `.env` values or target credentials.

## Commit conventions

Short imperative subject, then a body explaining *why*:

```text
gate: deny interpreter wrappers unless opted in

sh -c and friends bypass argv-prefix allowlisting, so they are
rejected unless allow_interpreters is set in the scope.
```

## Pull requests

- Describe the motivation and the behavior change.
- Link related issues.
- Paste the test output (`cargo test`, `./tests/smoke.sh`).

## Issues

Use the issue templates for bug reports and feature requests.
