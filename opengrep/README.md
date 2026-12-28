# Opengrep rules

| File | Rules for | Scans |
|---|---|---|
| `rules/rust.yml` | sqlx, actix-web, panics, async and secrets | services and hs-utils |
| `rules/hs-utils-usage.yml` | calling hs-utils instead of redoing what it does | services |
| `rules/service-files.yml` | `Dockerfile`, migrations and `config.json` | services |
| `internal/*.yml` | examples in hs-utils' own docs and rustdoc | hs-utils |

A warning is a likelier false alarm than an error, but `run.sh scan` fails on both.

Each rule has `ruleid:` / `ok:` fixtures beside it, in files of the same name. Add both with a new rule.

## In hs-utils

```bash
opengrep/run.sh --self test
opengrep/run.sh --self scan
git config core.hooksPath .githooks   # once per clone: run both before every push
```

The first run downloads Opengrep (checked against a SHA-256) and the public Rust rules (pinned to a
commit) into `~/.cache/hs-utils-opengrep`.

## In a service

Use the rules from the tag of the hs-utils version in the service's `Cargo.lock`, so the rules and the
library match. They are not in the crates.io package. From v0.52.0:

```bash
version=$(cargo metadata --locked --format-version 1 | jq -r '.packages[] | select(.name == "hs-utils").version')
git clone -q --depth 1 --branch "v$version" https://github.com/Hikari-Systems/hs-utils-rs "$RUNNER_TEMP/hs-utils"
"$RUNNER_TEMP/hs-utils/opengrep/run.sh" test
"$RUNNER_TEMP/hs-utils/opengrep/run.sh" scan --sarif-output opengrep.sarif
```

Rules for one service only go in its own `.opengrep/rules`; `run.sh` picks them up.

`run.sh` can't see that a file is test support when only its parent says so (`#[cfg(test)] mod x;`).
Exclude it: `run.sh scan --exclude fake_client.rs`.

A migration that has already run must never change, not even to add a `nosemgrep` comment: sqlx compares
checksums at startup and refuses to start. When a service adopts these rules, list the ones it has:

```bash
ls migrations > .opengrep/applied-migrations
```

## False positives

Put `// nosemgrep: <rule-id>` on the line, or on the line above, and say why.
