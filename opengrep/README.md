# Opengrep rules

| File | Rules for | Scans |
|---|---|---|
| `rules/rust.yml` | sqlx, actix-web, panics, async and secrets | services and hs-utils |
| `rules/hs-utils-usage.yml` | calling hs-utils instead of redoing what it does | services |
| `rules/service-files.yml` | `Dockerfile`, migrations and `config.json` | services |
| `classes/*.yml` | one kind of service each (see [Rule classes](#rule-classes)) | services that opt in |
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

It scans `src`, `crates` (a workspace's members), `Dockerfile`, `migrations` and `config.json`.

Rules for one service only go in its own `.opengrep/rules`; `run.sh` picks them up.

`run.sh` can't see that a file is test support when only its parent says so (`#[cfg(test)] mod x;`).
Name it `*_tests.rs` or move it into a `tests/` folder (`#[path = "tests/fake_client.rs"] mod fake_client;`): the
rules that are only noise in tests skip both, and the rest still apply. Don't use `--exclude` for this: it turns
off every rule for that file, secret detection included.

With a `tests/` folder under `src`, also add a `.semgrepignore` at the repo root, even one with only a comment.
Without it, Opengrep's built-in list skips every `tests/` folder and no rule runs there at all.

Test code that breaks a service's own rule on purpose, such as SQL that forces a state the service never writes,
goes in a small file of its own. List that file under `paths: exclude` in just the rules it breaks, and say why at
the top of the file.

A migration that has already run must never change, not even to add a `nosemgrep` comment: sqlx compares
checksums at startup and refuses to start. When a service adopts these rules, list the ones it has:

```bash
ls migrations > .opengrep/applied-migrations
```

## Rule classes

Some rules hold only for a certain kind of service. Each file in `classes/` is one kind, and a service names the
ones that fit it in `.opengrep/classes`, one per line (`#` starts a comment line):

```
api
api-scope
postgres
```

| Class | For a service that | Rules |
|---|---|---|
| `api` | serves every route behind `middleware::ApiKey` | `api-routes-outside-key-scope`, `route-after-empty-scope`, `instrument-without-skip-all`, `unclamped-limit` |
| `api-scope` | mounts its routes in `web::scope("/api")` | `api-prefix-in-routes` |
| `postgres` | owns a Postgres schema | `naive-timestamp-in-row`, `int-literal-decoded-as-i64`, `conflict-do-nothing-fetch-one`, `join-locked-without-of`, `claim-without-skip-locked`, `migration-breaks-running-version`, `migration-without-lock-timeout`, `write-without-where`, `transaction-lock-on-pool`, `database-error-read-as-empty` |
| `missing-row-204` | answers 204, not 404, for a missing row | `missing-row-status` |
| `closed-errors` | never sends an error's own text to the caller | `raw-error-in-response` |
| `controller` | answers GraphQL to browsers | `raw-error-in-graphql` |
| `mcp` | serves MCP tools that call other services | `request-error-keeps-url` |
| `caller-urls` | fetches URLs someone else supplied | `unguarded-http-client` |
| `outbound-paths` | puts ids it was given into the paths it requests | `path-segment-not-encoded` |
| `private-paths` | has a route with a token or other private value in its path | `server-without-path-redactor` |
| `credentials-elsewhere` | keeps credentials in a secret store and only their ids here | `credential-in-row`, `credential-column` |
| `graph-read` | reads a Cypher graph with vector search | `cypher-quoted-placeholder`, `vector-score-descending`, `vecf32-wrapped-twice`, `embedding-projected`, `embedding-input-type-not-query`, `graph-query-without-compact` |

An unknown name stops the run. A rule belongs in a class when several services need it but others are right to break
it. If every service needs it, it goes in `rules/`; if one does, in that service's `.opengrep/rules`.

## False positives

Put `// nosemgrep: <rule-id>` on the line, or on the line above, and say why.
