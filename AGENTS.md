# AGENTS.md

Guidance for AI coding agents (and humans) working on Altitude. Read the
README first for what the app does; this file is about how to change it
safely.

## What this is

A self-hosted outliner that works like a spreadsheet: one Go binary that serves
a single-page web app (`web/index.html`, embedded) and stores each user's tree
in SQLite or PostgreSQL. Devices sync live over Server-Sent Events.

## Layout

| Path | What it holds |
| --- | --- |
| `main.go` | Startup, routes, middleware chain, `healthcheck` subcommand, listen-address handling. |
| `db.go` | Opens SQLite or PostgreSQL from `DATABASE_URL`, rewrites placeholders, runs migrations. |
| `migrations/NNN_*.sql` | Schema. One set of files that must run unchanged on both databases. |
| `tree.go` | The tree API (`/api/tree`, `/api/changes`, `/api/ops`, `/api/events`), field validation, the per-owner event broker. |
| `auth*.go`, `handlers_auth.go`, `csrf.go` | Authentication (proxy, oauth, dev), sessions, users, CSRF. Adapted from Inventorio. |
| `web/index.html` | The entire front end: markup, CSS and JavaScript in one file. |
| `web/login.html` | Sign-in page template (OAuth). |
| `.github/workflows/` | `ci.yml` (tests on PRs and `main`, SQLite + PostgreSQL) and `release.yml` (tag push → tests → multi-arch image on GHCR). |
| `*_test.go` | Go tests. `separation_test.go` and `dev_test.go` guard the security rules below. |

## Commands

```sh
go mod tidy                     # first time: fetch drivers, write go.sum
go build ./...
go vet ./...
gofmt -l .                      # must print nothing
go test ./...                   # SQLite only
TEST_DATABASE_URL='postgres://user@localhost:5432/ALTITUDE_test?sslmode=disable' go test ./...
                                # also PostgreSQL; WIPES that database's tables

ALTITUDE_AUTH_MODE=dev ALTITUDE_DEV_USER=you@example.com go run .
                                # local run at http://localhost:8080
```

Building needs a C compiler (`mattn/go-sqlite3` uses cgo).

Before you call a change done: `gofmt -l .` is empty, `go vet ./...` passes,
and `go test ./...` passes **against both databases** if you touched SQL,
migrations, auth or the tree API.

## Rules that must not break

These are deliberate product decisions. Do not relax them, even to make a
test or a feature easier, without the maintainer explicitly asking.

1. **No anonymous access.** `ALTITUDE_AUTH_MODE` must be `proxy`, `oauth` or
   `dev`; the server refuses to start otherwise, and `newApp` refuses too. The
   only routes open without a signed-in, allowed user are listed in
   `publicAuthRoute` (`/login`, `/healthz`, the OAuth start/callback routes,
   `POST /logout`). Adding to that list needs a very good reason and a test.
   Never add a "disabled", "none" or fallback mode.
2. **Every tree query is scoped to its owner.** Every SQL statement that
   touches `nodes` or `tree_versions` must filter on `owner_id`, and the owner
   always comes from `ownerFor(r)`, which takes it from the signed-in user. Never
   read an owner id from the request body, query string or a header. `ownerFor`
   panics rather than fall back to a shared tree; keep it that way.
3. **Live events only reach the owner.** `Broker.Publish(owner, v)` must only
   notify that owner's subscribers.
4. **Dev mode is this computer only.** It must keep all three checks: loopback
   listen address (checked before and after binding), loopback remote address,
   and a localhost/loopback `Host` header (DNS-rebinding protection). Do not
   make it work in Docker or on `0.0.0.0`.
5. **Writes are CSRF-protected.** Unsafe methods need the `ALTITUDE_csrf`
   cookie echoed in `X-CSRF-Token` (the page does this) or a `_csrf` form field.
6. **A delete wins.** `put` on a tombstoned row must not resurrect it
   (`... DO UPDATE ... WHERE nodes.deleted = 0`).

If you add a route, endpoint or query, add or extend a test in
`separation_test.go` showing that anonymous callers and other users can't
reach it.

## Database conventions

- Write SQL once, with PostgreSQL-style `$1, $2` placeholders. `DB.rebind`
  turns them into SQLite's numbered `?1, ?2`, so a parameter can be reused or
  appear out of order. Always go through the `DB`/`Tx` wrappers' `ExecContext`,
  `QueryContext` and `QueryRowContext`, not the embedded `*sql.DB` methods, or
  the rewrite is skipped.
- Use only SQL both databases accept: `TEXT`, `INTEGER`, `BIGINT`,
  `DOUBLE PRECISION`; `ON CONFLICT ... DO UPDATE/NOTHING`; `RETURNING`.
  No `SERIAL`, `BOOLEAN`, `now()`, `interval` or other dialect-specific syntax.
- Booleans are `INTEGER` 0/1 (convert in Go). Timestamps are Unix milliseconds
  in `BIGINT`, set from Go (`time.Now().UnixMilli()`).
- Schema changes go in a **new** numbered file in `migrations/`. Never edit a
  migration that may have run somewhere. Each file runs in one transaction.
- SQLite is opened with one connection (`SetMaxOpenConns(1)`) and
  `_txlock=immediate`. Inside a transaction, use only the `Tx`: a second query
  on the `DB` from the same goroutine will deadlock on SQLite.

## Sync model (read before touching `tree.go` or the sync code in the page)

- One row per item, keyed `(owner_id, id)`. Item ids are made by the client
  (`[A-Za-z0-9_-]{1,64}`); the root is always `r`. Sample items use fixed ids
  (`sample1`, …) so two devices seeding a new account converge.
- Each owner has a version counter in `tree_versions`. Every `POST /api/ops`
  batch bumps it once (the row lock also orders concurrent writers on
  PostgreSQL) and stamps every row it touches with the new version.
- Clients pull `GET /api/changes?since=N`, which includes tombstones.
- `put` writes only the fields it names (per-field last-writer-wins). Keep
  that: whole-row writes would make concurrent edits on two devices clobber
  each other.
- Sibling order is a fractional rank (`pos` / `r`). The client keeps already
  ordered ranks and fills gaps, so a move rewrites only the moved item.
- Short JSON keys are part of the API: `p r t x c due h e n col u` (see README).
  Changing them means changing `fieldColumn` in `tree.go`, `FIELDS`/`rec`/
  `fromRow` in the page, and the README together.

## Front end conventions

- Everything lives in `web/index.html`; there is no build step and no
  framework. Keep it that way unless asked.
- Data is rendered by building HTML strings. **Any value from data (item text,
  notes, names, emails) must go through `esc()`** before it joins markup.
- State is one object, `S` (`S.nodes[id] = {id, k:[childIds], t, x, …}`), with a
  parent map `P` rebuilt by `reindex()`. Change state, then call `render()` and
  `save()`. Call `snap()` first for anything the user should be able to undo.
- Browser caches are per user (`LK`, `KS`, keyed by user id) and are cleared on
  sign-out. Never cache tree data under a key shared between users.
- Must work on phones: 44px touch targets, no hover-only controls, and no
  re-render under an active text field on touch devices (see `holdPull`).

## Testing

- `tree_test.go`: API behaviour, field merges, validation, CSRF, events,
  proxy and OAuth sessions.
- `separation_test.go`: no anonymous access, and users kept apart, run for
  each auth mode on each database (`forEachSetup`).
- `dev_test.go`: dev mode's listen-address, remote-address and Host checks.
- `auth_config_test.go`: configuration loading and validation.
- Test helpers: `newTestServer` (fresh database; default auth is proxy mode
  allowing `@example.com`), `newClient` (signed in as `tester@example.com`),
  `signIn(t, app, url, mode, email)` for a specific user in proxy or OAuth mode.
- Give each test its own database (`testDatabases(t)` inside the subtest).
  Sharing one across runs makes the same email look like a returning user.
- When adding a security check, prove the test can fail: break the check
  locally, watch the test fail, then restore it.

## Dependencies

Only two third-party modules: `github.com/lib/pq` and
`github.com/mattn/go-sqlite3`. Prefer the standard library (OAuth, sessions,
SSE and CSRF are all hand-written). Ask before adding a dependency.

## Style

- Go: standard `gofmt`; small focused functions; errors wrapped with context;
  log server errors with `serverError` and return a generic message to the
  client.
- Comments explain *why* (especially for security and sync decisions), not
  what the next line does.
- Keep the README in step with behaviour changes, especially configuration,
  authentication and the API.
