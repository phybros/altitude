# Altitude

A self-hosted outliner that works like a spreadsheet. Every item can nest,
fold and be zoomed into. Any item can have its own due date, hours and
energy, and parent items show progress (percent done) and an overdue count
for what's inside them. Zoom all the way out to see the state of everything
at once.

It is a single Go binary. The binary serves the web app and stores the tree in
**SQLite** or **PostgreSQL**. Open it on several devices and edits sync live.

## Quick start

There is no anonymous access, so the server needs an auth mode before it will
start (see [Authentication](#authentication)). To try it on your own computer:

```sh
go mod tidy          # first time only: fetches the two drivers and writes go.sum
go build
ALTITUDE_AUTH_MODE=dev ALTITUDE_DEV_USER=you@example.com ./altitude
# SQLite file ./altitude.db, http://localhost:8080, signed in as you@example.com
```

On a server, use `proxy` or `oauth` instead:

```sh
ALTITUDE_AUTH_MODE=proxy ALTITUDE_ALLOWED_EMAILS=you@example.com ./altitude
```

PostgreSQL:

```sh
DATABASE_URL='postgres://altitude:altitude@localhost:5432/ALTITUDE?sslmode=disable' ./altitude
```

Docker (SQLite in a volume; set your email in `docker-compose.yml` first):

```sh
docker compose up -d
```

`docker-compose.yml` has a commented-out PostgreSQL service if you'd rather
use that.

Or run the published image (built for `linux/amd64` and `linux/arm64` on
every release:

```sh
docker run -d --name altitude -p 8080:8080 -v altitude-data:/data \
  -e ALTITUDE_AUTH_MODE=proxy -e ALTITUDE_ALLOWED_EMAILS=you@example.com \
  ghcr.io/phybros/altitude:latest
```

Tags: `latest` and `X.Y.Z` / `X.Y` / `X` follow releases; the exact git tag
(`vX.Y.Z`) is published too. In `docker-compose.yml`, swap `build: .` for
`image: ghcr.io/phybros/altitude:latest` to use it there.

Building needs a C compiler, because the SQLite driver (`mattn/go-sqlite3`)
uses cgo. The Dockerfile builds a fully static binary on a distroless base.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `LISTEN_ADDR` | `:8080` | HTTP listen address. |
| `DATABASE_URL` | `sqlite:altitude.db` | `postgres://…` / `postgresql://…` for PostgreSQL; `sqlite:path`, `sqlite://path` or a bare path for SQLite. |

The schema is created on first start from `migrations/`, written once in SQL
that runs on both databases. Add numbered files there for future changes.

## Authentication

Authentication works like
[Inventorio](https://github.com/phybros/inventorio)'s, except there is **no
anonymous or disabled mode**. `ALTITUDE_AUTH_MODE` must be `proxy`, `oauth`
or (on your own computer only) `dev`, or the server refuses to start.

Without a signed-in, allowed user, every request gets a 401 (or, for the page
in OAuth mode, a redirect to sign in). The only routes open to everyone are
`/healthz` (answers `ok`), the sign-in page, and the OAuth start/callback
routes. Data routes also refuse to run without a user, as a second safety
net.

### Reverse proxy

Proxy mode trusts an upstream proxy to authenticate the user. The proxy sends
the authenticated user's email in `X-Forwarded-User` by default.

```sh
ALTITUDE_AUTH_MODE=proxy
ALTITUDE_ALLOWED_EMAILS=you@example.com
```

Set `ALTITUDE_PROXY_AUTH_HEADER` if your proxy uses a different header. For
example, with Cloudflare Access:

```sh
ALTITUDE_PROXY_AUTH_HEADER=cf-access-authenticated-user-email
```

Only use proxy mode when Altitude is not directly reachable by clients.
Configure the proxy to strip any client-supplied copy of the header before it
sets the trusted value. A request without an allowed email gets a 401 (only
`/healthz` is open). Make sure the proxy also covers `/api/events`, which is
a long-lived streaming request.

### Dev (this computer only)

For running it on your own machine without a proxy or OAuth app. Every request
is signed in as one named user, so it is still never anonymous:

```sh
ALTITUDE_AUTH_MODE=dev
ALTITUDE_DEV_USER=you@example.com
```

It is locked to the computer it runs on, three ways:

- The server only starts if `LISTEN_ADDR` is a loopback address
  (`127.0.0.1`, `localhost` or `[::1]`, any port). Dev mode defaults to
  `127.0.0.1:8080`, and `:8080`, `0.0.0.0` or a LAN address are refused. After
  binding it checks the real address again.
- Requests must come from a loopback address.
- The browser must have used `localhost` or a loopback IP as the host name.
  This blocks DNS rebinding, where a web page points its own domain at
  127.0.0.1 to reach local servers.

Dev mode can't be used inside the Docker image, because a container has to
listen on all interfaces for port mapping. The dev user is a normal account
keyed by email, so signing in with the same email through the proxy or OAuth
later opens the same tree.

### OAuth

GitHub and Google are supported. Configure at least one provider, set a public
URL, and restrict users with allowed emails or domains.

```sh
ALTITUDE_AUTH_MODE=oauth
ALTITUDE_PUBLIC_URL=https://atlas.example.com
ALTITUDE_SESSION_SECRET=$(openssl rand -base64 32)
ALTITUDE_GITHUB_CLIENT_ID=…
ALTITUDE_GITHUB_CLIENT_SECRET=…
ALTITUDE_ALLOWED_EMAILS=you@example.com
```

Callback URLs: `https://atlas.example.com/auth/github/callback` and
`https://atlas.example.com/auth/google/callback`.

| Variable | Default | Description |
| --- | --- | --- |
| `ALTITUDE_AUTH_MODE` | **required** | `proxy`, `oauth`, or `dev` (this computer only). |
| `ALTITUDE_DEV_USER` | unset | Required for dev mode: the email everyone on this computer is signed in as. |
| `ALTITUDE_PUBLIC_URL` | unset | Required for OAuth. Used to build redirect URLs. |
| `ALTITUDE_SESSION_SECRET` | unset | Required for OAuth. At least 32 characters. |
| `ALTITUDE_GITHUB_CLIENT_ID` / `_SECRET` | unset | GitHub OAuth app. |
| `ALTITUDE_GOOGLE_CLIENT_ID` / `_SECRET` | unset | Google OAuth client. |
| `ALTITUDE_ALLOWED_EMAILS` | unset | Comma-separated email allowlist. |
| `ALTITUDE_ALLOWED_DOMAINS` | unset | Comma-separated domain allowlist. |
| `ALTITUDE_AUTH_ALLOW_ALL_USERS` | `false` | Allow any authenticated OAuth or proxy user. |
| `ALTITUDE_PROXY_AUTH_HEADER` | `X-Forwarded-User` | Header trusted in proxy mode. |
| `ALTITUDE_SESSION_COOKIE_NAME` | `ALTITUDE_session` | Session cookie name. |
| `ALTITUDE_COOKIE_SECURE` | `auto` | `auto`, `true`, or `false`. |

Sessions last 30 days and are stored hashed in the database. Writes are
CSRF-protected with a double-submit cookie.

### Each user has their own tree

Every signed-in user gets a separate, private tree. A user is identified by
email, so the same person signing in through the proxy, GitHub or Google
lands on the same tree. Items, change counters and live updates are all kept
per user: nobody can read, change, delete or be notified about anyone else's
items.

## How sync works

- Each item is one row in `nodes`. Siblings are ordered by a fractional rank
  (`pos`), so moving an item rewrites only that item.
- The page sends **only the fields that changed** (`POST /api/ops`). Two
  devices editing different fields of the same item both keep their change.
  If both edit the same field, the later save wins.
- Every write bumps a tree version. The page holds open
  `GET /api/events` (Server-Sent Events), and when the version moves it pulls
  `GET /api/changes?since=N`. It also re-checks every minute and when the tab
  comes back into view.
- Deletes leave a tombstone, so offline devices learn about them later. A
  delete wins over a later edit of the same item.
- Edits are kept in the browser too, so the page opens instantly and keeps
  working offline. Changes sync when the server is reachable again.
- On a phone, changes from other devices wait until you finish the line you're
  typing, because redrawing under the keyboard can close it. With a keyboard
  and mouse they apply live and your cursor stays put.

In the browser, each user's copy is cached under their own key and cleared
when they sign out, so a shared computer never shows or uploads one person's
tree into another's account.

Live updates are pushed by the process that took the write, so run **one
instance**. More instances would still converge through the once-a-minute
re-check, just more slowly.

## API

| Method | Path | |
| --- | --- | --- |
| GET | `/api/tree` | All live items plus the current version. |
| GET | `/api/changes?since=N` | Items changed after version N, deletes included. |
| POST | `/api/ops` | `{"ops":[{"op":"put","id":"…","f":{"t":"New text","x":true}},{"op":"del","id":"…"}]}` |
| GET | `/api/events` | SSE stream of `event: v` with the latest version. |
| GET | `/api/me` | Auth mode and signed-in user. |
| GET | `/healthz` | Database check, always unauthenticated. |

Field keys: `p` parent id, `r` rank, `t` text, `x` done, `c` collapsed,
`due` (YYYY-MM-DD), `h` hours, `e` energy (`low`/`med`/`high`), `n` notes,
`col` colour (a palette name such as `teal`, or empty for automatic; the
palette is defined in the page, the server only checks for 1–16 lowercase
letters), `u` last touched (ms).

## Backups

- SQLite: copy `altitude.db` while the server is stopped, or use
  `sqlite3 altitude.db ".backup backup.db"` while it runs.
- PostgreSQL: `pg_dump`.
- The app's ⋯ menu can also copy a JSON backup or an indented text outline.

## Development

```sh
go test ./...
TEST_DATABASE_URL='postgres://…/ALTITUDE_test?sslmode=disable' go test ./...   # also runs against PostgreSQL (wipes that database)
```

`separation_test.go` checks, in both proxy and OAuth mode on both databases,
that there is no anonymous access (missing, malformed, disallowed, made-up
and expired credentials against every route) and that users are kept apart:
reads, the change feed, shared item ids, edits and deletes aimed at someone
else's items, per-user versions, live events, and one account across login
methods. `dev_test.go` checks that dev mode refuses non-loopback listen
addresses, requests from other machines, and other host names.

The whole front end is `web/index.html`, embedded into the binary.

## CI and releases

GitHub Actions (`.github/workflows/`):

- **`ci.yml`** runs on every pull request and every push to `main`: checks
  that `go.mod`/`go.sum` are tidy, `gofmt`, `go vet`, `go build`, then
  `go test -race` against SQLite and a PostgreSQL service container. Nothing
  is published.
- **`release.yml`** runs when any tag is pushed. It runs the same checks,
  then builds the Docker image for `linux/amd64` and `linux/arm64` (each on a
  native runner of that architecture, no emulation) and pushes one multi-arch
  image to `ghcr.io/phybros/<repo>`.

To cut a release:

```sh
git tag v1.2.3
git push origin v1.2.3
```

A semver tag publishes `1.2.3`, `1.2`, `1` (from 1.0 on), `latest` and
`v1.2.3`; a pre-release such as `v1.2.3-rc.1` publishes only its own tags.
Any other tag name is published as-is. The workflow uses the built-in
`GITHUB_TOKEN`, so no secrets are needed. New GHCR packages start private:
make it public under the package's settings on GitHub if you want anyone to
pull it.

