package main

// Tests that each signed-in user's tree is logically separate: nobody can read,
// change, delete or hear about anyone else's items, whichever way they signed in.

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"
)

var authModesUnderTest = []string{authModeProxy, authModeOAuth}

func authConfigFor(mode string) *AuthConfig {
	cfg := &AuthConfig{
		Mode:              mode,
		SessionCookieName: "ALTITUDE_session",
		CookieSecure:      "false",
		ProxyAuthHeader:   "X-Forwarded-User",
		AllowedEmails:     map[string]struct{}{},
		AllowedDomains:    map[string]struct{}{"example.com": {}},
	}
	if mode == authModeOAuth {
		cfg.PublicURL = "http://example.test"
		cfg.SessionSecret = strings.Repeat("s", 32)
		cfg.GitHub = OAuthProviderConfig{ClientID: "id", ClientSecret: "secret"}
	}
	return cfg
}

// signIn returns a client acting as the given email: a proxy header in proxy
// mode, or a real database session (as a finished GitHub login would create)
// in OAuth mode.
func signIn(t *testing.T, app *App, base, mode, email string) *client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: base, http: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, hdr: http.Header{}}
	switch mode {
	case authModeProxy:
		c.hdr.Set("X-Forwarded-User", email)
	case authModeOAuth:
		user, err := app.upsertAuthenticatedUser(context.Background(), AuthenticatedIdentity{
			Provider: "github", ProviderSubject: "gh-" + strings.ToLower(email), ProviderLogin: email, Email: email,
		})
		if err != nil {
			t.Fatal(err)
		}
		token, _, err := app.createSession(context.Background(), user.ID)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := http.NewRequest("GET", base, nil)
		jar.SetCookies(u.URL, []*http.Cookie{{Name: "ALTITUDE_session", Value: token, Path: "/"}})
	}
	if code, body := c.do("GET", "/api/me", ""); code != 200 {
		t.Fatalf("sign in %s: /api/me = %d %s", email, code, body)
	}
	return c
}

func (c *client) mustOps(body string) {
	c.t.Helper()
	if code, resp := c.do("POST", "/api/ops", body); code != 200 {
		c.t.Fatalf("POST /api/ops %s = %d %s", body, code, resp)
	}
}

func texts(nodes []Node) map[string]string {
	out := map[string]string{}
	for _, n := range nodes {
		out[n.ID] = n.T
	}
	return out
}

// forEachSetup runs a test for every database and every auth mode.
func forEachSetup(t *testing.T, fn func(t *testing.T, app *App, srv string, mode string)) {
	for dbName := range testDatabases(t) {
		for _, mode := range authModesUnderTest {
			t.Run(dbName+"/"+mode, func(t *testing.T) {
				// A fresh database for every run, so no account carries over.
				app, srv := newTestServer(t, testDatabases(t)[dbName], authConfigFor(mode))
				fn(t, app, srv.URL, mode)
			})
		}
	}
}

func TestUsersOnlySeeTheirOwnTree(t *testing.T) {
	forEachSetup(t, func(t *testing.T, app *App, srv, mode string) {
		alice := signIn(t, app, srv, mode, "alice@example.com")
		bob := signIn(t, app, srv, mode, "bob@example.com")

		alice.mustOps(`{"ops":[{"op":"put","id":"health","f":{"p":"r","r":1,"t":"Alice health"}},{"op":"put","id":"run","f":{"p":"health","r":1,"t":"Alice run"}}]}`)

		got := texts(bob.tree("/api/tree").Nodes)
		if len(got) != 1 || got["r"] != "My tree" {
			t.Fatalf("bob's fresh tree = %v, want only his own root", got)
		}
		if ch := bob.tree("/api/changes?since=0"); len(ch.Nodes) != 0 {
			t.Fatalf("bob's change feed leaked %d of alice's items: %+v", len(ch.Nodes), ch.Nodes)
		}
		if got := texts(alice.tree("/api/tree").Nodes); got["health"] != "Alice health" || got["run"] != "Alice run" {
			t.Fatalf("alice's tree = %v", got)
		}
	})
}

func TestSameItemIDsDoNotCollideAcrossUsers(t *testing.T) {
	forEachSetup(t, func(t *testing.T, app *App, srv, mode string) {
		alice := signIn(t, app, srv, mode, "alice@example.com")
		bob := signIn(t, app, srv, mode, "bob@example.com")

		// Both trees have a root called "r", and the sample uses fixed ids, so
		// equal ids across users are normal and must stay independent.
		alice.mustOps(`{"ops":[{"op":"put","id":"sample1","f":{"p":"r","r":1,"t":"Alice's item","x":true}},{"op":"put","id":"r","f":{"t":"Alice's tree"}}]}`)
		bob.mustOps(`{"ops":[{"op":"put","id":"sample1","f":{"p":"r","r":1,"t":"Bob's item"}},{"op":"put","id":"r","f":{"t":"Bob's tree"}}]}`)

		a := texts(alice.tree("/api/tree").Nodes)
		b := texts(bob.tree("/api/tree").Nodes)
		if a["sample1"] != "Alice's item" || a["r"] != "Alice's tree" {
			t.Fatalf("alice's items were overwritten: %v", a)
		}
		if b["sample1"] != "Bob's item" || b["r"] != "Bob's tree" {
			t.Fatalf("bob's items = %v", b)
		}
		if n := find(alice.tree("/api/tree").Nodes, "sample1"); n == nil || !n.X {
			t.Fatalf("alice's done flag was lost: %+v", n)
		}
	})
}

func TestUsersCannotChangeOrDeleteEachOthersItems(t *testing.T) {
	forEachSetup(t, func(t *testing.T, app *App, srv, mode string) {
		alice := signIn(t, app, srv, mode, "alice@example.com")
		bob := signIn(t, app, srv, mode, "bob@example.com")
		alice.mustOps(`{"ops":[{"op":"put","id":"secret","f":{"p":"r","r":1,"t":"Alice only","n":"private notes"}}]}`)
		before := alice.tree("/api/tree")

		// Bob targets Alice's item id every way the API allows.
		bob.mustOps(`{"ops":[{"op":"del","id":"secret"}]}`)
		bob.mustOps(`{"ops":[{"op":"put","id":"secret","f":{"t":"hijacked","n":""}}]}`)
		bob.mustOps(`{"ops":[{"op":"put","id":"child","f":{"p":"secret","t":"Bob's child of secret"}}]}`)

		after := alice.tree("/api/tree")
		n := find(after.Nodes, "secret")
		if n == nil || n.T != "Alice only" || n.N != "private notes" || n.Del {
			t.Fatalf("alice's item after bob's ops = %+v", n)
		}
		if find(after.Nodes, "child") != nil {
			t.Fatal("bob's item appeared in alice's tree")
		}
		if after.Version != before.Version {
			t.Fatalf("alice's version moved from %d to %d because of bob's writes", before.Version, after.Version)
		}
		if ch := alice.tree(fmt.Sprintf("/api/changes?since=%d", before.Version)); len(ch.Nodes) != 0 {
			t.Fatalf("alice's change feed shows bob's writes: %+v", ch.Nodes)
		}
		// Bob's delete matched nothing in his tree, and his put made his own separate item.
		if got := texts(bob.tree("/api/tree").Nodes); got["secret"] != "" && got["secret"] != "hijacked" {
			t.Fatalf("bob sees alice's text: %v", got)
		}
	})
}

func TestVersionsArePerUser(t *testing.T) {
	forEachSetup(t, func(t *testing.T, app *App, srv, mode string) {
		alice := signIn(t, app, srv, mode, "alice@example.com")
		bob := signIn(t, app, srv, mode, "bob@example.com")
		for i := 0; i < 3; i++ {
			alice.mustOps(fmt.Sprintf(`{"ops":[{"op":"put","id":"a%d","f":{"p":"r","t":"x"}}]}`, i))
		}
		bob.mustOps(`{"ops":[{"op":"put","id":"b","f":{"p":"r","t":"y"}}]}`)
		if v := alice.tree("/api/tree").Version; v != 3 {
			t.Fatalf("alice version = %d, want 3", v)
		}
		if v := bob.tree("/api/tree").Version; v != 1 {
			t.Fatalf("bob version = %d, want 1 (alice's writes must not count)", v)
		}
	})
}

func TestLiveEventsOnlyReachTheOwner(t *testing.T) {
	forEachSetup(t, func(t *testing.T, app *App, srv, mode string) {
		alice := signIn(t, app, srv, mode, "alice@example.com")
		bob := signIn(t, app, srv, mode, "bob@example.com")

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", srv+"/api/events", nil)
		for k, v := range bob.hdr {
			req.Header[k] = v
		}
		resp, err := bob.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("bob's event stream = %d", resp.StatusCode)
		}
		events := make(chan string, 16)
		go func() {
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				if strings.HasPrefix(sc.Text(), "data: ") {
					events <- strings.TrimPrefix(sc.Text(), "data: ")
				}
			}
		}()
		if first := <-events; first != "0" {
			t.Fatalf("bob's first event = %q, want 0", first)
		}

		alice.mustOps(`{"ops":[{"op":"put","id":"a","f":{"p":"r","t":"x"}}]}`)
		alice.mustOps(`{"ops":[{"op":"put","id":"a","f":{"t":"y"}}]}`)
		select {
		case v := <-events:
			t.Fatalf("bob was told about alice's write (version %s)", v)
		case <-time.After(400 * time.Millisecond):
		}

		bob.mustOps(`{"ops":[{"op":"put","id":"b","f":{"p":"r","t":"mine"}}]}`)
		select {
		case v := <-events:
			if v != "1" {
				t.Fatalf("bob's own write announced as version %s, want 1", v)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("bob was not told about his own write")
		}
	})
}

func TestSameEmailIsOneAccountAcrossLoginMethods(t *testing.T) {
	for dbName, url := range testDatabases(t) {
		t.Run(dbName, func(t *testing.T) {
			app, srv := newTestServer(t, url, authConfigFor(authModeOAuth))
			viaGitHub := signIn(t, app, srv.URL, authModeOAuth, "will@example.com")
			viaGitHub.mustOps(`{"ops":[{"op":"put","id":"a","f":{"p":"r","t":"made on GitHub login"}}]}`)

			// The same person later arrives through the proxy, with different case.
			app.auth = authConfigFor(authModeProxy)
			viaProxy := signIn(t, app, srv.URL, authModeProxy, "Will@Example.com")
			if got := texts(viaProxy.tree("/api/tree").Nodes); got["a"] != "made on GitHub login" {
				t.Fatalf("same email via proxy sees %v", got)
			}
			other := signIn(t, app, srv.URL, authModeProxy, "will2@example.com")
			if got := texts(other.tree("/api/tree").Nodes); len(got) != 1 {
				t.Fatalf("a different email sees %v", got)
			}
		})
	}
}

func TestNoAnonymousAccess(t *testing.T) {
	forEachSetup(t, func(t *testing.T, app *App, srv, mode string) {
		alice := signIn(t, app, srv, mode, "alice@example.com")
		alice.mustOps(`{"ops":[{"op":"put","id":"secret","f":{"p":"r","t":"ALICE-SECRET","n":"ALICE-NOTES"}}]}`)

		// Expired session for alice (OAuth only).
		var expired string
		if mode == authModeOAuth {
			user, _ := app.upsertAuthenticatedUser(context.Background(), AuthenticatedIdentity{Provider: "github", ProviderSubject: "gh-alice@example.com", Email: "alice@example.com"})
			token, _, err := app.createSession(context.Background(), user.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := app.db.ExecContext(context.Background(), `UPDATE sessions SET expires_at = 1 WHERE token_hash = $1`, hashSessionToken(token)); err != nil {
				t.Fatal(err)
			}
			expired = token
		}

		type caller struct {
			name    string
			header  string
			cookie  string
			skipFor string
		}
		callers := []caller{
			{name: "no credentials"},
			{name: "empty proxy header", header: " ", skipFor: authModeOAuth},
			{name: "not an email", header: "alice", skipFor: authModeOAuth},
			{name: "email outside the allowlist", header: "eve@evil.test", skipFor: authModeOAuth},
			{name: "two emails in one header", header: "eve@evil.test, alice@example.com", skipFor: authModeOAuth},
			{name: "proxy header in OAuth mode", header: "alice@example.com", skipFor: authModeProxy},
			{name: "made-up session", cookie: "not-a-real-session", skipFor: authModeProxy},
			{name: "expired session", cookie: expired, skipFor: authModeProxy},
		}
		requests := []struct{ method, path string }{
			{"GET", "/"},
			{"GET", "/api/me"},
			{"GET", "/api/tree"},
			{"GET", "/api/changes?since=0"},
			{"GET", "/api/events"},
			{"POST", "/api/ops"},
			{"GET", "/no-such-page"},
		}
		for _, c := range callers {
			if c.skipFor == mode {
				continue
			}
			jar, _ := cookiejar.New(nil)
			anon := &client{t: t, base: srv, http: &http.Client{Jar: jar, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, hdr: http.Header{}}
			anon.do("GET", "/login", "") // public page; gives the caller a valid CSRF cookie
			if c.header != "" {
				anon.hdr.Set("X-Forwarded-User", c.header)
			}
			if c.cookie != "" {
				u, _ := http.NewRequest("GET", srv, nil)
				jar.SetCookies(u.URL, []*http.Cookie{{Name: "ALTITUDE_session", Value: c.cookie, Path: "/"}})
			}
			for _, rq := range requests {
				body := ""
				if rq.method == "POST" {
					body = `{"ops":[{"op":"put","id":"secret","f":{"t":"overwritten"}}]}`
				}
				code, resp := anon.do(rq.method, rq.path, body)
				allowed := code == http.StatusUnauthorized || (code == http.StatusFound && mode == authModeOAuth && !strings.HasPrefix(rq.path, "/api/"))
				if !allowed {
					t.Errorf("%s: %s %s = %d, want 401 (or a redirect to sign in)", c.name, rq.method, rq.path, code)
				}
				if strings.Contains(resp, "ALICE") {
					t.Errorf("%s: %s %s leaked alice's data", c.name, rq.method, rq.path)
				}
			}
		}
		if got := texts(alice.tree("/api/tree").Nodes); got["secret"] != "ALICE-SECRET" {
			t.Fatalf("anonymous writes changed alice's item: %v", got)
		}

		// The only open routes reveal nothing.
		open := &client{t: t, base: srv, http: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, hdr: http.Header{}}
		if code, body := open.do("GET", "/healthz", ""); code != 200 || body != "ok\n" {
			t.Fatalf("/healthz = %d %q", code, body)
		}
		if _, body := open.do("GET", "/login", ""); strings.Contains(body, "ALICE") {
			t.Fatal("/login leaked data")
		}
	})
}

func TestAppRefusesToRunWithoutAuthentication(t *testing.T) {
	db, err := openDB(context.Background(), testDatabases(t)["sqlite"])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, cfg := range []*AuthConfig{nil, {}, {Mode: "disabled"}} {
		if _, err := newApp(db, cfg); err == nil {
			t.Fatalf("newApp(%+v) succeeded without authentication", cfg)
		}
	}
}
