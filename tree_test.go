package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests run against SQLite always, and also against PostgreSQL when
// TEST_DATABASE_URL points at an empty database you don't mind being wiped.
func testDatabases(t *testing.T) map[string]string {
	dbs := map[string]string{"sqlite": "sqlite:" + filepath.Join(t.TempDir(), "test.db")}
	if pg := os.Getenv("TEST_DATABASE_URL"); pg != "" {
		dbs["postgres"] = pg
	}
	return dbs
}

func newTestServer(t *testing.T, dbURL string, auth *AuthConfig) (*App, *httptest.Server) {
	t.Helper()
	ctx := context.Background()
	db, err := openDB(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	if db.dialect == dialectPostgres {
		for _, tbl := range []string{"sessions", "user_identities", "users", "nodes", "tree_versions", "schema_migrations"} {
			if _, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS "+tbl+" CASCADE"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if auth == nil {
		auth = authConfigFor(authModeProxy)
	}
	app, err := newApp(db, auth)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.routes())
	t.Cleanup(func() { app.broker.Close(); srv.Close(); db.Close() })
	return app, srv
}

type client struct {
	t    *testing.T
	base string
	http *http.Client
	hdr  http.Header
}

func newClient(t *testing.T, base string) *client {
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: base, http: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, hdr: http.Header{}}
	// Signed in through the (default, proxy-mode) test server as tester@.
	c.hdr.Set("X-Forwarded-User", "tester@example.com")
	c.do("GET", "/api/me", "") // also picks up the CSRF cookie
	return c
}

func (c *client) csrf() string {
	req, _ := http.NewRequest("GET", c.base, nil)
	for _, ck := range c.http.Jar.Cookies(req.URL) {
		if ck.Name == csrfCookieName {
			return ck.Value
		}
	}
	return ""
}

func (c *client) do(method, path, body string) (int, string) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.base+path, strings.NewReader(body))
	for k, v := range c.hdr {
		req.Header[k] = v
	}
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", c.csrf())
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

type treeResp struct {
	Version int64  `json:"version"`
	Nodes   []Node `json:"nodes"`
}

func (c *client) tree(path string) treeResp {
	c.t.Helper()
	code, body := c.do("GET", path, "")
	if code != 200 {
		c.t.Fatalf("GET %s = %d %s", path, code, body)
	}
	var tr treeResp
	if err := json.Unmarshal([]byte(body), &tr); err != nil {
		c.t.Fatal(err)
	}
	return tr
}

func find(nodes []Node, id string) *Node {
	for i := range nodes {
		if nodes[i].ID == id {
			return &nodes[i]
		}
	}
	return nil
}

func TestOpsChangesAndFieldMerge(t *testing.T) {
	for name, url := range testDatabases(t) {
		t.Run(name, func(t *testing.T) {
			_, srv := newTestServer(t, url, nil)
			c := newClient(t, srv.URL)

			if tr := c.tree("/api/tree"); len(tr.Nodes) != 1 || tr.Nodes[0].ID != "r" || tr.Version != 0 {
				t.Fatalf("fresh tree = %+v", tr)
			}
			code, body := c.do("POST", "/api/ops", `{"ops":[
				{"op":"put","id":"a","f":{"p":"r","r":1,"t":"Home","col":"teal","u":1700000000000}},
				{"op":"put","id":"b","f":{"p":"a","r":1,"t":"Fix tap","due":"2026-12-10","h":1.5,"e":"med","x":false}}]}`)
			if code != 200 || !strings.Contains(body, `"version":1`) {
				t.Fatalf("ops = %d %s", code, body)
			}
			// Two devices change different fields of the same item: both stick.
			c.do("POST", "/api/ops", `{"ops":[{"op":"put","id":"b","f":{"x":true}}]}`)
			c.do("POST", "/api/ops", `{"ops":[{"op":"put","id":"b","f":{"t":"Fix bathroom tap"}}]}`)
			// Choosing a colour is its own field too: it doesn't touch the text.
			c.do("POST", "/api/ops", `{"ops":[{"op":"put","id":"a","f":{"col":"rose"}}]}`)
			if a := find(c.tree("/api/tree").Nodes, "a"); a == nil || a.Col != "rose" || a.T != "Home" {
				t.Fatalf("coloured node = %+v", a)
			}
			b := find(c.tree("/api/tree").Nodes, "b")
			if b == nil || !b.X || b.T != "Fix bathroom tap" || b.Due != "2026-12-10" || b.H != 1.5 || b.E != "med" || *b.P != "a" {
				t.Fatalf("merged node = %+v", b)
			}
			ch := c.tree("/api/changes?since=1")
			if ch.Version != 4 || len(ch.Nodes) != 2 {
				t.Fatalf("changes since 1 = %+v", ch)
			}
		})
	}
}

func TestDeleteWinsAndTombstones(t *testing.T) {
	for name, url := range testDatabases(t) {
		t.Run(name, func(t *testing.T) {
			_, srv := newTestServer(t, url, nil)
			c := newClient(t, srv.URL)
			c.do("POST", "/api/ops", `{"ops":[{"op":"put","id":"a","f":{"p":"r","t":"Temp"}}]}`)
			c.do("POST", "/api/ops", `{"ops":[{"op":"del","id":"a"}]}`)
			c.do("POST", "/api/ops", `{"ops":[{"op":"put","id":"a","f":{"t":"late edit"}}]}`)
			if find(c.tree("/api/tree").Nodes, "a") != nil {
				t.Fatal("deleted node came back after a later edit")
			}
			ch := c.tree("/api/changes?since=1")
			if n := find(ch.Nodes, "a"); n == nil || !n.Del || n.T != "Temp" {
				t.Fatalf("tombstone = %+v", n)
			}
		})
	}
}

func TestValidation(t *testing.T) {
	_, srv := newTestServer(t, testDatabases(t)["sqlite"], nil)
	c := newClient(t, srv.URL)
	bad := []string{
		`{"ops":[{"op":"put","id":"bad id","f":{"t":"x"}}]}`,
		`{"ops":[{"op":"put","id":"a","f":{"e":"extreme"}}]}`,
		`{"ops":[{"op":"put","id":"a","f":{"due":"next week"}}]}`,
		`{"ops":[{"op":"put","id":"a","f":{"p":"a"}}]}`,
		`{"ops":[{"op":"put","id":"r","f":{"p":"a"}}]}`,
		`{"ops":[{"op":"del","id":"r"}]}`,
		`{"ops":[{"op":"put","id":"a","f":{"color":"red"}}]}`,
		`{"ops":[{"op":"put","id":"a","f":{"col":"#ff0000"}}]}`,
		`{"ops":[{"op":"put","id":"a","f":{"col":"Teal"}}]}`,
		`{"ops":[{"op":"put","id":"a","f":{"col":"averyveryverylongname"}}]}`,
		`{"ops":[{"op":"put","id":"a","f":{"col":1}}]}`,
		`{"ops":[{"op":"move","id":"a"}]}`,
	}
	for _, body := range bad {
		if code, resp := c.do("POST", "/api/ops", body); code != 400 {
			t.Errorf("%s = %d %s, want 400", body, code, resp)
		}
	}
}

func TestCSRFRequired(t *testing.T) {
	_, srv := newTestServer(t, testDatabases(t)["sqlite"], nil)
	resp, err := http.Post(srv.URL+"/api/ops", "application/json", strings.NewReader(`{"ops":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF token = %d, want 403", resp.StatusCode)
	}
}

func TestProxyAuth(t *testing.T) {
	auth := &AuthConfig{Mode: authModeProxy, ProxyAuthHeader: "X-Forwarded-User", AllowedEmails: map[string]struct{}{"will@example.com": {}}, AllowedDomains: map[string]struct{}{}}
	_, srv := newTestServer(t, testDatabases(t)["sqlite"], auth)

	anon := newClient(t, srv.URL)
	anon.hdr.Del("X-Forwarded-User")
	if code, _ := anon.do("GET", "/api/tree", ""); code != 401 {
		t.Fatalf("no header = %d, want 401", code)
	}
	eve := newClient(t, srv.URL)
	eve.hdr.Set("X-Forwarded-User", "eve@example.com")
	if code, _ := eve.do("GET", "/api/tree", ""); code != 401 {
		t.Fatalf("not allowed = %d, want 401", code)
	}
	will := newClient(t, srv.URL)
	will.hdr.Set("X-Forwarded-User", "Will@Example.com")
	if code, body := will.do("GET", "/api/me", ""); code != 200 || !strings.Contains(body, `"email":"will@example.com"`) {
		t.Fatalf("allowed = %d %s", code, body)
	}
	if code, _ := will.do("POST", "/api/ops", `{"ops":[{"op":"put","id":"a","f":{"p":"r","t":"x"}}]}`); code != 200 {
		t.Fatalf("allowed write = %d", code)
	}
	if code, _ := anon.do("GET", "/healthz", ""); code != 200 {
		t.Fatalf("healthz = %d", code)
	}
}

func TestOAuthSessionAndLogout(t *testing.T) {
	auth := &AuthConfig{Mode: authModeOAuth, SessionCookieName: "ALTITUDE_session", CookieSecure: "false",
		PublicURL: "http://example.test", SessionSecret: strings.Repeat("s", 32),
		AllowedEmails: map[string]struct{}{"will@example.com": {}}, AllowedDomains: map[string]struct{}{},
		GitHub: OAuthProviderConfig{ClientID: "id", ClientSecret: "secret"}}
	app, srv := newTestServer(t, testDatabases(t)["sqlite"], auth)

	c := newClient(t, srv.URL)
	if code, _ := c.do("GET", "/", ""); code != http.StatusFound {
		t.Fatalf("signed-out page = %d, want redirect to login", code)
	}
	if code, _ := c.do("GET", "/api/tree", ""); code != 401 {
		t.Fatalf("signed-out api = %d, want 401", code)
	}

	// Stand in for a finished GitHub callback.
	user, err := app.upsertAuthenticatedUser(context.Background(), AuthenticatedIdentity{Provider: "github", ProviderSubject: "42", ProviderLogin: "will", Email: "will@example.com", DisplayName: "Will"})
	if err != nil {
		t.Fatal(err)
	}
	token, expires, err := app.createSession(context.Background(), user.ID)
	if err != nil || time.Until(expires) < 24*time.Hour {
		t.Fatalf("session: %v %v", err, expires)
	}
	u, _ := http.NewRequest("GET", srv.URL, nil)
	c.http.Jar.SetCookies(u.URL, []*http.Cookie{{Name: "ALTITUDE_session", Value: token, Path: "/"}})

	if code, body := c.do("GET", "/api/me", ""); code != 200 || !strings.Contains(body, `"name":"Will"`) {
		t.Fatalf("signed-in me = %d %s", code, body)
	}
	if code, _ := c.do("GET", "/", ""); code != 200 {
		t.Fatalf("signed-in page = %d", code)
	}
	// Sign out: the form posts _csrf.
	req, _ := http.NewRequest("POST", srv.URL+"/logout", strings.NewReader("_csrf="+c.csrf()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("logout = %d", resp.StatusCode)
	}
	c.http.Jar.SetCookies(u.URL, []*http.Cookie{{Name: "ALTITUDE_session", Value: token, Path: "/"}})
	if code, _ := c.do("GET", "/api/me", ""); code != 401 {
		t.Fatalf("old session after logout = %d, want 401", code)
	}
}

func TestEventsAnnounceNewVersions(t *testing.T) {
	_, srv := newTestServer(t, testDatabases(t)["sqlite"], nil)
	c := newClient(t, srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/events", nil)
	req.Header.Set("X-Forwarded-User", "tester@example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 256)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "data: 0") {
		t.Fatalf("first event = %q", buf[:n])
	}
	c.do("POST", "/api/ops", `{"ops":[{"op":"put","id":"a","f":{"p":"r","t":"x"}}]}`)
	n, _ = resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "data: 1") {
		t.Fatalf("after write = %q", buf[:n])
	}
}

func TestRebindSQLite(t *testing.T) {
	d := &DB{dialect: dialectSQLite}
	if got := d.rebind("SELECT $2, $1, $2"); got != "SELECT ?2, ?1, ?2" {
		t.Fatalf("rebind = %q", got)
	}
	p := &DB{dialect: dialectPostgres}
	if got := p.rebind("SELECT $1"); got != "SELECT $1" {
		t.Fatalf("postgres rebind changed the query: %q", got)
	}
}
