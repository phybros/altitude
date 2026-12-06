package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func devConfig() *AuthConfig {
	return &AuthConfig{Mode: authModeDev, DevUser: "will@example.com"}
}

func TestDevModeConfig(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", "dev")
	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("dev mode without ALTITUDE_DEV_USER was accepted")
	}
	t.Setenv("ALTITUDE_DEV_USER", "not an email")
	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("dev mode with an invalid ALTITUDE_DEV_USER was accepted")
	}
	t.Setenv("ALTITUDE_DEV_USER", "Will@Example.com")
	cfg, err := LoadAuthConfigFromEnv()
	if err != nil {
		t.Fatalf("dev mode with a valid user: %v", err)
	}
	if cfg.DevUser != "will@example.com" {
		t.Fatalf("DevUser = %q, want it normalised", cfg.DevUser)
	}
}

func TestDevModeOnlyListensOnThisComputer(t *testing.T) {
	ok := []string{"127.0.0.1:8080", "localhost:8080", "LOCALHOST:1", "[::1]:8080", "127.0.0.2:9000"}
	refused := []string{":8080", "0.0.0.0:8080", "[::]:8080", "192.168.1.20:8080", "10.0.0.1:80", "example.com:8080", "localhost.example.com:8080", "8080"}
	for _, addr := range ok {
		if err := checkLoopbackListenAddr(addr); err != nil {
			t.Errorf("%s refused: %v", addr, err)
		}
	}
	for _, addr := range refused {
		if err := checkLoopbackListenAddr(addr); err == nil {
			t.Errorf("%s accepted; dev mode must not listen where other machines can reach it", addr)
		}
	}
	t.Setenv("LISTEN_ADDR", "")
	if got := listenAddr(authModeDev); got != "127.0.0.1:8080" {
		t.Errorf("default dev listen address = %q, want 127.0.0.1:8080", got)
	}
}

func TestDevModeSignsInRequestsFromThisComputer(t *testing.T) {
	for dbName := range testDatabases(t) {
		t.Run(dbName, func(t *testing.T) {
			app, srv := newTestServer(t, testDatabases(t)[dbName], devConfig())
			c := newClient(t, srv.URL)
			c.hdr.Del("X-Forwarded-User") // dev mode needs no credentials from the browser
			if code, body := c.do("GET", "/api/me", ""); code != 200 || !strings.Contains(body, `"email":"will@example.com"`) || !strings.Contains(body, `"mode":"dev"`) {
				t.Fatalf("/api/me = %d %s", code, body)
			}
			c.mustOps(`{"ops":[{"op":"put","id":"a","f":{"p":"r","t":"made in dev"}}]}`)

			// Same email, same account: the tree is still there if you later
			// sign in for real (here: through the proxy).
			app.auth = authConfigFor(authModeProxy)
			real := signIn(t, app, srv.URL, authModeProxy, "will@example.com")
			if got := texts(real.tree("/api/tree").Nodes); got["a"] != "made in dev" {
				t.Fatalf("same email via proxy sees %v", got)
			}
			other := signIn(t, app, srv.URL, authModeProxy, "someone@example.com")
			if got := texts(other.tree("/api/tree").Nodes); len(got) != 1 {
				t.Fatalf("another user sees the dev user's tree: %v", got)
			}
		})
	}
}

func TestDevModeRefusesOtherHostNames(t *testing.T) {
	app, srv := newTestServer(t, testDatabases(t)["sqlite"], devConfig())
	owner := newClient(t, srv.URL)
	owner.mustOps(`{"ops":[{"op":"put","id":"a","f":{"p":"r","t":"WILL-SECRET"}}]}`)

	// A page on another domain that resolves to 127.0.0.1 (DNS rebinding)
	// reaches the right socket but sends its own name as Host.
	for _, host := range []string{"evil.example", "evil.example:8080", "localhost.evil.example", "127.0.0.1.nip.io", "192.168.1.20:8080"} {
		for _, path := range []string{"/", "/api/me", "/api/tree", "/api/changes?since=0", "/api/events"} {
			req, _ := http.NewRequest("GET", srv.URL+path, nil)
			req.Host = host
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4096)
			n, _ := resp.Body.Read(buf)
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("Host %s %s = %d, want 401", host, path, resp.StatusCode)
			}
			if strings.Contains(string(buf[:n]), "WILL-SECRET") {
				t.Errorf("Host %s %s leaked data", host, path)
			}
		}
	}
	// Names for this computer still work.
	for _, host := range []string{"localhost", "LOCALHOST:8080", "127.0.0.1", "[::1]:8080"} {
		req, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("Host %s = %d, want 200", host, resp.StatusCode)
		}
	}
	_ = app
}

func TestDevModeRefusesOtherMachines(t *testing.T) {
	app, _ := newTestServer(t, testDatabases(t)["sqlite"], devConfig())
	handler := app.routes()
	for _, remote := range []string{"192.168.1.50:51000", "10.0.0.7:40000", "203.0.113.9:1234", "[2001:db8::1]:443", "not-an-address"} {
		for _, path := range []string{"/", "/api/me", "/api/tree"} {
			req := httptest.NewRequest("GET", path, nil)
			req.Host = "localhost:8080" // even with the right Host
			req.RemoteAddr = remote
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("remote %s %s = %d, want 401", remote, path, rec.Code)
			}
		}
	}
	req := httptest.NewRequest("GET", "/api/me", nil)
	req.Host = "localhost:8080"
	req.RemoteAddr = "127.0.0.1:50000"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("loopback request = %d, want 200", rec.Code)
	}
}
