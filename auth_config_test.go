package main

import "testing"

func TestAuthModeIsRequired(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_ALLOWED_EMAILS", "you@example.com")

	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("LoadAuthConfigFromEnv() with no ALTITUDE_AUTH_MODE succeeded; anonymous access must be impossible")
	}
}

func TestDisabledModeIsRejected(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", "disabled")
	t.Setenv("ALTITUDE_ALLOWED_EMAILS", "you@example.com")

	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("ALTITUDE_AUTH_MODE=disabled was accepted")
	}
}

func TestLoadAuthConfigRejectsInvalidMode(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", "password")

	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("LoadAuthConfigFromEnv() error = nil, want error")
	}
}

func TestOAuthRequiresProviderAndAllowlist(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", authModeOAuth)
	t.Setenv("ALTITUDE_PUBLIC_URL", "https://inventory.example.com")
	t.Setenv("ALTITUDE_SESSION_SECRET", strongSessionSecret())

	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("LoadAuthConfigFromEnv() error = nil, want error")
	}

	t.Setenv("ALTITUDE_GITHUB_CLIENT_ID", "id")
	t.Setenv("ALTITUDE_GITHUB_CLIENT_SECRET", "secret")
	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("LoadAuthConfigFromEnv() without allowlist error = nil, want error")
	}
}

func TestOAuthAcceptsCompleteProviderAndAllowlist(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", authModeOAuth)
	t.Setenv("ALTITUDE_PUBLIC_URL", "https://inventory.example.com")
	t.Setenv("ALTITUDE_SESSION_SECRET", strongSessionSecret())
	t.Setenv("ALTITUDE_GITHUB_CLIENT_ID", "id")
	t.Setenv("ALTITUDE_GITHUB_CLIENT_SECRET", "secret")
	t.Setenv("ALTITUDE_ALLOWED_EMAILS", " Alice@Example.com ")

	cfg, err := LoadAuthConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadAuthConfigFromEnv() error = %v", err)
	}
	if !cfg.EmailAllowed("alice@example.com") {
		t.Fatal("EmailAllowed returned false for case-insensitive allowed email")
	}
}

func TestPartialProviderConfigFails(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", authModeOAuth)
	t.Setenv("ALTITUDE_PUBLIC_URL", "https://inventory.example.com")
	t.Setenv("ALTITUDE_SESSION_SECRET", strongSessionSecret())
	t.Setenv("ALTITUDE_GITHUB_CLIENT_ID", "id")
	t.Setenv("ALTITUDE_ALLOWED_DOMAINS", "example.com")

	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("LoadAuthConfigFromEnv() error = nil, want error")
	}
}

func TestDomainAllowlistIsCaseInsensitive(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", authModeProxy)
	t.Setenv("ALTITUDE_ALLOWED_DOMAINS", "Example.COM")

	cfg, err := LoadAuthConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadAuthConfigFromEnv() error = %v", err)
	}
	if !cfg.EmailAllowed("ALICE@example.com") {
		t.Fatal("EmailAllowed returned false for allowed domain")
	}
	if cfg.ProxyAuthHeader != defaultProxyAuthHeader {
		t.Fatalf("ProxyAuthHeader = %q, want %q", cfg.ProxyAuthHeader, defaultProxyAuthHeader)
	}
}

func TestProxyAuthHeaderCanBeConfigured(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", authModeProxy)
	t.Setenv("ALTITUDE_ALLOWED_DOMAINS", "example.com")
	t.Setenv("ALTITUDE_PROXY_AUTH_HEADER", "cf-access-authenticated-user-email")

	cfg, err := LoadAuthConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadAuthConfigFromEnv() error = %v", err)
	}
	if cfg.ProxyAuthHeader != "cf-access-authenticated-user-email" {
		t.Fatalf("ProxyAuthHeader = %q", cfg.ProxyAuthHeader)
	}
}

func TestProxyAuthHeaderRejectsInvalidName(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", authModeProxy)
	t.Setenv("ALTITUDE_ALLOWED_DOMAINS", "example.com")
	t.Setenv("ALTITUDE_PROXY_AUTH_HEADER", "bad header")

	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("LoadAuthConfigFromEnv() error = nil, want error")
	}
}

func TestOAuthRejectsWeakSessionSecret(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", authModeOAuth)
	t.Setenv("ALTITUDE_PUBLIC_URL", "https://inventory.example.com")
	t.Setenv("ALTITUDE_SESSION_SECRET", "short-secret")
	t.Setenv("ALTITUDE_GITHUB_CLIENT_ID", "id")
	t.Setenv("ALTITUDE_GITHUB_CLIENT_SECRET", "secret")
	t.Setenv("ALTITUDE_ALLOWED_EMAILS", "alice@example.com")

	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("LoadAuthConfigFromEnv() error = nil, want error")
	}
}

func TestInvalidAllowlistEntriesFail(t *testing.T) {
	clearAuthEnv(t)
	t.Setenv("ALTITUDE_AUTH_MODE", authModeProxy)
	t.Setenv("ALTITUDE_ALLOWED_DOMAINS", "https://example.com")

	if _, err := LoadAuthConfigFromEnv(); err == nil {
		t.Fatal("LoadAuthConfigFromEnv() error = nil, want error")
	}
}

func TestSanitizeNext(t *testing.T) {
	tests := map[string]string{
		"":                       "/",
		"/components":            "/components",
		"/components?q=abc":      "/components?q=abc",
		"//evil.example.com":     "/",
		"https://evil.example/x": "/",
		"components":             "/",
	}
	for in, want := range tests {
		if got := sanitizeNext(in); got != want {
			t.Fatalf("sanitizeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func clearAuthEnv(t *testing.T) {
	t.Helper()
	keys := []string{
		"ALTITUDE_AUTH_MODE",
		"ALTITUDE_PUBLIC_URL",
		"ALTITUDE_SESSION_SECRET",
		"ALTITUDE_GITHUB_CLIENT_ID",
		"ALTITUDE_GITHUB_CLIENT_SECRET",
		"ALTITUDE_GOOGLE_CLIENT_ID",
		"ALTITUDE_GOOGLE_CLIENT_SECRET",
		"ALTITUDE_ALLOWED_EMAILS",
		"ALTITUDE_ALLOWED_DOMAINS",
		"ALTITUDE_AUTH_ALLOW_ALL_USERS",
		"ALTITUDE_SESSION_COOKIE_NAME",
		"ALTITUDE_COOKIE_SECURE",
		"ALTITUDE_PROXY_AUTH_HEADER",
	}
	for _, key := range keys {
		t.Setenv(key, "")
	}
}

func strongSessionSecret() string {
	return "0123456789abcdef0123456789abcdef"
}
