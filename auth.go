package main

// Authentication follows Inventorio's model, minus its disabled mode: oauth
// (GitHub / Google) or proxy (a trusted authenticating reverse proxy sends the
// user's email in a header), with email and domain allowlists. A third mode,
// dev, signs everything in as one configured user and only works on this
// computer. There is no anonymous access: every route except the sign-in
// routes and /healthz needs a signed-in, allowed user.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type currentUserContextKey struct{}

type CurrentUser struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"name"`
	AvatarURL   string `json:"avatar"`
	Provider    string `json:"provider"`
}

type AuthenticatedIdentity struct {
	Provider        string
	ProviderSubject string
	ProviderLogin   string
	Email           string
	DisplayName     string
	AvatarURL       string
}

func currentUser(r *http.Request) *CurrentUser {
	user, _ := r.Context().Value(currentUserContextKey{}).(*CurrentUser)
	return user
}

func withCurrentUser(r *http.Request, user *CurrentUser) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), currentUserContextKey{}, user))
}

func (app *App) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if publicAuthRoute(r) {
			next.ServeHTTP(w, r)
			return
		}
		var (
			user *CurrentUser
			err  error
		)
		switch app.auth.Mode {
		case authModeOAuth:
			user, err = app.userForSession(r)
		case authModeProxy:
			user, err = app.userForProxyRequest(r)
		case authModeDev:
			user, err = app.userForDevRequest(r)
		}
		if err != nil || user == nil {
			app.rejectUnauthenticated(w, r)
			return
		}
		next.ServeHTTP(w, withCurrentUser(r, user))
	})
}

func publicAuthRoute(r *http.Request) bool {
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case get && r.URL.Path == "/login":
		return true
	case get && r.URL.Path == "/healthz":
		return true
	case get && (r.URL.Path == "/auth/github/start" || r.URL.Path == "/auth/github/callback"):
		return true
	case get && (r.URL.Path == "/auth/google/start" || r.URL.Path == "/auth/google/callback"):
		return true
	case r.Method == http.MethodPost && r.URL.Path == "/logout":
		return true
	default:
		return false
	}
}

func (app *App) rejectUnauthenticated(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || wantsJSON(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if app.auth.Mode == authModeDev {
		http.Error(w, "unauthorized: dev login only works from this computer, at http://localhost or http://127.0.0.1", http.StatusUnauthorized)
		return
	}
	if app.auth.Mode == authModeProxy {
		// Nothing to log in to here; the proxy owns sign-in.
		http.Error(w, "unauthorized: the reverse proxy did not send an allowed user", http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, "/login?next="+url.QueryEscape(sanitizeNext(r.URL.RequestURI())), http.StatusFound)
}

func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json") ||
		strings.Contains(r.Header.Get("Content-Type"), "application/json")
}

// proxyUserCache avoids a database write on every proxied request; the user row
// is refreshed at most every five minutes per email.
type proxyUserCache struct {
	mu      sync.Mutex
	entries map[string]proxyCacheEntry
}

type proxyCacheEntry struct {
	user    *CurrentUser
	expires time.Time
}

func (c *proxyUserCache) get(email string) *CurrentUser {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[email]; ok && time.Now().Before(e.expires) {
		return e.user
	}
	return nil
}

func (c *proxyUserCache) put(email string, user *CurrentUser) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]proxyCacheEntry{}
	}
	c.entries[email] = proxyCacheEntry{user: user, expires: time.Now().Add(5 * time.Minute)}
}

func (app *App) userForProxyRequest(r *http.Request) (*CurrentUser, error) {
	email, err := normalizeEmail(r.Header.Get(app.auth.ProxyHeaderName()))
	if err != nil {
		return nil, err
	}
	if !app.auth.EmailAllowed(email) {
		return nil, fmt.Errorf("proxy user %q is not allowed", email)
	}
	if user := app.proxyUsers.get(email); user != nil {
		return user, nil
	}
	user, err := app.upsertAuthenticatedUser(r.Context(), AuthenticatedIdentity{
		Provider:        "proxy",
		ProviderSubject: email,
		ProviderLogin:   email,
		Email:           email,
		DisplayName:     email,
	})
	if err != nil {
		log.Printf("proxy auth failed to upsert user: %v", err)
		return nil, err
	}
	app.proxyUsers.put(email, user)
	return user, nil
}

// userForDevRequest signs the request in as ALTITUDE_DEV_USER, but only if it
// came from this computer and was addressed to localhost.
func (app *App) userForDevRequest(r *http.Request) (*CurrentUser, error) {
	if !isLoopbackRemote(r.RemoteAddr) {
		return nil, fmt.Errorf("dev login refused: request from %s is not from this computer", r.RemoteAddr)
	}
	if !isLoopbackHostHeader(r.Host) {
		return nil, fmt.Errorf("dev login refused: Host %q is not localhost", r.Host)
	}
	email := app.auth.DevUser
	if user := app.proxyUsers.get(email); user != nil {
		return user, nil
	}
	user, err := app.upsertAuthenticatedUser(r.Context(), AuthenticatedIdentity{
		Provider:        "dev",
		ProviderSubject: email,
		ProviderLogin:   email,
		Email:           email,
		DisplayName:     email,
	})
	if err != nil {
		return nil, err
	}
	app.proxyUsers.put(email, user)
	return user, nil
}

func randomToken(byteLen int) (string, error) {
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (app *App) sessionCookieSecure(r *http.Request) bool {
	switch app.auth.CookieSecure {
	case "true":
		return true
	case "false":
		return false
	default:
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			return true
		}
		return strings.HasPrefix(app.auth.PublicURL, "https://")
	}
}

func (app *App) sessionCookie(token string, expires time.Time, r *http.Request) *http.Cookie {
	return &http.Cookie{
		Name:     app.auth.SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(time.Until(expires).Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   app.sessionCookieSecure(r),
	}
}

func (app *App) expiredSessionCookie(r *http.Request) *http.Cookie {
	return &http.Cookie{
		Name:     app.auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   app.sessionCookieSecure(r),
	}
}
