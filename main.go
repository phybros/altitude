package main

import (
	"context"
	"embed"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web/index.html web/login.html
var webFS embed.FS

type App struct {
	db         *DB
	auth       *AuthConfig
	broker     *Broker
	proxyUsers proxyUserCache
	ensured    sync.Map // owners whose tree root and counter exist
	page       []byte
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("altitude: ")

	// `altitude healthcheck` lets a container check itself without curl.
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}

	authConfig, err := LoadAuthConfigFromEnv()
	if err != nil {
		log.Fatalf("invalid auth configuration: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dbURL := envOrDefault("DATABASE_URL", "sqlite:altitude.db")
	db, err := openDB(ctx, dbURL)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer db.Close()
	if err := db.migrate(ctx); err != nil {
		log.Fatalf("migrate: %v", err)
	}

	app, err := newApp(db, authConfig)
	if err != nil {
		log.Fatal(err)
	}

	addr := listenAddr(authConfig.Mode)
	if authConfig.Mode == authModeDev {
		if err := checkLoopbackListenAddr(addr); err != nil {
			log.Fatal(err)
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	if authConfig.Mode == authModeDev {
		// Check what we actually bound to, in case a name resolved elsewhere.
		if tcp, ok := ln.Addr().(*net.TCPAddr); !ok || !tcp.IP.IsLoopback() {
			log.Fatalf("dev mode refused: listening on %s is reachable from other machines", ln.Addr())
		}
		log.Printf("DEV LOGIN: every request from this computer is signed in as %s. Never use dev mode on a server.", authConfig.DevUser)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           app.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No WriteTimeout: /api/events streams for as long as the page is open.
	}
	srv.RegisterOnShutdown(app.broker.Close)

	go func() {
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				app.pruneSessions(ctx)
			}
		}
	}()

	go func() {
		log.Printf("listening on %s (database: %s, auth: %s)", ln.Addr(), db.dialect, authConfig.Mode)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}

func newApp(db *DB, auth *AuthConfig) (*App, error) {
	if auth == nil || (auth.Mode != authModeOAuth && auth.Mode != authModeProxy && auth.Mode != authModeDev) {
		return nil, errors.New("authentication must be oauth, proxy or dev; anonymous access is not supported")
	}
	page, err := webFS.ReadFile("web/index.html")
	if err != nil {
		return nil, err
	}
	return &App{db: db, auth: auth, broker: newBroker(), page: page}, nil
}

func (app *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", app.HandleHealthz)

	mux.HandleFunc("GET /login", app.HandleLogin)
	mux.HandleFunc("GET /auth/{provider}/start", app.HandleOAuthStart)
	mux.HandleFunc("GET /auth/{provider}/callback", app.HandleOAuthCallback)
	mux.HandleFunc("POST /logout", app.HandleLogout)

	mux.HandleFunc("GET /{$}", app.HandleIndex)
	mux.HandleFunc("GET /api/me", app.HandleMe)
	mux.HandleFunc("GET /api/tree", app.HandleTree)
	mux.HandleFunc("GET /api/changes", app.HandleChanges)
	mux.HandleFunc("POST /api/ops", app.HandleOps)
	mux.HandleFunc("GET /api/events", app.HandleEvents)

	return logRequests(securityHeaders(csrfProtection(app.authMiddleware(mux))))
}

func (app *App) HandleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(app.page)
}

func (app *App) HandleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := app.db.PingContext(ctx); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self' 'unsafe-inline'; " +
		"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; " +
		"img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://github.com https://accounts.google.com"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach Flush on the real writer.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.URL.Path == "/healthz" || r.URL.Path == "/api/events" {
			return
		}
		log.Printf("%s %s %d %s", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
	})
}

// listenAddr is LISTEN_ADDR, defaulting to :8080, or to 127.0.0.1:8080 in dev
// mode so that it only ever listens on this computer.
func listenAddr(mode string) string {
	if addr := os.Getenv("LISTEN_ADDR"); addr != "" {
		return addr
	}
	if mode == authModeDev {
		return "127.0.0.1:8080"
	}
	return ":8080"
}

func healthcheck() int {
	addr := listenAddr(os.Getenv("ALTITUDE_AUTH_MODE"))
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func envOrDefault(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
