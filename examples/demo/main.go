// Command demo is a browser demo of goauth: accounts, roles, passkeys,
// password reset, magic links and, with credentials, GitHub sign-in.
//
// Run it with go run . and open http://localhost:8090 (use "localhost",
// not 127.0.0.1: passkeys are bound to that name). Everything is kept in
// memory and lost on exit.
//
// DEMO ONLY: the page shows the emails goauth sends and its audit events,
// so you can follow each flow. A real application never exposes either.
// The server listens on the loopback interface only.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/oauth"
	"github.com/davicafu/go-auth-kit/passkey"
	"github.com/davicafu/go-auth-kit/store/memory"
)

//go:embed index.html
var page embed.FS

func main() {
	port := 8090
	if v := os.Getenv("PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			log.Fatal("PORT must be a port number")
		}
		port = p
	}
	d, err := newDemo(fmt.Sprintf("http://localhost:%d", port), os.Getenv("GITHUB_CLIENT_ID"), os.Getenv("GITHUB_CLIENT_SECRET"))
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Handler:           d.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	// Both loopback addresses, since browsers may resolve localhost to either.
	errs := make(chan error, 2)
	for _, host := range []string{"127.0.0.1", "::1"} {
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatalf("listen on %s: %v (set PORT to use another port)", addr, err)
		}
		go func() { errs <- srv.Serve(ln) }()
	}
	log.Printf("go-auth-kit demo on http://localhost:%d (GitHub sign-in %s)", port, map[bool]string{true: "on", false: "off"}[d.github])
	log.Fatal(<-errs)
}

// demo is the goauth instance plus what the page shows about it.
type demo struct {
	auth   *goauth.Auth
	outbox *outbox
	events *eventLog
	github bool
}

func newDemo(origin, githubID, githubSecret string) (*demo, error) {
	d := &demo{outbox: &outbox{}, events: &eventLog{}}
	ceremony, err := passkey.New(passkey.Config{RPID: "localhost", RPDisplayName: "go-auth-kit demo", RPOrigins: []string{origin}})
	if err != nil {
		return nil, err
	}
	tokens := memory.NewOneTimeTokenStore()
	cfg := goauth.Config{
		Strategy:        goauth.StrategyCookie,
		Users:           memory.NewUserStore(),
		Sessions:        memory.NewSessionStore(),
		Roles:           memory.NewRoleStore(),
		RolePermissions: map[string][]string{"admin": {"reports:read"}},
		Cookie:          goauth.CookieConfig{Insecure: true}, // plain HTTP on localhost only
		Audit:           d.events,
		Mailer:          d.outbox,
		OneTimeTokens:   tokens,
		PasswordReset:   goauth.EmailLinkConfig{URL: origin + "/reset"},
		MagicLink:       goauth.EmailLinkConfig{URL: origin + "/magic"},
		Passkeys:        goauth.PasskeyConfig{Ceremony: ceremony},
		PasskeyStore:    memory.NewPasskeyStore(),
	}
	if githubID != "" && githubSecret != "" {
		cfg.OAuth = goauth.OAuthConfig{
			CallbackURL: origin + "/auth",
			RedirectURL: origin + "/",
			Providers:   []goauth.OAuthProvider{oauth.GitHub(githubID, githubSecret)},
		}
		cfg.OAuthIdentities = memory.NewOAuthIdentityStore()
		d.github = true
	}
	if d.auth, err = goauth.New(cfg); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *demo) routes() http.Handler {
	a := d.auth
	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
	for _, path := range []string{"GET /{$}", "GET /reset", "GET /magic"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
			b, _ := page.ReadFile("index.html")
			_, _ = w.Write(b)
		})
	}

	// The application's own routes, protected by goauth.
	mux.Handle("GET /api/admin", a.Authenticate(a.RequireRole("admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := goauth.FromContext(r.Context())
		writeJSON(w, map[string]string{"message": "welcome, admin " + id.Email})
	}))))

	// DEMO ONLY endpoints, so the page can show what goauth does.
	mux.HandleFunc("GET /demo/info", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]bool{"github": d.github})
	})
	mux.HandleFunc("GET /demo/outbox", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, d.outbox.list()) })
	mux.HandleFunc("GET /demo/events", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, d.events.list()) })
	// Roles are assigned by the application, for example from an admin
	// tool; here any signed-in user can make themselves admin.
	mux.Handle("POST /demo/make-admin", a.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := goauth.FromContext(r.Context())
		if err := a.AssignRole(r.Context(), id.UserID, "admin"); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// outbox is a Mailer that keeps the last emails instead of sending them.
type outbox struct {
	mu     sync.Mutex
	emails []sentEmail
}

type sentEmail struct {
	To     string    `json:"to"`
	Kind   string    `json:"kind"`
	URL    string    `json:"url"`
	SentAt time.Time `json:"sent_at"`
}

func (o *outbox) Send(_ context.Context, e goauth.Email) error {
	if e.URL == "" {
		return errors.New("demo: email without a link")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.emails = append([]sentEmail{{To: e.To, Kind: e.Kind, URL: e.URL, SentAt: time.Now()}}, o.emails...)
	o.emails = o.emails[:min(len(o.emails), 20)]
	slog.Info("demo: email", "to", e.To, "kind", e.Kind)
	return nil
}

func (o *outbox) list() []sentEmail {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]sentEmail{}, o.emails...)
}

// eventLog is an AuditSink that logs each event and keeps the last ones.
type eventLog struct {
	mu     sync.Mutex
	events []shownEvent
}

type shownEvent struct {
	Time     string            `json:"time"`
	Type     string            `json:"type"`
	Outcome  string            `json:"outcome"`
	UserID   string            `json:"user_id,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

func (l *eventLog) Record(_ context.Context, e goauth.AuditEvent) {
	slog.Info("goauth.audit", "event", e.Type, "outcome", e.Outcome, "user_id", e.UserID, "metadata", fmt.Sprint(e.Metadata))
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append([]shownEvent{{Time: e.Time.Format("15:04:05"), Type: e.Type, Outcome: e.Outcome,
		UserID: e.UserID, Metadata: e.Metadata}}, l.events...)
	l.events = l.events[:min(len(l.events), 50)]
}

func (l *eventLog) list() []shownEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]shownEvent{}, l.events...)
}
