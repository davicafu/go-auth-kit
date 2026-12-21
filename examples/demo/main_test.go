package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const origin = "http://localhost:8090"

type client struct {
	t      *testing.T
	h      http.Handler
	cookie string
}

func (c *client) do(method, path string, body any) *httptest.ResponseRecorder {
	c.t.Helper()
	var r *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequestWithContext(context.Background(), method, origin+path, strings.NewReader(string(b)))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequestWithContext(context.Background(), method, origin+path, nil)
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if c.cookie != "" {
		r.Header.Set("Cookie", c.cookie)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	for _, k := range w.Result().Cookies() {
		if k.Name == "goauth_session" {
			c.cookie = k.Name + "=" + k.Value
		}
	}
	return w
}

func (c *client) want(w *httptest.ResponseRecorder, status int) {
	c.t.Helper()
	if w.Code != status {
		c.t.Fatalf("status = %d, want %d; body %s", w.Code, status, w.Body)
	}
}

// The demo's flows work as the page drives them.
func TestDemo(t *testing.T) {
	d, err := newDemo(origin, "", "")
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: d.routes()}

	for _, path := range []string{"/", "/reset?token=x", "/magic?token=x"} {
		w := c.do("GET", path, nil)
		c.want(w, http.StatusOK)
		if !strings.Contains(w.Body.String(), "<title>go-auth-kit demo</title>") || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%s: page not served", path)
		}
	}
	creds := map[string]string{"email": "ada@example.com", "password": "correct horse battery"} // #nosec G101 -- a test user's password
	c.want(c.do("POST", "/auth/register", creds), http.StatusCreated)
	c.want(c.do("POST", "/auth/login", creds), http.StatusOK)

	// Roles: 403, then 200 after taking the role.
	c.want(c.do("GET", "/api/admin", nil), http.StatusForbidden)
	c.want(c.do("POST", "/demo/make-admin", nil), http.StatusNoContent)
	c.want(c.do("GET", "/api/admin", nil), http.StatusOK)

	// Passkeys: the browser gets options for the relying party "localhost".
	w := c.do("POST", "/auth/passkeys/register/begin", nil)
	c.want(w, http.StatusOK)
	var begin struct {
		Options struct {
			PublicKey struct {
				RP struct{ ID string } `json:"rp"`
			} `json:"publicKey"`
		} `json:"options"`
	}
	if json.Unmarshal(w.Body.Bytes(), &begin) != nil || begin.Options.PublicKey.RP.ID != "localhost" {
		t.Fatalf("passkey options = %s", w.Body)
	}

	// Magic link: the email lands in the outbox, and its link signs in.
	c.do("POST", "/auth/logout", nil)
	c.want(c.do("GET", "/auth/me", nil), http.StatusUnauthorized)
	c.want(c.do("POST", "/auth/magic-link", map[string]string{"email": "ada@example.com"}), http.StatusAccepted)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.auth.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	var outbox []sentEmail
	if err := json.Unmarshal(c.do("GET", "/demo/outbox", nil).Body.Bytes(), &outbox); err != nil || len(outbox) != 1 {
		t.Fatalf("outbox = %v, %v", outbox, err)
	}
	link, err := url.Parse(outbox[0].URL)
	if err != nil || link.Path != "/magic" || link.Query().Get("token") == "" {
		t.Fatalf("link = %q", outbox[0].URL)
	}
	c.want(c.do("POST", "/auth/magic-link/verify", map[string]string{"token": link.Query().Get("token")}), http.StatusOK)
	c.want(c.do("GET", "/auth/me", nil), http.StatusOK)

	// The events the page shows: the flows ran, and no secret is in them.
	events := c.do("GET", "/demo/events", nil).Body.String()
	for _, want := range []string{"register", "login.success", "authz.denied", "magic_link.requested"} {
		if !strings.Contains(events, want) {
			t.Fatalf("events lack %s: %s", want, events)
		}
	}
	if strings.Contains(events, creds["password"]) || strings.Contains(events, link.Query().Get("token")) {
		t.Fatalf("secret in events: %s", events)
	}

	// GitHub sign-in is off without credentials, on with them.
	c.want(c.do("GET", "/auth/oauth/github/login", nil), http.StatusNotFound)
	d2, err := newDemo(origin, "client-id", "client-secret")
	if err != nil {
		t.Fatal(err)
	}
	w = (&client{t: t, h: d2.routes()}).do("GET", "/auth/oauth/github/login", nil)
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), "https://github.com/login/oauth/authorize") {
		t.Fatalf("github login: %d %s", w.Code, w.Header().Get("Location"))
	}
}
