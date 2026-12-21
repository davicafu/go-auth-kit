package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
)

const redirectURI = "https://api.example.com/auth/oauth/x/callback"

// fakeServer plays the provider's token endpoint and API. api maps a path
// to its JSON response.
func fakeServer(t *testing.T, api map[string]any) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		f := r.PostForm
		if f.Get("code") != "the-code" || f.Get("code_verifier") != "the-verifier" ||
			f.Get("redirect_uri") != redirectURI || f.Get("grant_type") != "authorization_code" ||
			f.Get("client_id") != "id" || f.Get("client_secret") != "secret" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"bearer"}`))
	})
	for path, body := range api {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer at" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if s, ok := body.(int); ok {
				http.Error(w, "boom", s)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(body)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func pointAt(p goauth.OAuthProvider, srv *httptest.Server) {
	pr := p.(*provider)
	pr.cfg.Endpoint.TokenURL = srv.URL + "/token"
	pr.apiBase = srv.URL
	pr.client = srv.Client()
}

func wantAuthURL(t *testing.T, p goauth.OAuthProvider, prefix, scope string) {
	t.Helper()
	raw := p.AuthCodeURL("the-state", "the-challenge", redirectURI)
	u, err := url.Parse(raw)
	if err != nil || !strings.HasPrefix(raw, prefix+"?") {
		t.Fatalf("auth URL %q, want prefix %s", raw, prefix)
	}
	q := u.Query()
	want := map[string]string{
		"state": "the-state", "code_challenge": "the-challenge", "code_challenge_method": "S256",
		"redirect_uri": redirectURI, "client_id": "id", "response_type": "code", "scope": scope,
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	if strings.Contains(raw, "secret") {
		t.Error("client secret in the auth URL")
	}
}

func TestGitHub(t *testing.T) {
	p := GitHub("id", "secret")
	if p.Name() != "github" {
		t.Fatalf("Name = %q", p.Name())
	}
	wantAuthURL(t, p, "https://github.com/login/oauth/authorize", "user:email")

	cases := map[string]struct {
		emails any
		want   goauth.OAuthProfile
	}{
		"primary verified": {
			[]map[string]any{
				{"email": "other@example.com", "primary": false, "verified": true},
				{"email": "Ada@Example.com", "primary": true, "verified": true},
			},
			goauth.OAuthProfile{Subject: "583231", Email: "Ada@Example.com", EmailVerified: true},
		},
		"primary unverified": {
			[]map[string]any{
				{"email": "ada@example.com", "primary": true, "verified": false},
				{"email": "other@example.com", "primary": false, "verified": true},
			},
			goauth.OAuthProfile{Subject: "583231", Email: "ada@example.com"},
		},
		"no emails": {[]map[string]any{}, goauth.OAuthProfile{Subject: "583231"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			srv := fakeServer(t, map[string]any{
				"/user":        map[string]any{"id": 583231, "login": "ada", "email": "public@example.com"},
				"/user/emails": c.emails,
			})
			pointAt(p, srv)
			got, err := p.Exchange(context.Background(), "the-code", "the-verifier", redirectURI)
			if err != nil || got != c.want {
				t.Fatalf("Exchange = %+v, %v; want %+v", got, err, c.want)
			}
		})
	}
}

func TestGoogle(t *testing.T) {
	p := Google("id", "secret")
	if p.Name() != "google" {
		t.Fatalf("Name = %q", p.Name())
	}
	wantAuthURL(t, p, "https://accounts.google.com/o/oauth2/v2/auth", "openid email")

	for _, verified := range []bool{true, false} {
		srv := fakeServer(t, map[string]any{
			"/v1/userinfo": map[string]any{"sub": "1078", "email": "ada@example.com", "email_verified": verified},
		})
		pointAt(p, srv)
		got, err := p.Exchange(context.Background(), "the-code", "the-verifier", redirectURI)
		want := goauth.OAuthProfile{Subject: "1078", Email: "ada@example.com", EmailVerified: verified}
		if err != nil || got != want {
			t.Fatalf("Exchange = %+v, %v; want %+v", got, err, want)
		}
	}
}

func TestExchangeErrors(t *testing.T) {
	for name, p := range map[string]goauth.OAuthProvider{"github": GitHub("id", "secret"), "google": Google("id", "secret")} {
		t.Run(name, func(t *testing.T) {
			srv := fakeServer(t, map[string]any{"/user": 500, "/user/emails": 500, "/v1/userinfo": 500})
			pointAt(p, srv)
			if _, err := p.Exchange(context.Background(), "wrong-code", "the-verifier", redirectURI); err == nil {
				t.Error("bad code accepted")
			}
			if _, err := p.Exchange(context.Background(), "the-code", "wrong-verifier", redirectURI); err == nil {
				t.Error("bad verifier accepted")
			}
			if _, err := p.Exchange(context.Background(), "the-code", "the-verifier", redirectURI); err == nil ||
				!strings.Contains(err.Error(), "500") {
				t.Errorf("API error: got %v", err)
			}
		})
	}
}

// A GitHub user without an ID is an error. A Google profile without a
// subject passes through: goauth rejects it for every provider.
func TestMissingSubject(t *testing.T) {
	gh := GitHub("id", "secret")
	pointAt(gh, fakeServer(t, map[string]any{"/user": map[string]any{"login": "ada"}, "/user/emails": []any{}}))
	if _, err := gh.Exchange(context.Background(), "the-code", "the-verifier", redirectURI); err == nil {
		t.Error("github: missing id accepted")
	}
}

// GitHub requests carry its API version headers.
func TestGitHubHeaders(t *testing.T) {
	p := GitHub("id", "secret")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"at","token_type":"bearer"}`))
			return
		}
		if r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			http.Error(w, "headers", http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/user" {
			_, _ = w.Write([]byte(`{"id":1}`))
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(srv.Close)
	pointAt(p, srv)
	if _, err := p.Exchange(context.Background(), "c", "v", redirectURI); err != nil {
		t.Fatal(err)
	}
}
