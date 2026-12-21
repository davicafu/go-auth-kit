package goauth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

const (
	callbackBase = "https://api.example.com/auth"
	appRedirect  = "https://app.example.com/after-login"
)

// fakeProvider plays an OAuth provider. A code is issued for a PKCE
// challenge and exchanged only with the matching verifier, as a real
// provider checks.
type fakeProvider struct {
	name  string
	mu    sync.Mutex
	codes map[string]fakeGrant
	err   error // returned by Exchange when set
}

type fakeGrant struct {
	challenge, redirectURI string
	profile                goauth.OAuthProfile
}

func newFakeProvider(name string) *fakeProvider {
	return &fakeProvider{name: name, codes: map[string]fakeGrant{}}
}

func (p *fakeProvider) Name() string { return p.name }

func (p *fakeProvider) AuthCodeURL(state, challenge, redirectURI string) string {
	q := url.Values{"state": {state}, "challenge": {challenge}, "redirect_uri": {redirectURI}}
	return "https://provider.test/" + p.name + "/authorize?" + q.Encode()
}

// authorize is the user approving at the provider: it returns a code for
// the authorization URL the flow redirected to.
func (p *fakeProvider) authorize(t *testing.T, authURL string, profile goauth.OAuthProfile) (code, state string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil || !strings.HasPrefix(authURL, "https://provider.test/"+p.name+"/") {
		t.Fatalf("redirect to %q, want the %s provider", authURL, p.name)
	}
	q := u.Query()
	p.mu.Lock()
	defer p.mu.Unlock()
	code = fmt.Sprintf("code-%d", len(p.codes))
	p.codes[code] = fakeGrant{challenge: q.Get("challenge"), redirectURI: q.Get("redirect_uri"), profile: profile}
	return code, q.Get("state")
}

func (p *fakeProvider) Exchange(_ context.Context, code, verifier, redirectURI string) (goauth.OAuthProfile, error) {
	if p.err != nil {
		return goauth.OAuthProfile{}, p.err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	g, ok := p.codes[code]
	delete(p.codes, code)
	sum := sha256.Sum256([]byte(verifier))
	if !ok || g.redirectURI != redirectURI || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		return goauth.OAuthProfile{}, errors.New("invalid_grant")
	}
	return g.profile, nil
}

func withOAuth(providers ...goauth.OAuthProvider) func(*goauth.Config) {
	return func(c *goauth.Config) {
		c.OAuth = goauth.OAuthConfig{CallbackURL: callbackBase, RedirectURL: appRedirect, Providers: providers}
		c.OAuthIdentities = memory.NewOAuthIdentityStore()
		if c.OneTimeTokens == nil {
			c.OneTimeTokens = memory.NewOneTimeTokenStore()
		}
	}
}

func oauthEnv(t *testing.T, strategy goauth.Strategy, mutate ...func(*goauth.Config)) (*env, *fakeProvider) {
	t.Helper()
	p := newFakeProvider("fake")
	return newEnv(t, strategy, append([]func(*goauth.Config){withOAuth(p)}, mutate...)...), p
}

func verified(subject, email string) goauth.OAuthProfile {
	return goauth.OAuthProfile{Subject: subject, Email: email, EmailVerified: true}
}

// flow is one browser going through an OAuth flow.
type flow struct {
	authURL string
	cookie  *http.Cookie
}

func (e *env) startOAuth(t *testing.T, path string, opts ...reqOpt) flow {
	t.Helper()
	w := e.do(t, "GET", path, nil, opts...)
	wantStatus(t, w, http.StatusFound)
	var c *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == "goauth_oauth" {
			c = k
		}
	}
	if c == nil {
		t.Fatal("no goauth_oauth cookie")
	}
	return flow{authURL: w.Header().Get("Location"), cookie: c}
}

func (e *env) callback(t *testing.T, provider string, q url.Values, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, "GET", "/auth/oauth/"+provider+"/callback?"+q.Encode(), nil, opts...)
}

// oauth runs a whole sign-in through p with profile and returns the
// callback response.
func (e *env) oauth(t *testing.T, p *fakeProvider, profile goauth.OAuthProfile, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	f := e.startOAuth(t, "/auth/oauth/"+p.name+"/login", opts...)
	code, state := p.authorize(t, f.authURL, profile)
	return e.callback(t, p.name, url.Values{"code": {code}, "state": {state}}, append(opts, withCookie(f.cookie))...)
}

// landing parses the redirect to the app.
func landing(t *testing.T, w *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	wantStatus(t, w, http.StatusFound)
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil || u.Scheme+"://"+u.Host+u.Path != appRedirect {
		t.Fatalf("redirect to %q, want %s", w.Header().Get("Location"), appRedirect)
	}
	return u
}

func wantOAuthError(t *testing.T, w *httptest.ResponseRecorder, code string) {
	t.Helper()
	if got := landing(t, w).Query().Get("error"); got != code {
		t.Fatalf("error = %q, want %q", got, code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == goauth.DefaultCookieName && c.Value != "" {
			t.Fatal("session cookie set on failure")
		}
	}
}

// signedIn returns a credential for the identity the callback signed in.
func (e *env) signedIn(t *testing.T, strategy goauth.Strategy, w *httptest.ResponseRecorder) reqOpt {
	t.Helper()
	u := landing(t, w)
	if u.RawQuery != "" {
		t.Fatalf("landing query = %q, want none", u.RawQuery)
	}
	if strategy == goauth.StrategyCookie {
		if u.Fragment != "" {
			t.Fatalf("cookie strategy fragment = %q", u.Fragment)
		}
		return withCookie(sessionCookie(t, w))
	}
	frag, err := url.ParseQuery(u.Fragment)
	if err != nil || frag.Get("code") == "" || frag.Get("provider") != "fake" {
		t.Fatalf("fragment = %q", u.Fragment)
	}
	x := e.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": frag.Get("code")})
	wantStatus(t, x, http.StatusOK)
	body := decode(t, x)
	if body["refresh_token"] == "" {
		t.Fatalf("exchange = %v", body)
	}
	wantError(t, e.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": frag.Get("code")}),
		http.StatusBadRequest, "invalid_code")
	return withBearer(body["access_token"].(string))
}

func (e *env) me(t *testing.T, cred reqOpt) map[string]any {
	t.Helper()
	w := e.do(t, "GET", "/auth/me", nil, cred)
	wantStatus(t, w, http.StatusOK)
	return decode(t, w)
}

// S1: the start redirects to the provider with state and an S256
// challenge of the verifier kept in a scoped, HttpOnly cookie.
func TestOAuth_Start(t *testing.T) {
	e, p := oauthEnv(t, goauth.StrategyCookie)
	f := e.startOAuth(t, "/auth/oauth/fake/login")
	u, _ := url.Parse(f.authURL)
	q := u.Query()
	sum := sha256.Sum256([]byte(f.cookie.Value))
	if q.Get("challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) || len(f.cookie.Value) < 43 {
		t.Fatalf("challenge %q does not match verifier cookie", q.Get("challenge"))
	}
	if q.Get("redirect_uri") != callbackBase+"/oauth/fake/callback" || len(q.Get("state")) < 40 {
		t.Fatalf("auth URL = %s", f.authURL)
	}
	c := f.cookie
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/auth/oauth/" || c.MaxAge != 600 {
		t.Fatalf("cookie = %+v", c)
	}
	if strings.Contains(f.authURL, f.cookie.Value) {
		t.Fatal("verifier sent to the provider")
	}
	_ = p
	wantStatus(t, e.do(t, "GET", "/auth/oauth/nope/login", nil), http.StatusNotFound)
}

// S4/S5: a new verified email signs up and signs in; the same identity
// signs in to the same account later.
func TestOAuth_SignUpAndSignIn(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e, p := oauthEnv(t, strategy)
			first := e.me(t, e.signedIn(t, strategy, e.oauth(t, p, verified("42", "Ada@Example.com"))))
			if first["email"] != "ada@example.com" {
				t.Fatalf("/me = %v", first)
			}
			again := e.me(t, e.signedIn(t, strategy, e.oauth(t, p, verified("42", "changed@example.com"))))
			if again["user_id"] != first["user_id"] {
				t.Fatalf("second sign-in user %v, want %v", again["user_id"], first["user_id"])
			}
		})
	}
}

// G6: an account created through OAuth has no password; password login
// fails like a wrong password and logs no warning.
func TestOAuth_AccountWithoutPassword(t *testing.T) {
	var logs bytes.Buffer
	e, p := oauthEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	landing(t, e.oauth(t, p, verified("42", "ada@example.com")))
	for _, pw := range []string{"", testPassword} {
		wantStatus(t, e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": pw}),
			http.StatusUnauthorized)
	}
	if strings.Contains(logs.String(), "unusable password hash") {
		t.Fatalf("logs = %s", logs.String())
	}
}

// G4: no automatic linking by email, no account without a verified
// email, no sign-in to a disabled account.
func TestOAuth_AccountMatching(t *testing.T) {
	store := disablingStore{UserStore: memory.NewUserStore(), disabled: map[string]bool{}}
	e, p := oauthEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.Users = store })
	e.register(t, "ada@example.com")

	wantOAuthError(t, e.oauth(t, p, verified("1", "ADA@example.com")), "account_exists")
	wantOAuthError(t, e.oauth(t, p, goauth.OAuthProfile{Subject: "2", Email: "bob@example.com"}), "email_unverified")
	wantOAuthError(t, e.oauth(t, p, verified("3", "")), "email_unverified")
	wantOAuthError(t, e.oauth(t, p, verified("4", "not-an-email")), "email_unverified")
	wantOAuthError(t, e.oauth(t, p, verified("", "eve@example.com")), "provider_error")

	cred := e.signedIn(t, goauth.StrategyCookie, e.oauth(t, p, verified("5", "carol@example.com")))
	store.disabled[e.me(t, cred)["user_id"].(string)] = true
	wantOAuthError(t, e.oauth(t, p, verified("5", "carol@example.com")), "account_disabled")
}

// S1: state is single-use, expires, belongs to one provider and needs the
// browser's verifier cookie.
func TestOAuth_StateAndPKCE(t *testing.T) {
	other := newFakeProvider("other")
	e, p := oauthEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.OAuth.Providers = append(c.OAuth.Providers, other)
	})
	profile := verified("42", "ada@example.com")

	t.Run("replayed state", func(t *testing.T) {
		f := e.startOAuth(t, "/auth/oauth/fake/login")
		code, state := p.authorize(t, f.authURL, profile)
		q := url.Values{"code": {code}, "state": {state}}
		landing(t, e.callback(t, "fake", q, withCookie(f.cookie)))
		wantOAuthError(t, e.callback(t, "fake", q, withCookie(f.cookie)), "invalid_state")
	})
	t.Run("unknown state", func(t *testing.T) {
		f := e.startOAuth(t, "/auth/oauth/fake/login")
		code, _ := p.authorize(t, f.authURL, profile)
		wantOAuthError(t, e.callback(t, "fake", url.Values{"code": {code}, "state": {"forged"}}, withCookie(f.cookie)), "invalid_state")
	})
	t.Run("expired state", func(t *testing.T) {
		f := e.startOAuth(t, "/auth/oauth/fake/login")
		code, state := p.authorize(t, f.authURL, profile)
		e.clock.Advance(10 * time.Minute)
		wantOAuthError(t, e.callback(t, "fake", url.Values{"code": {code}, "state": {state}}, withCookie(f.cookie)), "invalid_state")
	})
	t.Run("state of another provider", func(t *testing.T) {
		f := e.startOAuth(t, "/auth/oauth/other/login")
		code, state := other.authorize(t, f.authURL, profile)
		wantOAuthError(t, e.callback(t, "fake", url.Values{"code": {code}, "state": {state}}, withCookie(f.cookie)), "invalid_state")
	})
	t.Run("no verifier cookie", func(t *testing.T) {
		f := e.startOAuth(t, "/auth/oauth/fake/login")
		code, state := p.authorize(t, f.authURL, profile)
		wantOAuthError(t, e.callback(t, "fake", url.Values{"code": {code}, "state": {state}}), "invalid_state")
	})
	t.Run("another browser's verifier", func(t *testing.T) {
		victim := e.startOAuth(t, "/auth/oauth/fake/login")
		attacker := e.startOAuth(t, "/auth/oauth/fake/login")
		code, state := p.authorize(t, attacker.authURL, profile)
		_ = victim
		wantOAuthError(t, e.callback(t, "fake", url.Values{"code": {code}, "state": {state}}, withCookie(victim.cookie)), "provider_error")
	})
	t.Run("denied at the provider", func(t *testing.T) {
		f := e.startOAuth(t, "/auth/oauth/fake/login")
		_, state := p.authorize(t, f.authURL, profile)
		w := e.callback(t, "fake", url.Values{"error": {"access_denied"}, "state": {state}}, withCookie(f.cookie))
		wantOAuthError(t, w, "access_denied")
	})
	t.Run("the callback clears the verifier cookie", func(t *testing.T) {
		w := e.oauth(t, p, profile)
		var cleared bool
		for _, c := range w.Result().Cookies() {
			cleared = cleared || (c.Name == "goauth_oauth" && c.MaxAge < 0 && c.Path == "/auth/oauth/")
		}
		if !cleared {
			t.Fatalf("cookies = %v", w.Result().Cookies())
		}
	})
}

// G5: an exchange code works once, for 60 seconds, for its provider.
func TestOAuth_ExchangeCode(t *testing.T) {
	e, p := oauthEnv(t, goauth.StrategyJWT)
	code := func() string {
		frag, _ := url.ParseQuery(landing(t, e.oauth(t, p, verified("42", "ada@example.com"))).Fragment)
		return frag.Get("code")
	}
	c := code()
	e.clock.Advance(time.Minute)
	wantError(t, e.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": c}), http.StatusBadRequest, "invalid_code")
	wantError(t, e.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": ""}), http.StatusBadRequest, "invalid_code")

	c = code()
	wantStatus(t, e.do(t, "POST", "/auth/oauth/nope/exchange", map[string]string{"code": c}), http.StatusNotFound)
	wantStatus(t, e.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": c}), http.StatusOK)
}

// linkCode starts a link as cred's user, completes it at the provider
// with profile in the browser that holds browserOpts, and returns the
// link code the browser lands with.
func (e *env) linkCode(t *testing.T, p *fakeProvider, cred reqOpt, profile goauth.OAuthProfile, browserOpts ...reqOpt) string {
	t.Helper()
	w := e.do(t, "POST", "/auth/oauth/"+p.name+"/link", nil, cred)
	wantStatus(t, w, http.StatusOK)
	linkURL := decode(t, w)["url"].(string)
	if !strings.HasPrefix(linkURL, callbackBase+"/oauth/"+p.name+"/login?link=") {
		t.Fatalf("link url = %q", linkURL)
	}
	f := e.startOAuth(t, strings.TrimPrefix(linkURL, "https://api.example.com"), browserOpts...)
	code, state := p.authorize(t, f.authURL, profile)
	u := landing(t, e.callback(t, p.name, url.Values{"code": {code}, "state": {state}}, append(browserOpts, withCookie(f.cookie))...))
	frag, err := url.ParseQuery(u.Fragment)
	if err != nil || u.RawQuery != "" || frag.Get("provider") != p.name || frag.Get("link_code") == "" {
		t.Fatalf("link landing = %s", u)
	}
	return frag.Get("link_code")
}

func (e *env) completeLink(t *testing.T, code string, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, "POST", "/auth/oauth/fake/link/complete", map[string]string{"code": code}, opts...)
}

func (e *env) credFor(t *testing.T, strategy goauth.Strategy, email string) reqOpt {
	t.Helper()
	if strategy == goauth.StrategyJWT {
		access, _ := e.loginJWT(t, email)
		return withBearer(access)
	}
	return withCookie(e.loginCookie(t, email))
}

// G3: a signed-in user links a provider, completing the link as the same
// user, then signs in with it.
func TestOAuth_Link(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e, p := oauthEnv(t, strategy)
			ada := e.register(t, "ada@example.com")["user_id"].(string)
			cred := e.credFor(t, strategy, "ada@example.com")
			wantStatus(t, e.do(t, "POST", "/auth/oauth/fake/link", nil), http.StatusUnauthorized)

			// A different email at the provider is fine: the user chose it.
			code := e.linkCode(t, p, cred, verified("42", "ada.work@example.com"))
			wantStatus(t, e.completeLink(t, code), http.StatusUnauthorized)
			wantStatus(t, e.completeLink(t, code, cred), http.StatusNoContent)
			wantError(t, e.completeLink(t, code, cred), http.StatusBadRequest, "invalid_code")

			if got := e.me(t, e.signedIn(t, strategy, e.oauth(t, p, verified("42", "x@example.com"))))["user_id"]; got != ada {
				t.Fatalf("signed in as %v, want %v", got, ada)
			}
		})
	}
}

func TestOAuth_LinkTicketIsSingleUse(t *testing.T) {
	e, _ := oauthEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	w := e.do(t, "POST", "/auth/oauth/fake/link", nil, e.credFor(t, goauth.StrategyCookie, "ada@example.com"))
	path := strings.TrimPrefix(decode(t, w)["url"].(string), "https://api.example.com")
	e.startOAuth(t, path)
	wantOAuthError(t, e.do(t, "GET", path, nil), "invalid_state")
}

func TestOAuth_LinkCodeExpires(t *testing.T) {
	e, p := oauthEnv(t, goauth.StrategyJWT)
	e.register(t, "ada@example.com")
	cred := e.credFor(t, goauth.StrategyJWT, "ada@example.com")
	code := e.linkCode(t, p, cred, verified("42", "ada@example.com"))
	e.clock.Advance(time.Minute)
	wantError(t, e.completeLink(t, code, cred), http.StatusBadRequest, "invalid_code")
	wantError(t, e.completeLink(t, "", cred), http.StatusBadRequest, "invalid_code")
	wantError(t, e.completeLink(t, "no-dot", cred), http.StatusBadRequest, "invalid_code")
}

// Review M7 #2: a link URL sent to someone else cannot attach their
// provider account to the sender's account; the link completes only for
// the user who started it.
func TestOAuth_LinkURLSentToAnotherUser(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e, p := oauthEnv(t, strategy)
			e.register(t, "attacker@example.com")
			e.register(t, "victim@example.com")
			attacker := e.credFor(t, strategy, "attacker@example.com")
			victim := e.credFor(t, strategy, "victim@example.com")

			// The attacker's link URL is completed in the victim's browser
			// with the victim's provider account.
			code := e.linkCode(t, p, attacker, verified("victim-gh", "victim@example.com"), victim)
			wantError(t, e.completeLink(t, code, victim), http.StatusForbidden, "link_mismatch")
			// The code is used up, so the attacker cannot finish it either.
			wantError(t, e.completeLink(t, code, attacker), http.StatusBadRequest, "invalid_code")
			// The victim's provider account is not linked to anyone.
			wantOAuthError(t, e.oauth(t, p, verified("victim-gh", "victim@example.com")), "account_exists")
		})
	}
}

func TestOAuth_LinkTakenIdentity(t *testing.T) {
	e, p := oauthEnv(t, goauth.StrategyCookie)
	landing(t, e.oauth(t, p, verified("42", "bob@example.com")))
	e.register(t, "ada@example.com")
	cred := e.credFor(t, goauth.StrategyCookie, "ada@example.com")
	code := e.linkCode(t, p, cred, verified("42", "bob@example.com"))
	wantError(t, e.completeLink(t, code, cred), http.StatusConflict, "identity_taken")

	// Linking an identity the user already has is not an error.
	own := e.linkCode(t, p, cred, verified("7", "ada@example.com"))
	wantStatus(t, e.completeLink(t, own, cred), http.StatusNoContent)
	again := e.linkCode(t, p, cred, verified("7", "ada@example.com"))
	wantStatus(t, e.completeLink(t, again, cred), http.StatusNoContent)
}

// switchIdentities forwards to a store that a test can swap.
type switchIdentities struct {
	mu sync.Mutex
	goauth.OAuthIdentityStore
	broken bool
}

func (s *switchIdentities) isBroken() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.broken
}

// When broken, every identity is taken and cannot be read.
func (s *switchIdentities) Create(ctx context.Context, i goauth.OAuthIdentity) error {
	if s.isBroken() {
		return goauth.ErrIdentityTaken
	}
	return s.OAuthIdentityStore.Create(ctx, i)
}

func (s *switchIdentities) Get(ctx context.Context, provider, subject string) (goauth.OAuthIdentity, error) {
	if s.isBroken() {
		return goauth.OAuthIdentity{}, errors.New("db down")
	}
	return s.OAuthIdentityStore.Get(ctx, provider, subject)
}

// Review M7 #3: a store failure is a server error, not identity_taken.
func TestOAuth_LinkStoreFailure(t *testing.T) {
	var logs bytes.Buffer
	ids := &switchIdentities{OAuthIdentityStore: memory.NewOAuthIdentityStore()}
	e, p := oauthEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		c.OAuthIdentities = ids
	})
	e.register(t, "ada@example.com")
	cred := e.credFor(t, goauth.StrategyCookie, "ada@example.com")
	code := e.linkCode(t, p, cred, verified("42", "ada@example.com"))
	ids.mu.Lock()
	ids.broken = true
	ids.mu.Unlock()
	wantError(t, e.completeLink(t, code, cred), http.StatusInternalServerError, "internal_error")
	if !strings.Contains(logs.String(), "db down") {
		t.Fatalf("logs = %s", logs.String())
	}
}

// Review M7 #1: a password reset removes every linked provider account,
// so a provider linked by whoever registered the email first is gone once
// the email's owner resets the password.
func TestOAuth_ResetRemovesLinks(t *testing.T) {
	m := &recordingMailer{}
	e, p := oauthEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		emailLinks(m, c.OneTimeTokens)(c)
	})
	e.register(t, "victim@example.com")
	squatter := e.credFor(t, goauth.StrategyCookie, "victim@example.com")
	wantStatus(t, e.completeLink(t, e.linkCode(t, p, squatter, verified("attacker-gh", "a@example.com")), squatter), http.StatusNoContent)

	tok := linkToken(t, e.forgot(t, m, "victim@example.com")[0])
	wantStatus(t, e.resetPassword(t, tok, newPassword), http.StatusNoContent)
	wantOAuthError(t, e.oauth(t, p, verified("attacker-gh", "victim@example.com")), "account_exists")
}

func TestOAuth_ProviderErrorIsLoggedWithoutSecrets(t *testing.T) {
	var logs bytes.Buffer
	e, p := oauthEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	p.err = errors.New("provider unreachable")
	f := e.startOAuth(t, "/auth/oauth/fake/login")
	code, state := p.authorize(t, f.authURL, verified("42", "ada@example.com"))
	wantOAuthError(t, e.callback(t, "fake", url.Values{"code": {code}, "state": {state}}, withCookie(f.cookie)), "provider_error")
	out := logs.String()
	if !strings.Contains(out, "provider unreachable") {
		t.Fatalf("logs = %s", out)
	}
	for _, secret := range []string{code, state, f.cookie.Value} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q in logs: %s", secret, out)
		}
	}
}

// Review M7 #4: navigation routes land on the app when rate limited; the
// API routes answer 429.
func TestOAuth_RateLimit(t *testing.T) {
	e, _ := oauthEnv(t, goauth.StrategyJWT, func(c *goauth.Config) {
		c.RateLimits.OAuthPerIP = goauth.Limit{Requests: 1, Window: time.Minute}
	})
	e.startOAuth(t, "/auth/oauth/fake/login")
	wantOAuthError(t, e.do(t, "GET", "/auth/oauth/fake/login", nil), "rate_limited")
	w := e.callback(t, "fake", url.Values{"state": {"x"}})
	wantOAuthError(t, w, "rate_limited")
	var cleared bool
	for _, c := range w.Result().Cookies() {
		cleared = cleared || (c.Name == "goauth_oauth" && c.MaxAge < 0)
	}
	if !cleared {
		t.Fatal("verifier cookie not cleared on a limited callback")
	}
	wantError(t, e.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": "x"}), http.StatusTooManyRequests, "rate_limited")
}

// Review M7 #7: a verified email that goauth cannot use is logged.
func TestOAuth_UnusableVerifiedEmailIsLogged(t *testing.T) {
	var logs bytes.Buffer
	e, p := oauthEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	wantOAuthError(t, e.oauth(t, p, verified("4", "not-an-email")), "email_unverified")
	if !strings.Contains(logs.String(), "unusable email") {
		t.Fatalf("logs = %s", logs.String())
	}
}

func TestOAuth_DefaultLimit(t *testing.T) {
	e, _ := oauthEnv(t, goauth.StrategyCookie)
	for range 14 {
		e.startOAuth(t, "/auth/oauth/fake/login")
	}
	wantOAuthError(t, e.do(t, "GET", "/auth/oauth/fake/login", nil), "rate_limited")
}

// S6/G9: events for sign-up, sign-in, failures and linking.
func TestOAuth_Audit(t *testing.T) {
	sink := &recordingSink{}
	e, p := oauthEnv(t, goauth.StrategyJWT, withAudit(sink))
	cred := e.signedIn(t, goauth.StrategyJWT, e.oauth(t, p, verified("42", "ada@example.com"), client))
	ada := e.me(t, cred)["user_id"].(string)
	oauthMeta := map[string]string{"method": "oauth", "provider": "fake"}
	wantEvents(t, e, sink.take()[:1], want{goauth.EventRegister, goauth.OutcomeSuccess, ada, oauthMeta})

	frag, _ := url.ParseQuery(landing(t, e.oauth(t, p, verified("42", "ada@example.com"), client)).Fragment)
	wantStatus(t, e.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": frag.Get("code")}, client), http.StatusOK)
	wantEvents(t, e, sink.take(), want{goauth.EventLoginSuccess, goauth.OutcomeSuccess, ada,
		map[string]string{"strategy": "jwt", "method": "oauth", "provider": "fake"}})

	e.register(t, "bob@example.com")
	sink.take()
	wantOAuthError(t, e.oauth(t, p, verified("7", "bob@example.com"), client), "account_exists")
	wantEvents(t, e, sink.take(), want{goauth.EventLoginFailure, goauth.OutcomeFailure, "",
		map[string]string{"method": "oauth", "provider": "fake", "reason": "account_exists"}})

	access, _ := e.loginJWT(t, "bob@example.com")
	bob := e.me(t, withBearer(access))["user_id"].(string)
	sink.take()
	code := e.linkCode(t, p, withBearer(access), verified("8", "bob@example.com"), client)
	sink.take()
	wantStatus(t, e.completeLink(t, code, withBearer(access), client), http.StatusNoContent)
	wantEvents(t, e, sink.take(), want{goauth.EventOAuthLink, goauth.OutcomeSuccess, bob, map[string]string{"provider": "fake"}})
}

func TestOAuth_EndpointsAbsentWhenOff(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	for _, path := range []string{"/auth/oauth/fake/login", "/auth/oauth/fake/callback"} {
		wantStatus(t, e.do(t, "GET", path, nil), http.StatusNotFound)
	}
	for _, path := range []string{"/auth/oauth/fake/link", "/auth/oauth/fake/link/complete", "/auth/oauth/fake/exchange"} {
		wantStatus(t, e.do(t, "POST", path, nil), http.StatusNotFound)
	}
	c, _ := oauthEnv(t, goauth.StrategyCookie)
	wantStatus(t, c.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": "x"}), http.StatusNotFound)
}

func TestNewRejectsInvalidOAuthConfig(t *testing.T) {
	cases := map[string]func(*goauth.Config){
		"no providers but URLs":    func(c *goauth.Config) { c.OAuth.Providers = nil },
		"missing callback URL":     func(c *goauth.Config) { c.OAuth.CallbackURL = "" },
		"missing redirect URL":     func(c *goauth.Config) { c.OAuth.RedirectURL = "" },
		"http callback":            func(c *goauth.Config) { c.OAuth.CallbackURL = "http://api.example.com/auth" },
		"http redirect":            func(c *goauth.Config) { c.OAuth.RedirectURL = "http://app.example.com/" },
		"relative redirect":        func(c *goauth.Config) { c.OAuth.RedirectURL = "/after" },
		"redirect with fragment":   func(c *goauth.Config) { c.OAuth.RedirectURL = appRedirect + "#x" },
		"callback with query":      func(c *goauth.Config) { c.OAuth.CallbackURL = callbackBase + "?a=1" },
		"no identity store":        func(c *goauth.Config) { c.OAuthIdentities = nil },
		"no one-time token store":  func(c *goauth.Config) { c.OneTimeTokens = nil },
		"nil provider":             func(c *goauth.Config) { c.OAuth.Providers = []goauth.OAuthProvider{nil} },
		"invalid provider name":    func(c *goauth.Config) { c.OAuth.Providers = []goauth.OAuthProvider{newFakeProvider("Git Hub")} },
		"empty provider name":      func(c *goauth.Config) { c.OAuth.Providers = []goauth.OAuthProvider{newFakeProvider("")} },
		"duplicate provider names": func(c *goauth.Config) { c.OAuth.Providers = append(c.OAuth.Providers, newFakeProvider("fake")) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			key, _ := keys(t)
			cfg := goauth.Config{Strategy: goauth.StrategyJWT, Users: memory.NewUserStore(),
				RefreshTokens: memory.NewRefreshTokenStore(), Password: goauth.PasswordConfig{BcryptCost: testCost},
				JWT: goauth.JWTConfig{SigningKey: key, Issuer: testIssuer, Audience: testAudience}}
			withOAuth(newFakeProvider("fake"))(&cfg)
			mutate(&cfg)
			if _, err := goauth.New(cfg); !errors.Is(err, goauth.ErrInvalidConfig) {
				t.Fatalf("got %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// http is accepted for localhost, and the cookie is then not Secure.
func TestOAuth_LocalhostCallback(t *testing.T) {
	e, _ := oauthEnv(t, goauth.StrategyJWT, func(c *goauth.Config) {
		c.OAuth.CallbackURL = "http://localhost:8080/api/auth"
		c.OAuth.RedirectURL = "http://localhost:3000/after"
	})
	f := e.startOAuth(t, "/auth/oauth/fake/login")
	if f.cookie.Secure || f.cookie.Path != "/api/auth/oauth/" {
		t.Fatalf("cookie = %+v", f.cookie)
	}
}

// A user disabled between the callback and the exchange gets no tokens.
func TestOAuth_ExchangeForDisabledUser(t *testing.T) {
	store := disablingStore{UserStore: memory.NewUserStore(), disabled: map[string]bool{}}
	e, p := oauthEnv(t, goauth.StrategyJWT, func(c *goauth.Config) { c.Users = store })
	frag, _ := url.ParseQuery(landing(t, e.oauth(t, p, verified("42", "ada@example.com"))).Fragment)
	u, err := store.GetByEmail(context.Background(), "ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	store.disabled[u.ID] = true
	wantError(t, e.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": frag.Get("code")}),
		http.StatusBadRequest, "invalid_code")
}
