package goauth_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/store/memory"
)

// fakeCeremony plays the WebAuthn library: options carry a challenge, a
// response must echo it, and a login must raise the signature counter.
type fakeCeremony struct{}

type fakeState struct {
	Challenge string `json:"challenge"`
	UserID    string `json:"user_id,omitempty"`
}

// fakeResponse is what the fake authenticator sends back.
type fakeResponse struct {
	ID         string `json:"id"`
	Challenge  string `json:"challenge"`
	UserHandle string `json:"user_handle,omitempty"`
	Counter    int    `json:"counter,omitempty"`
}

func (fakeCeremony) BeginRegistration(_ context.Context, u goauth.PasskeyUser, existing []goauth.Passkey) (json.RawMessage, []byte, error) {
	challenge := rand.Text()
	exclude := []string{}
	for _, p := range existing {
		exclude = append(exclude, string(p.ID))
	}
	opts, _ := json.Marshal(map[string]any{
		"challenge": challenge, "user": base64.RawURLEncoding.EncodeToString(u.Handle), "exclude": exclude,
	})
	state, _ := json.Marshal(fakeState{Challenge: challenge, UserID: u.ID})
	return opts, state, nil
}

func (fakeCeremony) FinishRegistration(_ context.Context, u goauth.PasskeyUser, existing []goauth.Passkey, state, response []byte) (goauth.Passkey, error) {
	var st fakeState
	var resp fakeResponse
	if json.Unmarshal(state, &st) != nil || json.Unmarshal(response, &resp) != nil || resp.ID == "" {
		return goauth.Passkey{}, fmt.Errorf("%w: malformed", goauth.ErrInvalidPasskey)
	}
	if resp.Challenge != st.Challenge || st.UserID != u.ID {
		return goauth.Passkey{}, fmt.Errorf("%w: challenge", goauth.ErrInvalidPasskey)
	}
	for _, p := range existing {
		if string(p.ID) == resp.ID {
			return goauth.Passkey{}, fmt.Errorf("%w: excluded", goauth.ErrInvalidPasskey)
		}
	}
	return goauth.Passkey{ID: []byte(resp.ID), Data: []byte("0")}, nil
}

func (fakeCeremony) BeginLogin(context.Context) (json.RawMessage, []byte, error) {
	challenge := rand.Text()
	opts, _ := json.Marshal(map[string]string{"challenge": challenge})
	state, _ := json.Marshal(fakeState{Challenge: challenge})
	return opts, state, nil
}

func (fakeCeremony) FinishLogin(ctx context.Context, state, response []byte, lookup goauth.PasskeyLookup) (goauth.Passkey, error) {
	var st fakeState
	var resp fakeResponse
	if json.Unmarshal(state, &st) != nil || json.Unmarshal(response, &resp) != nil {
		return goauth.Passkey{}, fmt.Errorf("%w: malformed", goauth.ErrInvalidPasskey)
	}
	if resp.Challenge != st.Challenge {
		return goauth.Passkey{}, fmt.Errorf("%w: challenge", goauth.ErrInvalidPasskey)
	}
	handle, err := base64.RawURLEncoding.DecodeString(resp.UserHandle)
	if err != nil {
		return goauth.Passkey{}, fmt.Errorf("%w: handle", goauth.ErrInvalidPasskey)
	}
	_, passkeys, err := lookup(ctx, handle)
	if err != nil {
		return goauth.Passkey{}, err
	}
	for _, p := range passkeys {
		if string(p.ID) != resp.ID {
			continue
		}
		if stored, _ := strconv.Atoi(string(p.Data)); resp.Counter <= stored {
			return goauth.Passkey{}, fmt.Errorf("%w: counter %d after %d", goauth.ErrPasskeyCloned, resp.Counter, stored)
		}
		p.Data = []byte(strconv.Itoa(resp.Counter))
		return p, nil
	}
	return goauth.Passkey{}, fmt.Errorf("%w: unknown credential", goauth.ErrInvalidPasskey)
}

func withPasskeys(c *goauth.Config) {
	c.Passkeys = goauth.PasskeyConfig{Ceremony: fakeCeremony{}}
	c.PasskeyStore = memory.NewPasskeyStore()
	if c.OneTimeTokens == nil {
		c.OneTimeTokens = memory.NewOneTimeTokenStore()
	}
}

func passkeyEnv(t *testing.T, strategy goauth.Strategy, mutate ...func(*goauth.Config)) *env {
	t.Helper()
	return newEnv(t, strategy, append([]func(*goauth.Config){withPasskeys}, mutate...)...)
}

// device is a fake authenticator holding one passkey.
type device struct {
	id, handle string
	counter    int
}

// begin starts a ceremony and returns its session and options.
func (e *env) begin(t *testing.T, path string, opts ...reqOpt) (string, map[string]any) {
	t.Helper()
	w := e.do(t, "POST", path, nil, opts...)
	wantStatus(t, w, http.StatusOK)
	body := decode(t, w)
	session, _ := body["session"].(string)
	options, _ := body["options"].(map[string]any)
	if len(session) < 40 || options == nil {
		t.Fatalf("begin = %v", body)
	}
	return session, options
}

func (e *env) finish(t *testing.T, path, session string, credential any, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, "POST", path, map[string]any{"session": session, "credential": credential}, opts...)
}

// addPasskey registers a passkey with credential ID id for the signed-in
// user and returns the device and the finish response.
func (e *env) addPasskey(t *testing.T, cred reqOpt, id string, opts ...reqOpt) (*device, *httptest.ResponseRecorder) {
	t.Helper()
	session, options := e.begin(t, "/auth/passkeys/register/begin", append(opts, cred)...)
	resp := fakeResponse{ID: id, Challenge: options["challenge"].(string)}
	w := e.finish(t, "/auth/passkeys/register/finish", session, resp, append(opts, cred)...)
	return &device{id: id, handle: options["user"].(string)}, w
}

// mustAddPasskey registers a passkey and checks it was created.
func (e *env) mustAddPasskey(t *testing.T, cred reqOpt, id string) *device {
	t.Helper()
	d, w := e.addPasskey(t, cred, id)
	wantStatus(t, w, http.StatusCreated)
	if got := decode(t, w)["id"]; got != base64.RawURLEncoding.EncodeToString([]byte(id)) {
		t.Fatalf("id = %v", got)
	}
	return d
}

// passkeyLogin signs in with d, raising its counter as a real
// authenticator does.
func (e *env) passkeyLogin(t *testing.T, d *device, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	session, options := e.begin(t, "/auth/passkeys/login/begin", opts...)
	d.counter++
	resp := fakeResponse{ID: d.id, Challenge: options["challenge"].(string), UserHandle: d.handle, Counter: d.counter}
	return e.finish(t, "/auth/passkeys/login/finish", session, resp, opts...)
}

// credFromLogin returns a credential for the identity a login signed in.
func credFromLogin(t *testing.T, strategy goauth.Strategy, w *httptest.ResponseRecorder) reqOpt {
	t.Helper()
	wantStatus(t, w, http.StatusOK)
	if strategy == goauth.StrategyCookie {
		return withCookie(sessionCookie(t, w))
	}
	return withBearer(decode(t, w)["access_token"].(string))
}

func (e *env) listPasskeys(t *testing.T, cred reqOpt) []map[string]any {
	t.Helper()
	w := e.do(t, "GET", "/auth/passkeys", nil, cred)
	wantStatus(t, w, http.StatusOK)
	var body struct {
		Passkeys []map[string]any `json:"passkeys"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Passkeys == nil {
		t.Fatalf("list = %s", w.Body.String())
	}
	return body.Passkeys
}

// S1: a signed-in user registers a passkey, lists it, and signs in with
// it without an email, under both strategies.
func TestPasskey_RegisterAndSignIn(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e := passkeyEnv(t, strategy)
			ada := e.register(t, "ada@example.com")["user_id"].(string)
			cred := e.credFor(t, strategy, "ada@example.com")
			wantStatus(t, e.do(t, "POST", "/auth/passkeys/register/begin", nil), http.StatusUnauthorized)
			wantStatus(t, e.do(t, "GET", "/auth/passkeys", nil), http.StatusUnauthorized)

			d := e.mustAddPasskey(t, cred, "key-1")
			if d.handle != base64.RawURLEncoding.EncodeToString([]byte(ada)) {
				t.Fatalf("user handle = %q, want the user ID", d.handle)
			}
			list := e.listPasskeys(t, cred)
			if len(list) != 1 || list[0]["id"] != base64.RawURLEncoding.EncodeToString([]byte("key-1")) ||
				list[0]["created_at"] != e.clock.Now().Format(time.RFC3339) || list[0]["last_used_at"] != nil {
				t.Fatalf("list = %v", list)
			}

			e.clock.Advance(time.Minute)
			signedIn := credFromLogin(t, strategy, e.passkeyLogin(t, d))
			if got := e.me(t, signedIn); got["user_id"] != ada || got["email"] != "ada@example.com" {
				t.Fatalf("/me = %v", got)
			}
			if got := e.listPasskeys(t, cred)[0]["last_used_at"]; got != e.clock.Now().Format(time.RFC3339) {
				t.Fatalf("last_used_at = %v", got)
			}
			// The counter stored by the first login is enforced on the next.
			credFromLogin(t, strategy, e.passkeyLogin(t, d))
		})
	}
}

// P2: a session is used once, expires after 5 minutes, and serves only
// the ceremony that began it.
func TestPasskey_Session(t *testing.T) {
	e := passkeyEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	cred := e.credFor(t, goauth.StrategyCookie, "ada@example.com")

	session, options := e.begin(t, "/auth/passkeys/register/begin", cred)
	resp := fakeResponse{ID: "key-1", Challenge: options["challenge"].(string)}
	wantStatus(t, e.finish(t, "/auth/passkeys/register/finish", session, resp, cred), http.StatusCreated)
	wantError(t, e.finish(t, "/auth/passkeys/register/finish", session, resp, cred), http.StatusBadRequest, "invalid_session")

	session, options = e.begin(t, "/auth/passkeys/register/begin", cred)
	e.clock.Advance(5 * time.Minute)
	resp = fakeResponse{ID: "key-2", Challenge: options["challenge"].(string)}
	wantError(t, e.finish(t, "/auth/passkeys/register/finish", session, resp, cred), http.StatusBadRequest, "invalid_session")

	// A login session does not finish a registration, nor the reverse.
	session, options = e.begin(t, "/auth/passkeys/login/begin")
	resp = fakeResponse{ID: "key-3", Challenge: options["challenge"].(string)}
	wantError(t, e.finish(t, "/auth/passkeys/register/finish", session, resp, cred), http.StatusBadRequest, "invalid_session")
	session, _ = e.begin(t, "/auth/passkeys/register/begin", cred)
	wantError(t, e.finish(t, "/auth/passkeys/login/finish", session, resp), http.StatusBadRequest, "invalid_session")

	wantError(t, e.finish(t, "/auth/passkeys/login/finish", "", resp), http.StatusBadRequest, "invalid_session")
	if got := e.listPasskeys(t, cred); len(got) != 1 {
		t.Fatalf("list = %v, want only key-1", got)
	}
}

// P2: a registration is finished only by the user who began it.
func TestPasskey_RegistrationBoundToItsUser(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e := passkeyEnv(t, strategy)
			e.register(t, "ada@example.com")
			e.register(t, "mallory@example.com")
			ada := e.credFor(t, strategy, "ada@example.com")
			mallory := e.credFor(t, strategy, "mallory@example.com")

			session, options := e.begin(t, "/auth/passkeys/register/begin", ada)
			resp := fakeResponse{ID: "mallory-key", Challenge: options["challenge"].(string)}
			wantError(t, e.finish(t, "/auth/passkeys/register/finish", session, resp, mallory), http.StatusBadRequest, "invalid_session")
			if len(e.listPasskeys(t, ada)) != 0 || len(e.listPasskeys(t, mallory)) != 0 {
				t.Fatal("a passkey was stored")
			}
		})
	}
}

// P4: at most 5 passkeys per user, checked at begin and again at finish.
func TestPasskey_Limit(t *testing.T) {
	e := passkeyEnv(t, goauth.StrategyJWT)
	e.register(t, "ada@example.com")
	cred := e.credFor(t, goauth.StrategyJWT, "ada@example.com")
	for i := range 4 {
		e.mustAddPasskey(t, cred, fmt.Sprintf("key-%d", i))
	}
	// Two registrations begun at 4 passkeys: only one may finish.
	s1, o1 := e.begin(t, "/auth/passkeys/register/begin", cred)
	s2, o2 := e.begin(t, "/auth/passkeys/register/begin", cred)
	wantStatus(t, e.finish(t, "/auth/passkeys/register/finish", s1,
		fakeResponse{ID: "key-4", Challenge: o1["challenge"].(string)}, cred), http.StatusCreated)
	wantError(t, e.finish(t, "/auth/passkeys/register/finish", s2,
		fakeResponse{ID: "key-5", Challenge: o2["challenge"].(string)}, cred), http.StatusConflict, "passkey_limit")
	wantError(t, e.do(t, "POST", "/auth/passkeys/register/begin", nil, cred), http.StatusConflict, "passkey_limit")
	if got := e.listPasskeys(t, cred); len(got) != 5 {
		t.Fatalf("%d passkeys, want 5", len(got))
	}
}

// P4: failed verification registers nothing; a credential ID registered
// by one user cannot be registered by another.
func TestPasskey_RegistrationRefusals(t *testing.T) {
	e := passkeyEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	e.register(t, "bob@example.com")
	ada := e.credFor(t, goauth.StrategyCookie, "ada@example.com")
	bob := e.credFor(t, goauth.StrategyCookie, "bob@example.com")

	session, _ := e.begin(t, "/auth/passkeys/register/begin", ada)
	wantError(t, e.finish(t, "/auth/passkeys/register/finish", session,
		fakeResponse{ID: "key-1", Challenge: "wrong"}, ada), http.StatusBadRequest, "invalid_passkey")
	session, _ = e.begin(t, "/auth/passkeys/register/begin", ada)
	wantError(t, e.finish(t, "/auth/passkeys/register/finish", session, "not an object", ada),
		http.StatusBadRequest, "invalid_passkey")

	e.mustAddPasskey(t, ada, "shared")
	_, w := e.addPasskey(t, bob, "shared")
	wantError(t, w, http.StatusConflict, "passkey_exists")
	if len(e.listPasskeys(t, bob)) != 0 {
		t.Fatal("bob got a passkey")
	}
	wantError(t, e.do(t, "POST", "/auth/passkeys/register/finish", map[string]any{"session": 1}, ada),
		http.StatusBadRequest, "invalid_request")
}

// P4: every failed sign-in answers the same.
func TestPasskey_SignInRefusals(t *testing.T) {
	var logs bytes.Buffer
	store := disablingStore{UserStore: memory.NewUserStore(), disabled: map[string]bool{}}
	e := passkeyEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.Users = store
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	ada := e.register(t, "ada@example.com")["user_id"].(string)
	d := e.mustAddPasskey(t, e.credFor(t, goauth.StrategyCookie, "ada@example.com"), "key-1")
	login := "/auth/passkeys/login/finish"

	session, options := e.begin(t, "/auth/passkeys/login/begin")
	wantError(t, e.finish(t, login, session, fakeResponse{ID: "unknown", Challenge: options["challenge"].(string),
		UserHandle: d.handle, Counter: 1}), http.StatusUnauthorized, "invalid_credentials")

	session, _ = e.begin(t, "/auth/passkeys/login/begin")
	wantError(t, e.finish(t, login, session, fakeResponse{ID: d.id, Challenge: "wrong", UserHandle: d.handle, Counter: 1}),
		http.StatusUnauthorized, "invalid_credentials")

	session, options = e.begin(t, "/auth/passkeys/login/begin")
	wantError(t, e.finish(t, login, session, fakeResponse{ID: d.id, Challenge: options["challenge"].(string),
		UserHandle: base64.RawURLEncoding.EncodeToString([]byte("nobody")), Counter: 1}),
		http.StatusUnauthorized, "invalid_credentials")

	// A counter that does not go up is a possible clone: refused, logged.
	wantStatus(t, e.passkeyLogin(t, d), http.StatusOK)
	d.counter--
	wantError(t, e.passkeyLogin(t, d), http.StatusUnauthorized, "invalid_credentials")
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "possible cloned passkey") ||
		!strings.Contains(logs.String(), ada) {
		t.Fatalf("logs = %s", logs.String())
	}

	store.disabled[ada] = true
	wantError(t, e.passkeyLogin(t, d), http.StatusUnauthorized, "invalid_credentials")
}

// P4: a disabled account cannot register a passkey, even with an access
// token issued before it was disabled.
func TestPasskey_DisabledAccountCannotRegister(t *testing.T) {
	store := disablingStore{UserStore: memory.NewUserStore(), disabled: map[string]bool{}}
	e := passkeyEnv(t, goauth.StrategyJWT, func(c *goauth.Config) { c.Users = store })
	ada := e.register(t, "ada@example.com")["user_id"].(string)
	cred := e.credFor(t, goauth.StrategyJWT, "ada@example.com")
	session, options := e.begin(t, "/auth/passkeys/register/begin", cred)
	store.disabled[ada] = true
	wantError(t, e.finish(t, "/auth/passkeys/register/finish", session,
		fakeResponse{ID: "key-1", Challenge: options["challenge"].(string)}, cred), http.StatusForbidden, "account_disabled")
	wantError(t, e.do(t, "POST", "/auth/passkeys/register/begin", nil, cred), http.StatusForbidden, "account_disabled")
}

// P6: a user deletes only their own passkeys; a deleted one no longer
// signs in.
func TestPasskey_Delete(t *testing.T) {
	e := passkeyEnv(t, goauth.StrategyJWT)
	e.register(t, "ada@example.com")
	e.register(t, "bob@example.com")
	ada := e.credFor(t, goauth.StrategyJWT, "ada@example.com")
	bob := e.credFor(t, goauth.StrategyJWT, "bob@example.com")
	d := e.mustAddPasskey(t, ada, "key-1")
	e.mustAddPasskey(t, ada, "key-2")
	path := "/auth/passkeys/" + base64.RawURLEncoding.EncodeToString([]byte("key-1"))

	wantStatus(t, e.do(t, "DELETE", path, nil), http.StatusUnauthorized)
	wantError(t, e.do(t, "DELETE", path, nil, bob), http.StatusNotFound, "not_found")
	wantError(t, e.do(t, "DELETE", "/auth/passkeys/not*base64", nil, ada), http.StatusNotFound, "not_found")
	wantStatus(t, e.do(t, "DELETE", path, nil, ada), http.StatusNoContent)
	wantError(t, e.do(t, "DELETE", path, nil, ada), http.StatusNotFound, "not_found")
	if got := e.listPasskeys(t, ada); len(got) != 1 || got[0]["id"] != base64.RawURLEncoding.EncodeToString([]byte("key-2")) {
		t.Fatalf("list = %v", got)
	}
	wantError(t, e.passkeyLogin(t, d), http.StatusUnauthorized, "invalid_credentials")
}

// P4: a password reset removes every passkey, so one registered by
// whoever controlled the account before no longer signs in.
func TestPasskey_ResetRemovesPasskeys(t *testing.T) {
	m := &recordingMailer{}
	e := passkeyEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { emailLinks(m, c.OneTimeTokens)(c) })
	e.register(t, "victim@example.com")
	d := e.mustAddPasskey(t, e.credFor(t, goauth.StrategyCookie, "victim@example.com"), "squatter-key")

	tok := linkToken(t, e.forgot(t, m, "victim@example.com")[0])
	wantStatus(t, e.resetPassword(t, tok, newPassword), http.StatusNoContent)
	wantError(t, e.passkeyLogin(t, d), http.StatusUnauthorized, "invalid_credentials")
}

// P7: every passkey endpoint counts toward PasskeyPerIP.
func TestPasskey_RateLimit(t *testing.T) {
	e := passkeyEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.RateLimits.PasskeyPerIP = goauth.Limit{Requests: 2, Window: time.Minute}
	})
	e.begin(t, "/auth/passkeys/login/begin")
	wantStatus(t, e.do(t, "POST", "/auth/passkeys/login/finish", map[string]any{"session": "x"}), http.StatusBadRequest)
	w := e.do(t, "POST", "/auth/passkeys/login/begin", nil)
	wantError(t, w, http.StatusTooManyRequests, "rate_limited")
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
}

// P8: sign-ins, registrations and deletions are audited.
func TestPasskey_Audit(t *testing.T) {
	sink := &recordingSink{}
	e := passkeyEnv(t, goauth.StrategyJWT, withAudit(sink))
	ada := e.register(t, "ada@example.com")["user_id"].(string)
	cred := e.credFor(t, goauth.StrategyJWT, "ada@example.com")
	sink.take()
	keyID := base64.RawURLEncoding.EncodeToString([]byte("key-1"))

	d, w := e.addPasskey(t, cred, "key-1", client)
	wantStatus(t, w, http.StatusCreated)
	wantEvents(t, e, sink.take(), want{goauth.EventPasskeyRegister, goauth.OutcomeSuccess, ada,
		map[string]string{"passkey_id": keyID}})

	_, w = e.addPasskey(t, cred, "key-1", client) // excluded by the ceremony
	wantStatus(t, w, http.StatusBadRequest)
	wantEvents(t, e, sink.take(), want{goauth.EventPasskeyRegister, goauth.OutcomeFailure, ada,
		map[string]string{"reason": "invalid_passkey"}})

	wantStatus(t, e.passkeyLogin(t, d, client), http.StatusOK)
	wantEvents(t, e, sink.take(), want{goauth.EventLoginSuccess, goauth.OutcomeSuccess, ada,
		map[string]string{"strategy": "jwt", "method": "passkey", "passkey_id": keyID}})

	d.counter = 0
	wantStatus(t, e.passkeyLogin(t, d, client), http.StatusUnauthorized)
	wantEvents(t, e, sink.take(), want{goauth.EventLoginFailure, goauth.OutcomeFailure, "",
		map[string]string{"method": "passkey", "reason": "invalid_credentials"}})

	wantStatus(t, e.do(t, "DELETE", "/auth/passkeys/"+keyID, nil, cred, client), http.StatusNoContent)
	wantEvents(t, e, sink.take(), want{goauth.EventPasskeyDelete, goauth.OutcomeSuccess, ada,
		map[string]string{"passkey_id": keyID}})
}

// S3: with passkeys off there are no endpoints.
func TestPasskey_EndpointsAbsentWhenOff(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	for _, path := range []string{"/auth/passkeys/register/begin", "/auth/passkeys/register/finish",
		"/auth/passkeys/login/begin", "/auth/passkeys/login/finish"} {
		wantStatus(t, e.do(t, "POST", path, nil), http.StatusNotFound)
	}
	wantStatus(t, e.do(t, "GET", "/auth/passkeys", nil), http.StatusNotFound)
	wantStatus(t, e.do(t, "DELETE", "/auth/passkeys/abc", nil), http.StatusNotFound)
}

func TestNewRejectsInvalidPasskeyConfig(t *testing.T) {
	cases := map[string]func(*goauth.Config){
		"no passkey store":  func(c *goauth.Config) { withPasskeys(c); c.PasskeyStore = nil },
		"no one-time store": func(c *goauth.Config) { withPasskeys(c); c.OneTimeTokens = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := cookieConfig(memory.NewUserStore(), memory.NewSessionStore())
			mutate(&cfg)
			if _, err := goauth.New(cfg); !errors.Is(err, goauth.ErrInvalidConfig) {
				t.Fatalf("got %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// rogueCeremony returns a passkey its lookup never returned, as a buggy
// ceremony could.
type rogueCeremony struct {
	fakeCeremony
	skipLookup bool
}

func (c rogueCeremony) FinishLogin(ctx context.Context, state, response []byte, lookup goauth.PasskeyLookup) (goauth.Passkey, error) {
	if c.skipLookup {
		return goauth.Passkey{ID: []byte("key-1"), UserID: "someone"}, nil
	}
	p, err := c.fakeCeremony.FinishLogin(ctx, state, response, lookup)
	p.ID = []byte("other-key")
	return p, err
}

// A ceremony's result is checked against the lookup: a passkey the
// store does not hold for that user never signs in.
func TestPasskey_CeremonyResultChecked(t *testing.T) {
	for name, c := range map[string]rogueCeremony{"other passkey": {}, "no lookup": {skipLookup: true}} {
		t.Run(name, func(t *testing.T) {
			e := passkeyEnv(t, goauth.StrategyCookie, func(cfg *goauth.Config) {
				cfg.Passkeys.Ceremony = c
				cfg.Logger = slog.New(slog.DiscardHandler)
			})
			e.register(t, "ada@example.com")
			d := e.mustAddPasskey(t, e.credFor(t, goauth.StrategyCookie, "ada@example.com"), "key-1")
			w := e.passkeyLogin(t, d)
			wantError(t, w, http.StatusInternalServerError, "internal_error")
			for _, k := range w.Result().Cookies() {
				if k.Name == goauth.DefaultCookieName && k.Value != "" {
					t.Fatal("session cookie set")
				}
			}
		})
	}
}

// P4: a reset removes passkeys even while passkeys are off, so turning
// them back on does not revive a squatter's passkey.
func TestPasskey_ResetRemovesPasskeysWhenOff(t *testing.T) {
	m := &recordingMailer{}
	store := memory.NewPasskeyStore()
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		emailLinks(m, memory.NewOneTimeTokenStore())(c)
		c.PasskeyStore = store
	})
	ada := e.register(t, "ada@example.com")["user_id"].(string)
	if err := store.Create(context.Background(), goauth.Passkey{ID: []byte("k"), UserID: ada, Data: []byte("0")}); err != nil {
		t.Fatal(err)
	}
	tok := linkToken(t, e.forgot(t, m, "ada@example.com")[0])
	wantStatus(t, e.resetPassword(t, tok, newPassword), http.StatusNoContent)
	if got, _ := store.ListForUser(context.Background(), ada); len(got) != 0 {
		t.Fatalf("%d passkeys left", len(got))
	}
}
