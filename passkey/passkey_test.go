package passkey_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/passkey"
)

const (
	rpID   = "example.com"
	origin = "https://example.com"
)

var b64 = base64.RawURLEncoding

// authenticator is a software WebAuthn authenticator with one ES256 key,
// "none" attestation and a signature counter.
type authenticator struct {
	key     *ecdsa.PrivateKey
	credID  []byte
	rpID    string
	origin  string
	counter uint32
	noUV    bool   // leave the user-verified flag off
	synced  bool   // keep the counter at zero, as synced passkeys do
	handle  []byte // the user handle, learned at registration
}

func newAuthenticator(t *testing.T) *authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &authenticator{key: key, credID: []byte(rand.Text()), rpID: rpID, origin: origin}
}

type publicKeyOptions struct {
	PublicKey struct {
		Challenge              string              `json:"challenge"`
		User                   struct{ ID string } `json:"user"`
		RPID                   string              `json:"rpId"`
		UserVerification       string              `json:"userVerification"`
		Attestation            string              `json:"attestation"`
		AuthenticatorSelection struct {
			ResidentKey      string `json:"residentKey"`
			UserVerification string `json:"userVerification"`
		} `json:"authenticatorSelection"`
		ExcludeCredentials []struct{ ID string } `json:"excludeCredentials"`
		AllowCredentials   []struct{ ID string } `json:"allowCredentials"`
	} `json:"publicKey"`
}

func parseOptions(t *testing.T, raw json.RawMessage) publicKeyOptions {
	t.Helper()
	var o publicKeyOptions
	if err := json.Unmarshal(raw, &o); err != nil || o.PublicKey.Challenge == "" {
		t.Fatalf("options %s: %v", raw, err)
	}
	return o
}

func (a *authenticator) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return b
}

func (a *authenticator) authData(flags byte) []byte {
	rp := sha256.Sum256([]byte(a.rpID))
	flags |= 0x01 // user present
	if !a.noUV {
		flags |= 0x04
	}
	out := append(rp[:], flags)
	return binary.BigEndian.AppendUint32(out, a.counter)
}

// create answers navigator.credentials.create for options.
func (a *authenticator) create(t *testing.T, options json.RawMessage) []byte {
	t.Helper()
	o := parseOptions(t, options)
	handle, err := b64.DecodeString(o.PublicKey.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	a.handle = handle
	cose, err := webauthncbor.Marshal(map[int]any{
		1: 2, 3: -7, -1: 1, // EC2, ES256, P-256
		-2: a.key.X.FillBytes(make([]byte, 32)), -3: a.key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	authData := a.authData(0x40) // attested credential data
	authData = append(authData, make([]byte, 16)...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(a.credID))) // #nosec G115 -- test credential IDs are short
	authData = append(append(authData, a.credID...), cose...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		t.Fatal(err)
	}
	return a.credential(map[string]string{
		"clientDataJSON":    b64.EncodeToString(a.clientData("webauthn.create", o.PublicKey.Challenge)),
		"attestationObject": b64.EncodeToString(att),
	})
}

// get answers navigator.credentials.get for options, raising the counter.
func (a *authenticator) get(t *testing.T, options json.RawMessage) []byte {
	t.Helper()
	o := parseOptions(t, options)
	if !a.synced {
		a.counter++
	}
	authData := a.authData(0)
	clientData := a.clientData("webauthn.get", o.PublicKey.Challenge)
	sum := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(bytes.Clone(authData), sum[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return a.credential(map[string]string{
		"clientDataJSON":    b64.EncodeToString(clientData),
		"authenticatorData": b64.EncodeToString(authData),
		"signature":         b64.EncodeToString(sig),
		"userHandle":        b64.EncodeToString(a.handle),
	})
}

func (a *authenticator) credential(response map[string]string) []byte {
	id := b64.EncodeToString(a.credID)
	b, _ := json.Marshal(map[string]any{
		"id": id, "rawId": id, "type": "public-key", "response": response, "clientExtensionResults": map[string]any{},
	})
	return b
}

func newCeremony(t *testing.T) goauth.PasskeyCeremony {
	t.Helper()
	c, err := passkey.New(passkey.Config{RPID: rpID, RPDisplayName: "Example", RPOrigins: []string{origin}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

var ada = goauth.PasskeyUser{ID: "user-ada", Email: "ada@example.com", Handle: []byte("user-ada")}

// register runs a whole registration with a and returns the passkey.
func register(t *testing.T, c goauth.PasskeyCeremony, a *authenticator) goauth.Passkey {
	t.Helper()
	ctx := context.Background()
	options, state, err := c.BeginRegistration(ctx, ada, nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	p, err := c.FinishRegistration(ctx, ada, nil, state, a.create(t, options))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	p.UserID = ada.ID
	return p
}

// lookupOf serves user's passkeys for their handle.
func lookupOf(user goauth.PasskeyUser, ps ...goauth.Passkey) goauth.PasskeyLookup {
	return func(_ context.Context, handle []byte) (goauth.PasskeyUser, []goauth.Passkey, error) {
		if !bytes.Equal(handle, user.Handle) {
			return goauth.PasskeyUser{}, nil, goauth.ErrInvalidPasskey
		}
		return user, ps, nil
	}
}

// login runs a whole sign-in with a against the stored passkeys.
func login(t *testing.T, c goauth.PasskeyCeremony, a *authenticator, lookup goauth.PasskeyLookup) (goauth.Passkey, error) {
	t.Helper()
	ctx := context.Background()
	options, state, err := c.BeginLogin(ctx)
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	return c.FinishLogin(ctx, state, a.get(t, options), lookup)
}

// S1: a real registration and discoverable sign-in through go-webauthn,
// requiring a resident key and user verification.
func TestRegisterAndLogin(t *testing.T) {
	c := newCeremony(t)
	ctx := context.Background()
	options, _, err := c.BeginRegistration(ctx, ada, []goauth.Passkey{})
	if err != nil {
		t.Fatal(err)
	}
	o := parseOptions(t, options).PublicKey
	if o.User.ID != b64.EncodeToString(ada.Handle) || o.AuthenticatorSelection.ResidentKey != "required" ||
		o.AuthenticatorSelection.UserVerification != "required" || o.Attestation != "none" {
		t.Fatalf("registration options = %s", options)
	}

	a := newAuthenticator(t)
	p := register(t, c, a)
	if !bytes.Equal(p.ID, a.credID) || len(p.Data) == 0 {
		t.Fatalf("passkey = %+v", p)
	}

	options, _, err = c.BeginLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if o := parseOptions(t, options).PublicKey; o.UserVerification != "required" || len(o.AllowCredentials) != 0 || o.RPID != rpID {
		t.Fatalf("login options = %s", options)
	}

	other := register(t, c, newAuthenticator(t))
	for range 2 { // the second login checks the counter stored by the first
		used, err := login(t, c, a, lookupOf(ada, other, p))
		if err != nil {
			t.Fatalf("FinishLogin: %v", err)
		}
		if !bytes.Equal(used.ID, p.ID) || bytes.Equal(used.Data, p.Data) {
			t.Fatalf("used = %+v", used)
		}
		p.Data = used.Data
	}
}

// Review M8 #5: a stored credential that cannot be decoded is skipped,
// with a warning, instead of locking the user out of the others.
func TestUndecodableCredentialIsSkipped(t *testing.T) {
	var logs bytes.Buffer
	c, err := passkey.New(passkey.Config{RPID: rpID, RPDisplayName: "Example", RPOrigins: []string{origin},
		Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	a := newAuthenticator(t)
	p := register(t, c, a)
	corrupt := goauth.Passkey{ID: []byte("corrupt"), UserID: ada.ID, Data: []byte("{not json")}
	if _, err := login(t, c, a, lookupOf(ada, corrupt, p)); err != nil {
		t.Fatalf("login next to a corrupt credential: %v", err)
	}
	options, _, err := c.BeginRegistration(context.Background(), ada, []goauth.Passkey{corrupt, p})
	if err != nil {
		t.Fatalf("BeginRegistration next to a corrupt credential: %v", err)
	}
	if ex := parseOptions(t, options).PublicKey.ExcludeCredentials; len(ex) != 1 {
		t.Fatalf("excludeCredentials = %+v, want the decodable one", ex)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), b64.EncodeToString([]byte("corrupt"))) {
		t.Fatalf("logs = %s", logs.String())
	}
}

// Existing passkeys are excluded, so an authenticator is not registered
// twice.
func TestRegistrationExcludesExisting(t *testing.T) {
	c := newCeremony(t)
	a := newAuthenticator(t)
	p := register(t, c, a)
	options, _, err := c.BeginRegistration(context.Background(), ada, []goauth.Passkey{p})
	if err != nil {
		t.Fatal(err)
	}
	ex := parseOptions(t, options).PublicKey.ExcludeCredentials
	if len(ex) != 1 || ex[0].ID != b64.EncodeToString(a.credID) {
		t.Fatalf("excludeCredentials = %+v", ex)
	}
}

func wantInvalid(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, goauth.ErrInvalidPasskey) {
		t.Fatalf("got %v, want ErrInvalidPasskey", err)
	}
}

func TestRegistrationRefusals(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(a *authenticator){
		"wrong origin":         func(a *authenticator) { a.origin = "https://evil.example" },
		"wrong RP ID":          func(a *authenticator) { a.rpID = "evil.example" },
		"no user verification": func(a *authenticator) { a.noUV = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := newCeremony(t)
			a := newAuthenticator(t)
			mutate(a)
			options, state, err := c.BeginRegistration(ctx, ada, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.FinishRegistration(ctx, ada, nil, state, a.create(t, options))
			wantInvalid(t, err)
		})
	}

	t.Run("another ceremony's challenge", func(t *testing.T) {
		c := newCeremony(t)
		options, _, _ := c.BeginRegistration(ctx, ada, nil)
		_, state, _ := c.BeginRegistration(ctx, ada, nil)
		_, err := c.FinishRegistration(ctx, ada, nil, state, newAuthenticator(t).create(t, options))
		wantInvalid(t, err)
		// The library's debug info holds both challenges; none is reachable.
		var pe *protocol.Error
		if errors.As(err, &pe) || strings.Contains(fmt.Sprintf("%+v", err), parseOptions(t, options).PublicKey.Challenge) {
			t.Fatalf("error exposes debug info: %+v", err)
		}
	})

	t.Run("another user's ceremony", func(t *testing.T) {
		c := newCeremony(t)
		options, state, _ := c.BeginRegistration(ctx, ada, nil)
		bob := goauth.PasskeyUser{ID: "user-bob", Email: "bob@example.com", Handle: []byte("user-bob")}
		_, err := c.FinishRegistration(ctx, bob, nil, state, newAuthenticator(t).create(t, options))
		wantInvalid(t, err)
	})

	t.Run("malformed response", func(t *testing.T) {
		c := newCeremony(t)
		_, state, _ := c.BeginRegistration(ctx, ada, nil)
		_, err := c.FinishRegistration(ctx, ada, nil, state, []byte(`{"id":"x"}`))
		wantInvalid(t, err)
	})
}

func TestLoginRefusals(t *testing.T) {
	cases := map[string]func(a *authenticator){
		"wrong origin":         func(a *authenticator) { a.origin = "https://evil.example" },
		"wrong RP ID":          func(a *authenticator) { a.rpID = "evil.example" },
		"no user verification": func(a *authenticator) { a.noUV = true },
		"another key":          func(a *authenticator) { a.key = newAuthenticator(t).key },
		"unknown credential":   func(a *authenticator) { a.credID = []byte("unknown") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := newCeremony(t)
			a := newAuthenticator(t)
			p := register(t, c, a)
			mutate(a)
			_, err := login(t, c, a, lookupOf(ada, p))
			wantInvalid(t, err)
		})
	}

	t.Run("another ceremony's challenge", func(t *testing.T) {
		c := newCeremony(t)
		a := newAuthenticator(t)
		p := register(t, c, a)
		ctx := context.Background()
		options, _, _ := c.BeginLogin(ctx)
		_, state, _ := c.BeginLogin(ctx)
		_, err := c.FinishLogin(ctx, state, a.get(t, options), lookupOf(ada, p))
		wantInvalid(t, err)
	})

	t.Run("unknown user handle", func(t *testing.T) {
		c := newCeremony(t)
		a := newAuthenticator(t)
		p := register(t, c, a)
		a.handle = []byte("user-nobody")
		_, err := login(t, c, a, lookupOf(ada, p))
		wantInvalid(t, err)
	})

	t.Run("lookup failure is not a verification failure", func(t *testing.T) {
		c := newCeremony(t)
		a := newAuthenticator(t)
		register(t, c, a)
		boom := errors.New("store down")
		_, err := login(t, c, a, func(context.Context, []byte) (goauth.PasskeyUser, []goauth.Passkey, error) {
			return goauth.PasskeyUser{}, nil, boom
		})
		if !errors.Is(err, boom) || errors.Is(err, goauth.ErrInvalidPasskey) {
			t.Fatalf("got %v, want the lookup error only", err)
		}
	})
}

// P4: a counter that does not increase is a possible clone; a counter
// that stays at zero (synced passkeys) is not.
func TestCounter(t *testing.T) {
	c := newCeremony(t)
	a := newAuthenticator(t)
	p := register(t, c, a)
	used, err := login(t, c, a, lookupOf(ada, p))
	if err != nil {
		t.Fatal(err)
	}
	a.counter-- // replays the counter value already seen
	if _, err := login(t, c, a, lookupOf(ada, used)); !errors.Is(err, goauth.ErrPasskeyCloned) {
		t.Fatalf("got %v, want ErrPasskeyCloned", err)
	}

	synced := newAuthenticator(t)
	synced.synced = true
	p = register(t, c, synced)
	for range 2 {
		if p, err = login(t, c, synced, lookupOf(ada, p)); err != nil {
			t.Fatalf("zero counter: %v", err)
		}
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	for name, cfg := range map[string]passkey.Config{
		"no RP ID":    {RPDisplayName: "Example", RPOrigins: []string{origin}},
		"no origins":  {RPID: rpID, RPDisplayName: "Example"},
		"no name":     {RPID: rpID, RPOrigins: []string{origin}},
		"http origin": {RPID: rpID, RPDisplayName: "Example", RPOrigins: []string{"http://example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := passkey.New(cfg); err == nil {
				t.Fatal("New succeeded")
			}
		})
	}
	if _, err := passkey.New(passkey.Config{RPID: "localhost", RPDisplayName: "Dev", RPOrigins: []string{"http://localhost:3000"}}); err != nil {
		t.Fatalf("localhost: %v", err)
	}
}
