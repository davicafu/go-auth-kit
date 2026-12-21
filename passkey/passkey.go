// Package passkey provides a goauth.PasskeyCeremony built on
// github.com/go-webauthn/webauthn. It requires discoverable credentials
// (passkeys) and user verification, asks for no attestation, and refuses
// a sign-in whose signature counter did not increase.
//
// Pass the ceremony to goauth through Config.Passkeys.Ceremony.
package passkey

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	goauth "github.com/davicafu/go-auth-kit"
)

// ceremonyTimeout matches the lifetime of goauth's passkey sessions.
const ceremonyTimeout = 5 * time.Minute

// Config identifies the relying party: the site passkeys are bound to.
type Config struct {
	// RPID is the domain passkeys are registered for, for example
	// "example.com". Passkeys work on that domain and its subdomains.
	RPID string
	// RPDisplayName is shown by the authenticator, for example "Example".
	RPDisplayName string
	// RPOrigins are the origins the browser may run the ceremony from, for
	// example "https://app.example.com". Each must be https, or http only
	// for localhost.
	RPOrigins []string
	// Logger receives a warning for a stored credential that cannot be
	// decoded. Defaults to slog.Default().
	Logger *slog.Logger
}

// Ceremony is a goauth.PasskeyCeremony. Create it with New. It is safe for
// concurrent use.
type Ceremony struct {
	w      *webauthn.WebAuthn
	logger *slog.Logger
}

var _ goauth.PasskeyCeremony = (*Ceremony)(nil)

// New validates cfg and returns a Ceremony.
func New(cfg Config) (*Ceremony, error) {
	if cfg.RPID == "" || cfg.RPDisplayName == "" || len(cfg.RPOrigins) == 0 {
		return nil, errors.New("passkey: RPID, RPDisplayName and RPOrigins are required")
	}
	for _, o := range cfg.RPOrigins {
		u, err := url.Parse(o)
		secure := err == nil && (u.Scheme == "https" || (u.Scheme == "http" && u.Hostname() == "localhost"))
		if !secure || u.Host == "" {
			return nil, fmt.Errorf("passkey: origin %q must be https, or http only for localhost", o)
		}
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTimeout, TimeoutUVD: ceremonyTimeout}
	w, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPDisplayName,
		RPOrigins:     cfg.RPOrigins,
		Timeouts:      webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		return nil, fmt.Errorf("passkey: %w", err)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Ceremony{w: w, logger: logger}, nil
}

// user adapts a goauth user and their passkeys to webauthn.User.
type user struct {
	u           goauth.PasskeyUser
	credentials []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return u.u.Handle }
func (u *user) WebAuthnName() string                       { return u.u.Email }
func (u *user) WebAuthnDisplayName() string                { return u.u.Email }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// newUser decodes the user's credentials. One that cannot be decoded is
// left out, with a warning, so it does not lock the user out of the
// others.
func (c *Ceremony) newUser(ctx context.Context, u goauth.PasskeyUser, passkeys []goauth.Passkey) *user {
	out := &user{u: u, credentials: make([]webauthn.Credential, 0, len(passkeys))}
	for _, p := range passkeys {
		var cred webauthn.Credential
		if err := json.Unmarshal(p.Data, &cred); err != nil {
			c.logger.WarnContext(ctx, "passkey: stored credential cannot be decoded, skipped",
				"user_id", u.ID, "passkey_id", base64.RawURLEncoding.EncodeToString(p.ID), "err", err)
			continue
		}
		out.credentials = append(out.credentials, cred)
	}
	return out
}

// invalid marks a verification failure. Only the error's text is kept:
// go-webauthn errors carry debug info, such as the expected and received
// challenges, that must not reach a log handler walking the error chain.
func invalid(err error) error { return fmt.Errorf("%w: %s", goauth.ErrInvalidPasskey, err.Error()) }

// BeginRegistration implements goauth.PasskeyCeremony.
func (c *Ceremony) BeginRegistration(ctx context.Context, u goauth.PasskeyUser, existing []goauth.Passkey) (json.RawMessage, []byte, error) {
	wu := c.newUser(ctx, u, existing)
	exclude := make([]protocol.CredentialDescriptor, len(wu.credentials))
	for i := range wu.credentials {
		exclude[i] = wu.credentials[i].Descriptor()
	}
	creation, session, err := c.w.BeginRegistration(wu,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclude),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("passkey: begin registration: %w", err)
	}
	return marshal(creation, session)
}

// FinishRegistration implements goauth.PasskeyCeremony.
func (c *Ceremony) FinishRegistration(ctx context.Context, u goauth.PasskeyUser, existing []goauth.Passkey, state, response []byte) (goauth.Passkey, error) {
	var session webauthn.SessionData
	if err := json.Unmarshal(state, &session); err != nil {
		return goauth.Passkey{}, fmt.Errorf("passkey: decode session: %w", err)
	}
	wu := c.newUser(ctx, u, existing)
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return goauth.Passkey{}, invalid(err)
	}
	cred, err := c.w.CreateCredential(wu, session, parsed)
	if err != nil {
		return goauth.Passkey{}, invalid(err)
	}
	data, err := json.Marshal(cred)
	if err != nil {
		return goauth.Passkey{}, fmt.Errorf("passkey: encode credential: %w", err)
	}
	return goauth.Passkey{ID: bytes.Clone(cred.ID), Data: data}, nil
}

// BeginLogin implements goauth.PasskeyCeremony.
func (c *Ceremony) BeginLogin(context.Context) (json.RawMessage, []byte, error) {
	assertion, session, err := c.w.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, nil, fmt.Errorf("passkey: begin login: %w", err)
	}
	return marshal(assertion, session)
}

// FinishLogin implements goauth.PasskeyCeremony.
func (c *Ceremony) FinishLogin(ctx context.Context, state, response []byte, lookup goauth.PasskeyLookup) (goauth.Passkey, error) {
	var session webauthn.SessionData
	if err := json.Unmarshal(state, &session); err != nil {
		return goauth.Passkey{}, fmt.Errorf("passkey: decode session: %w", err)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return goauth.Passkey{}, invalid(err)
	}
	// The lookup's error is kept: a store failure must not read as a
	// verification failure. goauth checks the returned passkey against the
	// lookup's result itself.
	var lookupErr error
	handler := func(_, handle []byte) (webauthn.User, error) {
		u, passkeys, err := lookup(ctx, handle)
		if err != nil {
			lookupErr = err
			return nil, err
		}
		return c.newUser(ctx, u, passkeys), nil
	}
	_, cred, err := c.w.ValidatePasskeyLogin(handler, session, parsed)
	switch {
	case lookupErr != nil && !errors.Is(lookupErr, goauth.ErrInvalidPasskey):
		return goauth.Passkey{}, lookupErr
	case err != nil:
		return goauth.Passkey{}, invalid(err)
	case cred.Authenticator.CloneWarning:
		return goauth.Passkey{}, fmt.Errorf("%w: counter %d", goauth.ErrPasskeyCloned, cred.Authenticator.SignCount)
	}
	data, err := json.Marshal(cred)
	if err != nil {
		return goauth.Passkey{}, fmt.Errorf("passkey: encode credential: %w", err)
	}
	return goauth.Passkey{ID: bytes.Clone(cred.ID), Data: data}, nil
}

func marshal(options any, session *webauthn.SessionData) (json.RawMessage, []byte, error) {
	o, err := json.Marshal(options)
	if err != nil {
		return nil, nil, fmt.Errorf("passkey: encode options: %w", err)
	}
	s, err := json.Marshal(session)
	if err != nil {
		return nil, nil, fmt.Errorf("passkey: encode session: %w", err)
	}
	return o, s, nil
}
