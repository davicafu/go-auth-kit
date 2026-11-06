package goauth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"
)

// Strategy selects how authenticated requests are recognised.
type Strategy int

const (
	// StrategyCookie uses server-side sessions referenced by an HttpOnly cookie.
	StrategyCookie Strategy = iota + 1
	// StrategyJWT uses RS256 access tokens in the Authorization header,
	// plus opaque refresh tokens.
	StrategyJWT
)

// Defaults applied when the corresponding Config field is zero.
const (
	DefaultCookieName = "goauth_session"
	DefaultSessionTTL = 24 * time.Hour
	DefaultAccessTTL  = 15 * time.Minute
	DefaultRefreshTTL = 30 * 24 * time.Hour
)

const (
	minRSAKeyBits = 2048
	// touchInterval bounds how often an idle-timeout session is written
	// back to the store: at most once per interval per session, or every
	// IdleTimeout/2 when the idle timeout is shorter.
	touchInterval = time.Minute
)

// CookieConfig configures StrategyCookie.
type CookieConfig struct {
	// Name of the session cookie. Zero means DefaultCookieName.
	Name string
	// Domain of the cookie. Empty means the request host only.
	Domain string
	// Path of the cookie. Empty means "/".
	Path string
	// Insecure drops the Secure flag. Only for local plain-HTTP development.
	Insecure bool
	// SameSite of the cookie. Zero means http.SameSiteLaxMode.
	// http.SameSiteNoneMode requires Insecure to be false.
	SameSite http.SameSite
	// TTL is the absolute lifetime of a session. Zero means DefaultSessionTTL.
	TTL time.Duration
	// IdleTimeout ends a session after this long without requests.
	// Zero disables it.
	IdleTimeout time.Duration
}

// JWTConfig configures StrategyJWT. Access tokens are signed with RS256.
type JWTConfig struct {
	// SigningKey signs new access tokens. Required, at least 2048 bits.
	SigningKey *rsa.PrivateKey
	// VerificationKeys are extra public keys accepted for verification and
	// published in the JWKS (which clients may cache for 5 minutes).
	// Rotate in three steps so no verifier sees an unknown kid:
	//  1. add the new public key here and wait at least 5 minutes;
	//  2. make the new key SigningKey and move the old public key here;
	//  3. remove the old key after AccessTTL has passed.
	VerificationKeys []*rsa.PublicKey
	// Issuer ("iss") and Audience ("aud") of access tokens. Required.
	Issuer   string
	Audience string
	// AccessTTL is the access-token lifetime. Zero means DefaultAccessTTL.
	AccessTTL time.Duration
	// RefreshTTL is the fixed refresh-token lifetime. Zero means DefaultRefreshTTL.
	RefreshTTL time.Duration
}

func resolveCookie(c CookieConfig) (CookieConfig, error) {
	if c.TTL < 0 || c.IdleTimeout < 0 {
		return c, fmt.Errorf("%w: Cookie.TTL and Cookie.IdleTimeout must not be negative", ErrInvalidConfig)
	}
	if c.Name == "" {
		c.Name = DefaultCookieName
	}
	if c.Path == "" {
		c.Path = "/"
	}
	if c.SameSite == 0 {
		c.SameSite = http.SameSiteLaxMode
	}
	if c.SameSite == http.SameSiteNoneMode && c.Insecure {
		return c, fmt.Errorf("%w: SameSite=None requires a Secure cookie", ErrInvalidConfig)
	}
	if c.TTL == 0 {
		c.TTL = DefaultSessionTTL
	}
	// http.SetCookie silently drops an invalid cookie, which would make
	// every login "succeed" without a session, so reject it up front.
	probe := http.Cookie{Name: c.Name, Value: "x", Path: c.Path, Domain: c.Domain} // #nosec G124 -- validation probe, never sent
	if err := probe.Valid(); err != nil {
		return c, fmt.Errorf("%w: invalid cookie attributes: %w", ErrInvalidConfig, err)
	}
	return c, nil
}

// newOpaqueToken returns 256 random bits, base64url-encoded. crypto/rand
// never fails on supported platforms (it crashes the program instead).
func newOpaqueToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashToken is how session IDs and refresh tokens are stored. SHA-256 is
// enough for 256-bit random values; no salt or slow hash is needed.
func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
