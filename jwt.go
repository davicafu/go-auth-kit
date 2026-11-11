package goauth

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var errInvalidToken = errors.New("goauth: invalid access token")

// jwtKeys signs and verifies RS256 access tokens. Keys are identified by
// their RFC 7638 thumbprint, used as "kid".
type jwtKeys struct {
	signing    *rsa.PrivateKey
	signingKID string
	public     map[string]*rsa.PublicKey // kid -> key, signing key included
	jwks       []byte                    // pre-rendered JWKS document
	issuer     string
	audience   string
	accessTTL  time.Duration
	refreshTTL time.Duration
}

type accessClaims struct {
	Email string   `json:"email"`
	Roles []string `json:"roles,omitempty"`
	jwt.RegisteredClaims
}

func newJWTKeys(c JWTConfig) (*jwtKeys, error) {
	if c.SigningKey == nil {
		return nil, fmt.Errorf("%w: JWT.SigningKey is required", ErrInvalidConfig)
	}
	if c.Issuer == "" || c.Audience == "" {
		return nil, fmt.Errorf("%w: JWT.Issuer and JWT.Audience are required", ErrInvalidConfig)
	}
	if c.AccessTTL < 0 || c.RefreshTTL < 0 {
		return nil, fmt.Errorf("%w: JWT TTLs must not be negative", ErrInvalidConfig)
	}
	k := &jwtKeys{
		signing:    c.SigningKey,
		public:     make(map[string]*rsa.PublicKey),
		issuer:     c.Issuer,
		audience:   c.Audience,
		accessTTL:  c.AccessTTL,
		refreshTTL: c.RefreshTTL,
	}
	if k.accessTTL == 0 {
		k.accessTTL = DefaultAccessTTL
	}
	if k.refreshTTL == 0 {
		k.refreshTTL = DefaultRefreshTTL
	}

	var set struct {
		Keys []jwk `json:"keys"`
	}
	for i, pub := range append([]*rsa.PublicKey{&c.SigningKey.PublicKey}, c.VerificationKeys...) {
		if pub == nil || pub.N == nil || pub.N.BitLen() < minRSAKeyBits {
			return nil, fmt.Errorf("%w: RSA keys must be at least %d bits", ErrInvalidConfig, minRSAKeyBits)
		}
		j := newJWK(pub)
		if i == 0 {
			k.signingKID = j.Kid
		}
		if _, dup := k.public[j.Kid]; dup {
			continue
		}
		k.public[j.Kid] = pub
		set.Keys = append(set.Keys, j)
	}
	var err error
	if k.jwks, err = json.Marshal(set); err != nil {
		return nil, fmt.Errorf("goauth: render JWKS: %w", err)
	}
	return k, nil
}

func (k *jwtKeys) issue(id Identity, now time.Time) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, accessClaims{
		Email: id.Email,
		Roles: id.Roles,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    k.issuer,
			Subject:   id.UserID,
			Audience:  jwt.ClaimStrings{k.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(k.accessTTL)),
		},
	})
	tok.Header["kid"] = k.signingKID
	s, err := tok.SignedString(k.signing)
	if err != nil {
		return "", fmt.Errorf("goauth: sign access token: %w", err)
	}
	return s, nil
}

// verify accepts only RS256 tokens signed by a known kid, from our issuer,
// for our audience, with an expiry in the future and a subject.
func (k *jwtKeys) verify(raw string, now time.Time) (Identity, error) {
	var claims accessClaims
	_, err := jwt.ParseWithClaims(raw, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if pub, ok := k.public[kid]; ok {
			return pub, nil
		}
		return nil, errInvalidToken
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(k.issuer),
		jwt.WithAudience(k.audience),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	if err != nil || claims.Subject == "" {
		return Identity{}, errInvalidToken
	}
	id := Identity{UserID: claims.Subject, Email: claims.Email, Roles: claims.Roles}
	if claims.IssuedAt != nil {
		id.issuedAt = claims.IssuedAt.Time
	}
	return id, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func newJWK(pub *rsa.PublicKey) jwk {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	// RFC 7638: SHA-256 over the required members in lexicographic order.
	thumb := sha256.Sum256([]byte(`{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`))
	return jwk{Kty: "RSA", Use: "sig", Alg: "RS256", Kid: base64.RawURLEncoding.EncodeToString(thumb[:]), N: n, E: e}
}

// JWKSHandler serves the public keys as a JSON Web Key Set, normally at
// GET /.well-known/jwks.json. Any service can use it to verify access
// tokens. With StrategyCookie it responds 404.
func (a *Auth) JWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.jwt == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(a.jwt.jwks)
	})
}
