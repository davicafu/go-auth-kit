package goauth_test

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

func TestJWT_LoginReturnsTokens(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	e.register(t, "ada@example.com")

	w := e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": "correct horse"})
	wantStatus(t, w, http.StatusOK)
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("JWT strategy must not set cookies")
	}
	body := decode(t, w)
	if body["token_type"] != "Bearer" || body["expires_in"] != float64(15*60) {
		t.Fatalf("token_type/expires_in = %v/%v", body["token_type"], body["expires_in"])
	}
	refresh, _ := body["refresh_token"].(string)
	if len(refresh) < 43 {
		t.Fatalf("refresh token %q is shorter than 256 bits", refresh)
	}
	if _, err := e.tokens.Get(context.Background(), refresh); !errors.Is(err, goauth.ErrTokenNotFound) {
		t.Fatalf("raw refresh token must not be stored, Get(raw) = %v", err)
	}
}

func TestJWT_AuthenticateAndMe(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	reg := e.register(t, "ada@example.com")
	access, _ := e.loginJWT(t, "ada@example.com")

	for _, path := range []string{"/auth/me", "/app"} {
		w := e.do(t, "GET", path, nil, withBearer(access))
		wantStatus(t, w, http.StatusOK)
		if body := decode(t, w); body["user_id"] != reg["user_id"] || body["email"] != "ada@example.com" {
			t.Fatalf("%s body = %v", path, body)
		}
	}

	w := e.do(t, "GET", "/app", nil)
	wantError(t, w, http.StatusUnauthorized, "unauthenticated")
	if !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("WWW-Authenticate = %q", w.Header().Get("WWW-Authenticate"))
	}
}

func TestJWT_AccessTokenClaims(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	reg := e.register(t, "ada@example.com")
	access, _ := e.loginJWT(t, "ada@example.com")

	key, _ := keys(t)
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(access, claims, func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
		jwt.WithTimeFunc(e.clock.Now))
	if err != nil {
		t.Fatalf("parse issued token: %v", err)
	}
	if tok.Method.Alg() != "RS256" || tok.Header["kid"] == "" {
		t.Fatalf("alg=%v kid=%v", tok.Method.Alg(), tok.Header["kid"])
	}
	if claims["sub"] != reg["user_id"] || claims["iss"] != testIssuer || claims["email"] != "ada@example.com" {
		t.Fatalf("claims = %v", claims)
	}
	if aud, _ := claims.GetAudience(); len(aud) != 1 || aud[0] != testAudience {
		t.Fatalf("aud = %v", aud)
	}
	exp, _ := claims.GetExpirationTime()
	if !exp.Equal(e.clock.Now().Add(goauth.DefaultAccessTTL)) {
		t.Fatalf("exp = %v, want now + %v", exp, goauth.DefaultAccessTTL)
	}
}

func TestJWT_AccessTokenExpires(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	e.register(t, "ada@example.com")
	access, _ := e.loginJWT(t, "ada@example.com")

	e.clock.Advance(goauth.DefaultAccessTTL - time.Second)
	wantStatus(t, e.do(t, "GET", "/app", nil, withBearer(access)), http.StatusOK)
	e.clock.Advance(time.Second)
	wantStatus(t, e.do(t, "GET", "/app", nil, withBearer(access)), http.StatusUnauthorized)
}

// sign builds a token with arbitrary claims and key for attack tests.
func sign(t *testing.T, method jwt.SigningMethod, key any, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return s
}

func TestJWT_RejectsForgedTokens(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	reg := e.register(t, "ada@example.com")
	access, _ := e.loginJWT(t, "ada@example.com")
	key, other := keys(t)

	head, _, _ := jwt.NewParser().ParseUnverified(access, jwt.MapClaims{})
	kid := head.Header["kid"].(string)
	now := e.clock.Now()
	valid := func() jwt.MapClaims {
		return jwt.MapClaims{"sub": reg["user_id"], "email": "ada@example.com", "iss": testIssuer,
			"aud": testAudience, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	}
	with := func(k string, v any) jwt.MapClaims {
		c := valid()
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
		return c
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: mustMarshalPKIX(t, &key.PublicKey)})

	// Control: a token built the same way with the real key is accepted,
	// so every rejection below is caused by the single thing changed.
	wantStatus(t, e.do(t, "GET", "/app", nil, withBearer(sign(t, jwt.SigningMethodRS256, key, kid, valid()))), http.StatusOK)

	parts := strings.Split(access, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	tamperedPayload := strings.Replace(string(payload), `"ada@example.com"`, `"eve@example.com"`, 1)
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(tamperedPayload)) + "." + parts[2]

	noneTok := sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, kid, valid())

	cases := map[string]string{
		"tampered payload":            tampered,
		"alg none":                    noneTok,
		"HS256 keyed with public key": sign(t, jwt.SigningMethodHS256, pubPEM, kid, valid()),
		"signed by unknown key":       sign(t, jwt.SigningMethodRS256, other, kid, valid()),
		"unknown kid":                 sign(t, jwt.SigningMethodRS256, key, "unknown", valid()),
		"missing kid":                 sign(t, jwt.SigningMethodRS256, key, "", valid()),
		"wrong issuer":                sign(t, jwt.SigningMethodRS256, key, kid, with("iss", "https://evil.example.com")),
		"wrong audience":              sign(t, jwt.SigningMethodRS256, key, kid, with("aud", "other-api")),
		"missing exp":                 sign(t, jwt.SigningMethodRS256, key, kid, with("exp", nil)),
		"missing sub":                 sign(t, jwt.SigningMethodRS256, key, kid, with("sub", nil)),
		"not yet valid":               sign(t, jwt.SigningMethodRS256, key, kid, with("nbf", now.Add(time.Minute).Unix())),
		"garbage":                     "not.a.jwt",
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			wantError(t, e.do(t, "GET", "/app", nil, withBearer(tok)), http.StatusUnauthorized, "unauthenticated")
		})
	}

	t.Run("token without Bearer scheme", func(t *testing.T) {
		w := e.do(t, "GET", "/app", nil, withHeader("Authorization", access))
		wantStatus(t, w, http.StatusUnauthorized)
	})
}

func mustMarshalPKIX(t *testing.T, pub *rsa.PublicKey) []byte {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestJWT_RefreshIssuesNewAccessTokenWithoutRotation(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	e.register(t, "ada@example.com")
	_, refresh := e.loginJWT(t, "ada@example.com")

	e.clock.Advance(goauth.DefaultAccessTTL + time.Minute) // first access token expired
	for range 2 {                                          // the same refresh token keeps working: no rotation
		w := e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": refresh})
		wantStatus(t, w, http.StatusOK)
		body := decode(t, w)
		if _, rotated := body["refresh_token"]; rotated {
			t.Fatal("refresh must not return a new refresh token")
		}
		wantStatus(t, e.do(t, "GET", "/app", nil, withBearer(body["access_token"].(string))), http.StatusOK)
	}
}

func TestJWT_RefreshRejections(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	e.register(t, "ada@example.com")
	_, refresh := e.loginJWT(t, "ada@example.com")

	wantError(t, e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": "forged"}),
		http.StatusUnauthorized, "invalid_refresh_token")
	wantError(t, e.do(t, "POST", "/auth/refresh", map[string]string{}),
		http.StatusUnauthorized, "invalid_refresh_token")

	e.clock.Advance(goauth.DefaultRefreshTTL)
	wantError(t, e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": refresh}),
		http.StatusUnauthorized, "invalid_refresh_token")
}

func TestJWT_RefreshRejectsDisabledUser(t *testing.T) {
	store := disablingStore{UserStore: memory.NewUserStore(), disabled: map[string]bool{}}
	e := newEnv(t, goauth.StrategyJWT, func(c *goauth.Config) { c.Users = store })
	reg := e.register(t, "ada@example.com")
	_, refresh := e.loginJWT(t, "ada@example.com")

	store.disabled[reg["user_id"].(string)] = true
	wantError(t, e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": refresh}),
		http.StatusUnauthorized, "invalid_refresh_token")
}

func TestJWT_LogoutRevokesRefreshTokenOnly(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	e.register(t, "ada@example.com")
	access, refresh := e.loginJWT(t, "ada@example.com")

	wantStatus(t, e.do(t, "POST", "/auth/logout", map[string]string{"refresh_token": refresh}), http.StatusNoContent)
	wantError(t, e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": refresh}),
		http.StatusUnauthorized, "invalid_refresh_token")
	// Access tokens are stateless and stay valid until they expire (A5).
	wantStatus(t, e.do(t, "GET", "/app", nil, withBearer(access)), http.StatusOK)
	// Logging out twice, or with an unknown token, is not an error.
	wantStatus(t, e.do(t, "POST", "/auth/logout", map[string]string{"refresh_token": refresh}), http.StatusNoContent)
}

func TestJWT_LogoutAllRevokesEveryRefreshToken(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	e.register(t, "ada@example.com")
	e.register(t, "bob@example.com")
	access, laptop := e.loginJWT(t, "ada@example.com")
	_, phone := e.loginJWT(t, "ada@example.com")
	_, bob := e.loginJWT(t, "bob@example.com")

	w := e.do(t, "POST", "/auth/logout-all", nil, withBearer(access))
	wantStatus(t, w, http.StatusNoContent)
	if len(w.Result().Cookies()) != 0 {
		t.Fatalf("JWT logout-all set cookies: %v", w.Result().Cookies())
	}
	for _, tok := range []string{laptop, phone} {
		wantStatus(t, e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": tok}), http.StatusUnauthorized)
	}
	wantStatus(t, e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": bob}), http.StatusOK)
	wantStatus(t, e.do(t, "POST", "/auth/logout-all", nil), http.StatusUnauthorized)
}

type jwks struct {
	Keys []struct {
		Kty, Use, Alg, Kid, N, E string
	} `json:"keys"`
}

func fetchJWKS(t *testing.T, e *env) jwks {
	t.Helper()
	w := e.do(t, "GET", "/.well-known/jwks.json", nil)
	wantStatus(t, w, http.StatusOK)
	var set jwks
	if err := json.Unmarshal(w.Body.Bytes(), &set); err != nil {
		t.Fatalf("decode JWKS: %v", err)
	}
	return set
}

func publicKeyFromJWK(t *testing.T, n, e string) *rsa.PublicKey {
	t.Helper()
	nb, err1 := base64.RawURLEncoding.DecodeString(n)
	eb, err2 := base64.RawURLEncoding.DecodeString(e)
	if err1 != nil || err2 != nil {
		t.Fatalf("decode JWK: %v %v", err1, err2)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
}

func TestJWKS_VerifiesIssuedTokens(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	e.register(t, "ada@example.com")
	access, _ := e.loginJWT(t, "ada@example.com")

	set := fetchJWKS(t, e)
	if len(set.Keys) != 1 {
		t.Fatalf("JWKS has %d keys, want 1", len(set.Keys))
	}
	k := set.Keys[0]
	if k.Kty != "RSA" || k.Use != "sig" || k.Alg != "RS256" || k.Kid == "" {
		t.Fatalf("JWK = %+v", k)
	}
	// What any client in any language does: pick the key by kid and verify.
	pub := publicKeyFromJWK(t, k.N, k.E)
	_, err := jwt.Parse(access, func(tok *jwt.Token) (any, error) {
		if tok.Header["kid"] != k.Kid {
			return nil, errors.New("kid mismatch")
		}
		return pub, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithTimeFunc(e.clock.Now))
	if err != nil {
		t.Fatalf("verify with JWKS key: %v", err)
	}
}

func TestJWKS_KeyRotationKeepsOldTokensValid(t *testing.T) {
	_, other := keys(t)
	old := newEnv(t, goauth.StrategyJWT)
	old.register(t, "ada@example.com")
	oldAccess, _ := old.loginJWT(t, "ada@example.com")
	oldKid := fetchJWKS(t, old).Keys[0].Kid

	// Rotate: the new key signs, the old public key still verifies.
	rotated := newEnv(t, goauth.StrategyJWT, func(c *goauth.Config) {
		oldKey := c.JWT.SigningKey
		c.JWT.SigningKey = other
		c.JWT.VerificationKeys = []*rsa.PublicKey{&oldKey.PublicKey}
		c.Users = old.users
		c.Now = old.clock.Now
	})
	wantStatus(t, rotated.do(t, "GET", "/app", nil, withBearer(oldAccess)), http.StatusOK)

	set := fetchJWKS(t, rotated)
	kids := map[string]bool{}
	for _, k := range set.Keys {
		kids[k.Kid] = true
	}
	if len(set.Keys) != 2 || !kids[oldKid] {
		t.Fatalf("rotated JWKS kids = %v, want 2 keys including old %q", kids, oldKid)
	}
	newAccess, _ := rotated.loginJWT(t, "ada@example.com")
	tok, _, _ := jwt.NewParser().ParseUnverified(newAccess, jwt.MapClaims{})
	if tok.Header["kid"] == oldKid {
		t.Fatal("new tokens must be signed with the new key")
	}
}
