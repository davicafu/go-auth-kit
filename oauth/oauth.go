// Package oauth provides goauth.OAuthProvider implementations for GitHub
// and Google, built on golang.org/x/oauth2.
package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/oauth2"

	"github.com/davicafu/goauth"
)

// maxResponseSize bounds the provider API responses read.
const maxResponseSize = 1 << 20

// provider is an OAuthProvider for one service. goauth computes the PKCE
// challenge; the provider passes it and the verifier through.
type provider struct {
	name    string
	cfg     oauth2.Config
	apiBase string
	client  *http.Client
	profile func(ctx context.Context, p *provider, tok *oauth2.Token) (goauth.OAuthProfile, error)
}

var _ goauth.OAuthProvider = (*provider)(nil)

func newProvider(name, clientID, clientSecret string, endpoint oauth2.Endpoint, scopes []string, apiBase string,
	profile func(context.Context, *provider, *oauth2.Token) (goauth.OAuthProfile, error)) goauth.OAuthProvider {
	return &provider{
		name:    name,
		cfg:     oauth2.Config{ClientID: clientID, ClientSecret: clientSecret, Endpoint: endpoint, Scopes: scopes},
		apiBase: apiBase,
		client:  &http.Client{Timeout: 10 * time.Second},
		profile: profile,
	}
}

func (p *provider) Name() string { return p.name }

func (p *provider) AuthCodeURL(state, codeChallenge, redirectURI string) string {
	c := p.cfg
	c.RedirectURL = redirectURI
	return c.AuthCodeURL(state,
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"))
}

func (p *provider) Exchange(ctx context.Context, code, codeVerifier, redirectURI string) (goauth.OAuthProfile, error) {
	c := p.cfg
	c.RedirectURL = redirectURI
	ctx = context.WithValue(ctx, oauth2.HTTPClient, p.client)
	tok, err := c.Exchange(ctx, code, oauth2.VerifierOption(codeVerifier))
	if err != nil {
		return goauth.OAuthProfile{}, fmt.Errorf("%s: exchange code: %w", p.name, err)
	}
	prof, err := p.profile(ctx, p, tok)
	if err != nil {
		return goauth.OAuthProfile{}, fmt.Errorf("%s: %w", p.name, err)
	}
	if prof.Subject == "" {
		return goauth.OAuthProfile{}, fmt.Errorf("%s: profile has no subject", p.name)
	}
	return prof, nil
}

// getJSON GETs an API path with the access token and decodes the answer.
func (p *provider) getJSON(ctx context.Context, tok *oauth2.Token, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.apiBase+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if p.name == "github" {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	tok.SetAuthHeader(req)
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(dst); err != nil {
		return fmt.Errorf("GET %s: decode: %w", path, err)
	}
	return nil
}

// GitHub returns a provider named "github" for a GitHub OAuth app. It asks
// for the user:email scope and uses the account's primary email, which is
// verified only if GitHub says so.
func GitHub(clientID, clientSecret string) goauth.OAuthProvider {
	// #nosec G101 -- public endpoint URLs, not credentials.
	return newProvider("github", clientID, clientSecret, oauth2.Endpoint{
		AuthURL:   "https://github.com/login/oauth/authorize",
		TokenURL:  "https://github.com/login/oauth/access_token",
		AuthStyle: oauth2.AuthStyleInParams,
	}, []string{"user:email"}, "https://api.github.com", githubProfile)
}

func githubProfile(ctx context.Context, p *provider, tok *oauth2.Token) (goauth.OAuthProfile, error) {
	var user struct {
		ID int64 `json:"id"`
	}
	if err := p.getJSON(ctx, tok, "/user", &user); err != nil {
		return goauth.OAuthProfile{}, err
	}
	if user.ID == 0 {
		return goauth.OAuthProfile{}, errors.New("user has no id")
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := p.getJSON(ctx, tok, "/user/emails", &emails); err != nil {
		return goauth.OAuthProfile{}, err
	}
	prof := goauth.OAuthProfile{Subject: strconv.FormatInt(user.ID, 10)}
	for _, e := range emails {
		if e.Primary {
			prof.Email, prof.EmailVerified = e.Email, e.Verified
		}
	}
	return prof, nil
}

// Google returns a provider named "google" for a Google OAuth client. It
// asks for the openid and email scopes and reads the OpenID Connect
// userinfo endpoint.
func Google(clientID, clientSecret string) goauth.OAuthProvider {
	// #nosec G101 -- public endpoint URLs, not credentials.
	return newProvider("google", clientID, clientSecret, oauth2.Endpoint{
		AuthURL:   "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:  "https://oauth2.googleapis.com/token",
		AuthStyle: oauth2.AuthStyleInParams,
	}, []string{"openid", "email"}, "https://openidconnect.googleapis.com", googleProfile)
}

func googleProfile(ctx context.Context, p *provider, tok *oauth2.Token) (goauth.OAuthProfile, error) {
	var info struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := p.getJSON(ctx, tok, "/v1/userinfo", &info); err != nil {
		return goauth.OAuthProfile{}, err
	}
	return goauth.OAuthProfile{Subject: info.Sub, Email: info.Email, EmailVerified: info.EmailVerified}, nil
}
