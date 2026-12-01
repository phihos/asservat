package hub_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	"asservat.local/asservat/internal/hub"
)

// An OIDC ID token signs a user in with its name and groups; tokens for
// another client, expired tokens and tokens of another key are refused.
func TestOIDCBearer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer *httptest.Server
	var idToken func() string
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL, "jwks_uri": issuer.URL + "/keys", "authorization_endpoint": issuer.URL + "/auth",
				"token_endpoint": issuer.URL + "/token", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			// The code is the PKCE challenge that the sign-in began with.
			id, secret, _ := r.BasicAuth()
			challenge := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if id != "asservat" || secret != "client-secret" || r.FormValue("code") != base64.RawURLEncoding.EncodeToString(challenge[:]) ||
				!strings.HasSuffix(r.FormValue("redirect_uri"), "/auth/callback") {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": idToken()})
		}
	}))
	defer issuer.Close()
	sign := func(signer *rsa.PrivateKey, claims map[string]any) string {
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: signer}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
		if err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(claims)
		signed, err := s.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		token, _ := signed.CompactSerialize()
		return token
	}
	claims := func(audience string, expires time.Time) map[string]any {
		return map[string]any{"iss": issuer.URL, "aud": audience, "sub": "1234", "exp": expires.Unix(), "iat": time.Now().Unix(),
			"preferred_username": "alice", "groups": []string{"payments", "admins"}}
	}
	sso := &hub.Issuer{URL: issuer.URL, ClientID: "asservat", UserClaim: "preferred_username", GroupsClaim: "groups"}
	oauth := &oauth2.Config{ClientID: "asservat", ClientSecret: "client-secret", Scopes: []string{"openid"}}
	h, err := hub.New(hub.Config{MasterKey: bytes.Repeat([]byte{1}, 32), Retention: time.Hour, AdminGroups: []string{"admins"}, Verify: sso.Verify, Endpoint: sso.Endpoint, OAuth: oauth})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h.Handler())
	defer server.Close()
	oauth.RedirectURL = server.URL + "/auth/callback"
	me := func(token string) (int, hub.User) {
		req, _ := http.NewRequest("GET", server.URL+"/api/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var u hub.User
		json.NewDecoder(res.Body).Decode(&u)
		return res.StatusCode, u
	}
	in := time.Now().Add(time.Hour)
	if code, u := me(sign(key, claims("asservat", in))); code != 200 || u.Name != "alice" || len(u.Groups) != 2 || !u.Admin {
		t.Fatal("valid token", code, u)
	}
	// Names that begin with "system:" are Kubernetes's own (system:masters
	// may do everything): an identity provider's user is none of them, and
	// neither is a group it names, whatever its users may call themselves.
	reserved := claims("asservat", in)
	reserved["groups"] = []string{"payments", "system:masters"}
	if code, u := me(sign(key, reserved)); code != 200 || len(u.Groups) != 1 || u.Groups[0] != "payments" {
		t.Fatal("a group of Kubernetes's own was taken from the token", code, u)
	}
	reserved["preferred_username"] = "system:admin"
	if code, _ := me(sign(key, reserved)); code != 401 {
		t.Fatal("a user name of Kubernetes's own was taken from the token", code)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, token := range map[string]string{
		"another client": sign(key, claims("other-app", in)),
		"expired":        sign(key, claims("asservat", time.Now().Add(-time.Hour))),
		"another key":    sign(other, claims("asservat", in)),
		"no user claim":  sign(key, map[string]any{"iss": issuer.URL, "aud": "asservat", "sub": "1", "exp": in.Unix()}),
		"garbage":        "not-a-token",
	} {
		if code, _ := me(token); code != 401 {
			t.Errorf("%s: accepted with status %d", name, code)
		}
	}

	// The browser sign-in: the hub sends the browser to the issuer, takes
	// the code it comes back with and keeps the user in a session cookie.
	idToken = func() string { return sign(key, claims("asservat", in)) }
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) *http.Response {
		t.Helper()
		res, err := browser.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	if res := get("/api/me"); res.StatusCode != 401 {
		t.Fatal("signed in before the sign-in", res.StatusCode)
	}
	res := get("/auth/login")
	to, _ := url.Parse(res.Header.Get("Location"))
	q := to.Query()
	if res.StatusCode != 302 || to.Path != "/auth" || q.Get("client_id") != "asservat" || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" {
		t.Fatal("redirect to the issuer", res.StatusCode, to)
	}
	// A sign-in that goes wrong leads back to the sign-in page, which says what was the matter: the browser
	// came here by a redirect and would otherwise show the hub's answer to a program.
	if res := get("/auth/callback?code=" + q.Get("code_challenge") + "&state=other"); res.StatusCode != 302 || res.Header.Get("Location") != "/?signin=stale" {
		t.Fatal("a callback with another state", res.StatusCode)
	}
	if res := get("/auth/callback?code=wrong&state=" + q.Get("state")); res.StatusCode != 302 || res.Header.Get("Location") != "/?signin=failed" {
		t.Fatal("a callback with a code the issuer refuses", res.StatusCode)
	}
	if res := get("/auth/callback?code=" + q.Get("code_challenge") + "&state=" + q.Get("state")); res.StatusCode != 302 || res.Header.Get("Location") != "/" {
		t.Fatal("callback", res.StatusCode)
	}
	if res := get("/api/me"); res.StatusCode != 200 {
		t.Fatal("the session is not signed in", res.StatusCode)
	}
	if res, err := browser.Post(server.URL+"/auth/logout", "", nil); err != nil || res.StatusCode != 200 {
		t.Fatal("logout", err)
	}
	if res := get("/api/me"); res.StatusCode != 401 {
		t.Fatal("signed in after the sign-out", res.StatusCode)
	}
}

// The hub starts and works while the issuer of its single sign-on is away:
// who signs in with a token of the hub's own is not kept out by another
// service's outage. Signing in at the issuer says that it cannot be
// reached, and works once it answers, without a restart.
func TestTheHubWorksWhileTheIssuerIsAway(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	var issuer *httptest.Server
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "<html><body>Service Unavailable</body></html>", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/.well-known/openid-configuration" {
			json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL, "jwks_uri": issuer.URL + "/keys", "authorization_endpoint": issuer.URL + "/auth",
				"token_endpoint": issuer.URL + "/token", "id_token_signing_alg_values_supported": []string{"RS256"}})
		}
	}))
	defer issuer.Close()
	sso := &hub.Issuer{URL: issuer.URL, ClientID: "asservat", UserClaim: "preferred_username", GroupsClaim: "groups", Retry: 10 * time.Millisecond}
	h, err := hub.New(hub.Config{MasterKey: bytes.Repeat([]byte{1}, 32), Retention: time.Hour, AdminGroups: []string{"admins"},
		Users:  []hub.StaticUser{{Name: "alice", Token: "alice-token-of-the-hub-itself-0123456789", Groups: []string{"devs"}}},
		Verify: sso.Verify, Endpoint: sso.Endpoint, OAuth: &oauth2.Config{ClientID: "asservat", RedirectURL: "https://hub.example.com/auth/callback", Scopes: []string{"openid"}}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h.Handler())
	defer server.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path, token string) (int, string, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", server.URL+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body), res.Header.Get("Location")
	}
	if code, body, _ := get("/api/me", "alice-token-of-the-hub-itself-0123456789"); code != 200 || !strings.Contains(body, "alice") {
		t.Fatal("a token of the hub's own while the issuer is away:", code, body)
	}
	if code, _, to := get("/auth/login", ""); code != 302 || to != "/?signin=unreachable" {
		t.Fatal("signing in while the issuer is away:", code, to)
	}
	if code, _, _ := get("/api/me", "a.token.of-the-issuer"); code != 401 {
		t.Fatal("a token of the issuer while it is away:", code)
	}
	// An issuer that takes the connection and never answers, as behind a network that drops packets, holds
	// nobody for longer than the time it is given: neither the start nor who signs in.
	hangs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer hangs.Close()
	silent := &hub.Issuer{URL: hangs.URL, ClientID: "asservat", Timeout: 200 * time.Millisecond}
	began := time.Now()
	if _, err := silent.Discover(t.Context()); err == nil || time.Since(began) > 3*time.Second {
		t.Fatalf("an issuer that never answers held the hub for %v: %v", time.Since(began), err)
	}
	down.Store(false)
	time.Sleep(30 * time.Millisecond)
	if code, _, to := get("/auth/login", ""); code != 302 || !strings.HasPrefix(to, issuer.URL+"/auth?") {
		t.Fatal("signing in once the issuer answers:", code, to)
	}
}

// Signing out of Asservat leaves the single sign-on's own session: the
// console says so and has to say where that one is ended. The hub passes on
// the place that the issuer names for it, and none where it names none.
func TestWhereTheSingleSignOnIsSignedOutOf(t *testing.T) {
	for name, ends := range map[string]bool{"an issuer that names the place": true, "an issuer that names none": false} {
		t.Run(name, func(t *testing.T) {
			var issuer *httptest.Server
			issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				says := map[string]any{"issuer": issuer.URL, "jwks_uri": issuer.URL + "/keys", "authorization_endpoint": issuer.URL + "/auth", "token_endpoint": issuer.URL + "/token"}
				if ends {
					says["end_session_endpoint"] = issuer.URL + "/logout"
				}
				json.NewEncoder(w).Encode(says)
			}))
			defer issuer.Close()
			sso := &hub.Issuer{URL: issuer.URL, ClientID: "the client", UserClaim: "preferred_username", GroupsClaim: "groups"}
			h, err := hub.New(hub.Config{MasterKey: bytes.Repeat([]byte{1}, 32), Retention: time.Hour, Verify: sso.Verify, Endpoint: sso.Endpoint, SignOutAt: sso.SignOutAt,
				OAuth: &oauth2.Config{ClientID: "the client"}})
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(h.Handler())
			defer server.Close()
			info := func() (said struct {
				OIDC      bool   `json:"oidc"`
				SignOutAt string `json:"signOutAt"`
			}) {
				res, err := http.Get(server.URL + "/api/login")
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				if err := json.NewDecoder(res.Body).Decode(&said); err != nil {
					t.Fatal(err)
				}
				return said
			}
			// Before anyone signed in the issuer has not been asked, and is not asked for this.
			if said := info(); !said.OIDC || said.SignOutAt != "" {
				t.Fatalf("before the issuer was asked: %+v", said)
			}
			if _, err := sso.Discover(context.Background()); err != nil {
				t.Fatal(err)
			}
			want := ""
			if ends {
				want = issuer.URL + "/logout?client_id=the+client"
			}
			if said := info(); said.SignOutAt != want {
				t.Fatalf("signOutAt is %q, want %q", said.SignOutAt, want)
			}
		})
	}
}
