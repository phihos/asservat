package hub

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Issuer is the OpenID Connect issuer of the single sign-on. It is asked
// what it serves when that is first needed, and not when the hub starts:
// the hub starts and works while the issuer is away, for who signs in
// with a token of the hub's own and for the agents, and the single sign-on
// works once the issuer answers. Argo CD and Grafana treat their identity
// providers the same way.
//
// The user name and groups come from the given claims and must be the
// subjects that the clusters' RBAC knows.
type Issuer struct {
	URL, ClientID, UserClaim, GroupsClaim string
	// Retry is how long an issuer that did not answer is left alone:
	// without it every request with a token of the issuer would ask it
	// again while it is away. Five seconds if it is not set.
	Retry time.Duration
	// Timeout is how long the issuer is given to answer a request, five
	// seconds if it is not set: one that takes a connection and never
	// answers, as behind a network that drops packets, would otherwise
	// hold the hub's start and everyone who signs in for as long as the
	// system waits for a connection, which is minutes.
	Timeout time.Duration

	mu       sync.Mutex
	provider *oidc.Provider
	asked    time.Time
	failed   error
}

// Discover asks the issuer what it serves, once: after that it is known.
func (i *Issuer) Discover(ctx context.Context) (*oidc.Provider, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.provider != nil {
		return i.provider, nil
	}
	if i.failed != nil && time.Since(i.asked) < cmp.Or(i.Retry, 5*time.Second) {
		return nil, i.failed
	}
	// The time is the client's and not the context's: the provider keeps what it is given here for the
	// requests it makes later, for the issuer's keys, and those are not to end with this call.
	asking := oidc.ClientContext(context.WithoutCancel(ctx), &http.Client{Timeout: cmp.Or(i.Timeout, 5*time.Second)})
	provider, err := oidc.NewProvider(asking, i.URL)
	i.asked, i.failed = time.Now(), nil
	if err != nil {
		// What the issuer's place answered with is a page, most of the time: the first line of it is enough.
		said, _, _ := strings.Cut(err.Error(), "<")
		i.failed = fmt.Errorf("the issuer of the single sign-on, %s, cannot be asked: %s", i.URL, strings.TrimRight(strings.TrimSpace(said), ":"))
		return nil, i.failed
	}
	i.provider = provider
	return provider, nil
}

// Endpoint returns the issuer's addresses for the browser sign-in.
func (i *Issuer) Endpoint(ctx context.Context) (oauth2.Endpoint, error) {
	provider, err := i.Discover(ctx)
	if err != nil {
		return oauth2.Endpoint{}, err
	}
	return provider.Endpoint(), nil
}

// SignOutAt is where a browser ends its session at the issuer (OpenID
// Connect RP-Initiated Logout), or nothing: for an issuer that names no
// such place, and as long as the issuer has not been asked what it serves,
// which this does not do.
func (i *Issuer) SignOutAt() string {
	i.mu.Lock()
	provider := i.provider
	i.mu.Unlock()
	var serves struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if provider == nil || provider.Claims(&serves) != nil || serves.EndSession == "" {
		return ""
	}
	at, err := url.Parse(serves.EndSession)
	if err != nil {
		return ""
	}
	// The client says for whom the session ends; the issuer asks its user before it ends it.
	q := at.Query()
	q.Set("client_id", i.ClientID)
	at.RawQuery = q.Encode()
	return at.String()
}

// Verify accepts an ID token of the issuer for the client.
func (i *Issuer) Verify(ctx context.Context, token string) (User, error) {
	provider, err := i.Discover(ctx)
	if err != nil {
		return User{}, err
	}
	userClaim, groupsClaim := i.UserClaim, i.GroupsClaim
	t, err := provider.Verifier(&oidc.Config{ClientID: i.ClientID}).Verify(ctx, token)
	if err != nil {
		return User{}, err
	}
	var claims map[string]any
	if err := t.Claims(&claims); err != nil {
		return User{}, err
	}
	u := User{}
	u.Name, _ = claims[userClaim].(string)
	if u.Name == "" {
		return User{}, fmt.Errorf("token has no %s claim", userClaim)
	}
	// The names go to the clusters as they are, to ask what the user
	// may do. Those that begin with "system:" are Kubernetes's own, and
	// system:masters may do everything: where users choose their names
	// or groups at the identity provider, a token must not carry them
	// (Kubernetes's documentation on OIDC tokens warns of the same and
	// prefixes names for it).
	if strings.HasPrefix(u.Name, "system:") {
		return User{}, fmt.Errorf("the token's %s claim is a name of Kubernetes's own", userClaim)
	}
	groups, _ := claims[groupsClaim].([]any)
	for _, g := range groups {
		if s, ok := g.(string); ok && !strings.HasPrefix(s, "system:") {
			u.Groups = append(u.Groups, s)
		}
	}
	return u, nil
}
