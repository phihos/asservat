// Package hub is the central service: it authenticates users, records
// capture requests and approvals, pushes work to the node agents of every
// cluster over their outbound streams and stores the evidence they upload.
package hub

import (
	"archive/tar"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"golang.org/x/oauth2"

	"asservat.local/asservat/internal/api"
	"asservat.local/asservat/internal/coredesc"
)

//go:embed web
var web embed.FS

// User is an authenticated caller. Name and Groups are the identity that the
// clusters' Kubernetes RBAC is asked about.
type User struct {
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
	Admin  bool     `json:"admin"`
}

// Cluster is a cluster of the installation: its name, and the token with
// which its node agents join. Clusters are part of the hub's configuration.
type Cluster struct {
	Name  string `json:"name"`
	Token string `json:"token"`
}

// StaticUser is a user with a fixed bearer token from the hub's configuration.
type StaticUser struct {
	Name   string   `json:"name"`
	Token  string   `json:"token"`
	Groups []string `json:"groups"`
}

type Config struct {
	Store     *Store
	Blobs     Blobs
	MasterKey []byte // 32 bytes; wraps the per-artifact keys
	Users     []StaticUser
	Clusters  []Cluster
	// Verify authenticates a bearer token that is no static token, for
	// example an OIDC token. Nil accepts static tokens only.
	Verify func(ctx context.Context, token string) (User, error)
	// Endpoint returns the issuer's addresses for the browser sign-in
	// (OAuth), asked for when someone signs in: the issuer may have been
	// away when the hub started. Without it OAuth holds them.
	Endpoint func(ctx context.Context) (oauth2.Endpoint, error)
	// SignOutAt returns where a browser ends its session at the issuer, or
	// nothing if that is not known. Nil: nowhere.
	SignOutAt func() string
	// OAuth lets browsers sign in at the OIDC provider whose tokens Verify
	// accepts. Nil offers no such sign-in.
	OAuth *oauth2.Config
	// AdminGroups names the groups whose members approve sensitive captures
	// and manage clusters.
	AdminGroups []string
	// Version is what this hub runs: the commit it was built from.
	Version string
	// Retention is how long evidence is kept after the request.
	Retention time.Duration
	// MaxKeep is the longest that an administrator can keep one capture
	// beyond the retention, counted from the day it is kept; 0: not at
	// all. The limit is the installation's: what is kept takes room in the
	// evidence store and is sensitive data held for longer.
	MaxKeep time.Duration
	// AllowSelfApproval lets an administrator approve their own request, for
	// installations with a single administrator.
	AllowSelfApproval bool
	// Approvals is how many people must approve a request that needs
	// approval, each of them another; one if it is less.
	Approvals int
	// RequireReason refuses a request that needs approval and does not say
	// why it is made.
	RequireReason bool
	// DebuginfodURLs are the debuginfod servers, separated by spaces, that
	// gdb asks for debug information when the hub describes a core again.
	DebuginfodURLs string
	// WorkDir holds the files that viewers have open, decrypted, while they
	// are open. Empty means the system's directory for temporary files.
	WorkDir string
	// AlertToken is the secret that Alertmanager presents with its
	// notifications; empty accepts none.
	AlertToken string
	// StreamBeat is how often the hub writes a line into an event stream
	// that has nothing to say, so that proxies on the way do not take the
	// connection for dead; 20 seconds if zero.
	StreamBeat time.Duration
	// ScheduleRetry is how long the hub waits before it tries again to
	// record a watch's time that it could not record. One minute if unset.
	ScheduleRetry time.Duration
	// Sharkd is the path of Wireshark's sharkd, which reads packet captures
	// for their viewer.
	Sharkd string
	// GoTrace is the path of Go's trace tool (cmd/trace), which shows
	// execution traces for their viewer.
	GoTrace string
}

type Hub struct {
	Config
	agents *agents
	// changed wakes the retention timer when a capture is created.
	changed chan struct{}
	// scheduled wakes the schedule of watches for a time when watches change.
	scheduled map[string]chan struct{}

	mu sync.Mutex
	// describing holds the cores that are being described again, each with
	// a channel that closes when it is done.
	describing map[string]chan struct{}
	// undescribed holds the cores that could not be described again.
	undescribed map[string]bool
	// awaited holds the cores whose runtime's tool failed, with the time
	// of that try (describeAgainAfter).
	awaited map[string]time.Time
	// completing is held while the hub completes a description that an
	// agent sent (agents.go).
	completing sync.Mutex
	// pystack is the Python that has pystack, for tests; coredesc's if empty.
	pystack  string
	watchers map[eventHints]struct{}
	// uploads is the number of files that agents are sending; quiet is
	// closed when there is none any more.
	uploads int
	quiet   chan struct{}
	views   views
}

func New(c Config) (*Hub, error) {
	if len(c.MasterKey) != 32 {
		return nil, errors.New("the master key must be 32 bytes")
	}
	if c.Retention <= 0 {
		return nil, errors.New("retention must be positive")
	}
	if c.ScheduleRetry <= 0 {
		c.ScheduleRetry = time.Minute
	}
	if c.StreamBeat <= 0 {
		// Well below the time after which common proxies end a silent
		// connection: HAProxy 50 seconds, nginx and cloud load balancers 60.
		c.StreamBeat = 20 * time.Second
	}
	for i, cluster := range c.Clusters {
		// A join token is a secret that agents present from other networks.
		if !api.ValidName(cluster.Name) || len(cluster.Token) < 32 {
			return nil, fmt.Errorf("cluster %q needs a name of lowercase letters, digits, dashes or dots and a join token of at least 32 characters", cluster.Name)
		}
		for _, other := range c.Clusters[:i] {
			if other.Name == cluster.Name || other.Token == cluster.Token {
				return nil, fmt.Errorf("cluster %q repeats the name or the join token of another cluster", cluster.Name)
			}
		}
	}
	// A hub that was killed, as when its node ran out of memory, left what
	// it had decrypted for a viewer or to describe a core in its work
	// directory, which outlives the container. No view is open at the
	// start: it goes. What was downloaded of debug information stays.
	if c.WorkDir != "" {
		for _, pattern := range []string{"describe-*", "view-*", "dotnet-*", "python-stacks-*", "analysis-*"} {
			left, _ := filepath.Glob(filepath.Join(c.WorkDir, pattern))
			for _, path := range left {
				if err := os.RemoveAll(path); err != nil {
					return nil, fmt.Errorf("what an earlier hub left decrypted in its work directory: %w", err)
				}
			}
		}
	}
	h := &Hub{Config: c, agents: newAgents(), changed: make(chan struct{}, 1), scheduled: make(map[string]chan struct{}, len(c.Clusters)), undescribed: map[string]bool{}, awaited: map[string]time.Time{}, watchers: map[eventHints]struct{}{}, quiet: make(chan struct{}), views: views{open: map[string]*view{}}}
	h.agents.clusters = h.clusterNames()
	for _, name := range h.agents.clusters {
		h.scheduled[name] = make(chan struct{}, 1)
	}
	// The console's audit log follows what happens: it is told of every entry.
	if c.Store != nil {
		c.Store.audited = func() { h.hint(auditHint) }
	}
	return h, nil
}

// pagePolicy is what the console's pages tell the browser to hold them to
// (a content security policy). The pages show what workloads and agents
// hand the hub; every value is written as text, and should one ever reach
// a page as markup all the same, the browser runs no script of it: scripts
// come from the hub's own files only, never from the markup. Styles may be
// in the markup, where the viewers set sizes and positions; a tool's own
// pages, pprof's and the trace tool's, are framed from the hub.
const pagePolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"

func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", pagePolicy)
		http.ServeFileFS(w, r, web, "web/index.html")
	})
	mux.HandleFunc("GET /console.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, web, "web/console.js")
	})
	// The viewer page and, under /view/, the script and style of each viewer.
	mux.HandleFunc("GET /view", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", pagePolicy)
		http.ServeFileFS(w, r, web, "web/view.html")
	})
	// The look: style, mark and fonts. They change only with the hub.
	mux.HandleFunc("GET /assets/{file}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=86400")
		http.ServeFileFS(w, r, web, "web/assets/"+r.PathValue("file"))
	})
	mux.HandleFunc("GET /view/{file}", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, web, "web/view/"+r.PathValue("file"))
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("GET /api/login", h.loginInfo)
	if h.OAuth != nil {
		mux.HandleFunc("GET /auth/login", h.login)
		mux.HandleFunc("GET /auth/callback", h.loginCallback)
		mux.HandleFunc("POST /auth/logout", h.logout)
	}
	user := func(pattern string, f func(http.ResponseWriter, *http.Request, User) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			u, err := h.authenticate(r)
			if err != nil {
				fail(w, errStatus{http.StatusUnauthorized, "sign in with a bearer token"})
				return
			}
			if err := f(w, r, u); err != nil {
				failed(w, r, err)
			}
		})
	}
	admin := func(pattern string, f func(http.ResponseWriter, *http.Request, User) error) {
		user(pattern, func(w http.ResponseWriter, r *http.Request, u User) error {
			if !u.Admin {
				return errStatus{http.StatusForbidden, "administrators only"}
			}
			return f(w, r, u)
		})
	}
	user("GET /api/me", func(w http.ResponseWriter, r *http.Request, u User) error {
		// SelfApproval tells the console that this user's sensitive requests start at once.
		// ReasonRequired tells it that a sensitive request must say why.
		return reply(w, struct {
			User
			SelfApproval   bool `json:"selfApproval"`
			ReasonRequired bool `json:"reasonRequired,omitempty"`
			// ApprovalsNeeded is how many approvals a sensitive request needs.
			ApprovalsNeeded int `json:"approvalsNeeded"`
			// ProfileNames names the endpoints that a profile recording lists by their IDs.
			ProfileNames map[string]string `json:"profileNames"`
			// KindNames names the kinds of evidence, as a search for captures knows them.
			KindNames map[string]string `json:"kindNames"`
			// ApproverGroups names the groups whose members approve
			// everywhere: whom to ask about a request that waits. The hub
			// tells nobody outside itself that one does.
			ApproverGroups []string `json:"approverGroups"`
			// Version is what the hub runs, to hold the agents' against.
			Version string `json:"version,omitempty"`
			// MaxKeepDays is for how long an administrator can keep a capture beyond the retention; 0: not at all.
			MaxKeepDays int `json:"maxKeepDays,omitempty"`
		}{u, h.startsOwn(u), h.RequireReason, h.needed(), api.ProfileNames(), api.KindNames, slices.Clone(h.AdminGroups), h.Version, int(h.MaxKeep / (24 * time.Hour))})
	})
	user("GET /api/clusters", h.listClusters)
	user("GET /api/clusters/{cluster}/namespaces", h.listNamespaces)
	user("GET /api/clusters/{cluster}/namespaces/{namespace}/workloads", h.listWorkloads)
	user("GET /api/clusters/{cluster}/namespaces/{namespace}/containers", h.listContainers)
	user("GET /api/clusters/{cluster}/namespaces/{namespace}/processes", h.listProcesses)
	user("POST /api/clusters/{cluster}/namespaces/{namespace}/traffic", h.sampleTraffic)
	user("POST /api/clusters/{cluster}/namespaces/{namespace}/profiles", h.findProfiles)
	user("POST /api/captures", h.createCapture)
	user("GET /api/captures", h.listCaptures)
	user("GET /api/captures/progress", h.captureProgress)
	user("GET /api/captures/{id}", h.getCapture)
	user("DELETE /api/captures/{id}", h.deleteCapture)
	user("POST /api/captures/{id}/approve", h.decide(api.StateQueued))
	user("POST /api/captures/{id}/deny", h.decide(api.StateDenied))
	user("GET /api/approvals", h.listApprovals)
	user("POST /api/captures/{id}/stop", h.stopCapture)
	user("POST /api/captures/{id}/cancel", h.cancelCapture)
	user("POST /api/captures/{id}/share", h.shareCapture)
	user("POST /api/captures/{id}/keep", h.keepCapture)
	user("GET /api/captures/{id}/artifacts/{name...}", h.download)
	user("GET /api/captures/{id}/archive", h.downloadAll)
	user("GET /api/captures/{id}/summaries/{name...}", h.summary)
	user("POST /api/captures/{id}/describe", h.describe)
	user("GET /api/captures/{id}/views/{name...}", h.openView)
	user("POST /api/views/{view}/{method}", h.askView)
	user("GET /api/views/{view}/pages/{page...}", h.viewPage)
	user("POST /api/watches", h.createWatch)
	user("GET /api/watches", h.listWatches)
	user("DELETE /api/watches/{id}", h.deleteWatch)
	user("POST /api/watches/{id}/approve", h.approveWatch)
	user("POST /api/watches/{id}/deny", h.denyWatch)
	user("POST /api/watches/{id}/record", h.recordNow)
	user("GET /api/events", h.events)
	admin("GET /api/audit", h.auditLog)
	user("POST /mcp", h.mcp)
	// Alertmanager presents the hub's alert token, not a user's.
	mux.HandleFunc("POST /api/alerts", h.alerts)

	agent := func(pattern string, f func(http.ResponseWriter, *http.Request, string) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			cluster, known := h.clusterOf(bearer(r))
			if !known {
				fail(w, errStatus{http.StatusUnauthorized, "unknown cluster token"})
				return
			}
			if err := f(w, r, cluster); err != nil {
				failed(w, r, err)
			}
		})
	}
	agent("GET /agent/stream", h.agentStream)
	agent("POST /agent/replies/{id}", h.agentReply)
	agent("POST /agent/captures/{id}/status", h.agentStatus)
	agent("PUT /agent/captures/{id}/artifacts/{name...}", h.agentUpload)
	agent("POST /agent/watches/{id}/trigger", h.agentTrigger)
	// What the hub serves is of the type it names and of no other: a
	// browser that guesses types could take a recorded file for a page
	// (X-Content-Type-Options, as OWASP's secure headers list it).
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// What is answered about evidence, and evidence itself, is kept by
		// nobody on the way: not in a browser's cache, which a shared
		// computer hands to its next user, and not by a proxy (no-store, as
		// OWASP's REST security cheat sheet asks for sensitive responses).
		// The pages and their styles hold none of it.
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/agent/") || strings.HasPrefix(r.URL.Path, "/auth/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		mux.ServeHTTP(w, r)
	})
}

type errStatus struct {
	code int
	msg  string
}

func (e errStatus) Error() string { return e.msg }

// failed answers a request that ended with an error, unless nobody is
// there to be answered.
func failed(w http.ResponseWriter, r *http.Request, err error) {
	if clientGone(err, r) {
		slog.Debug("the client went away before its answer", "error", err)
		return
	}
	fail(w, err)
}

// clientGone reports whether a request ended because its client went
// away, as a browser that closes a page in the middle of a download:
// nobody reads the answer, and nothing failed. It is the client's
// connection that was reset or closed while the hub wrote to it. A
// connection of the hub's own that is reset, to its database or its store,
// is a failure and is told as one: the two are told apart by whose address
// the connection has. That the request was called off is not enough: what
// failed for a reason of its own at that moment is still a failure. An
// error that is the calling off itself is told so where errors are told.
func clientGone(err error, r *http.Request) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Addr != nil && op.Addr.String() == r.RemoteAddr &&
		(errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE))
}

func fail(w http.ResponseWriter, err error) {
	s := told(err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(s.code)
	json.NewEncoder(w).Encode(map[string]string{"error": s.msg})
}

// told is what a caller is told of an error: what the hub says itself, as
// it says it, and of everything else (the database, the store, a path of
// the hub's) only that it failed, with the error in the hub's log.
func told(err error) errStatus {
	var s errStatus
	var syntax *json.SyntaxError
	var mistyped *json.UnmarshalTypeError
	switch {
	case errors.As(err, &s):
	case errors.Is(err, ErrNotFound):
		s = errStatus{http.StatusNotFound, "not found"}
	case errors.Is(err, errNoAgent):
		s = errStatus{http.StatusServiceUnavailable, err.Error()}
	case errors.As(err, &syntax), errors.As(err, &mistyped):
		s = errStatus{http.StatusBadRequest, "invalid arguments: " + err.Error()}
	case errors.Is(err, context.Canceled):
		// The client went away while it was answered, as a browser that
		// closes a page: nobody reads the answer, and nothing failed. 499 is
		// what proxies call it; it reaches no one.
		slog.Debug("the client went away before its answer", "error", err)
		s = errStatus{499, "the client went away"}
	default:
		slog.Error("request failed", "error", err)
		s = errStatus{http.StatusInternalServerError, "internal error"}
	}
	return s
}

func reply(w http.ResponseWriter, v any) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(v)
}

func bearer(r *http.Request) string {
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && t != "" {
		return t
	}
	// Browser downloads and EventSource cannot set headers.
	if c, err := r.Cookie("asservat_token"); err == nil {
		return c.Value
	}
	return ""
}

func (h *Hub) authenticate(r *http.Request) (User, error) {
	token := bearer(r)
	if token == "" {
		// A browser that signed in at the OIDC provider.
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			return User{}, errors.New("no token")
		}
		u, err := h.openSession(c.Value, time.Now())
		return h.withAdmin(u), err
	}
	var u User
	found := false
	for _, s := range h.Users {
		if s.Token != "" && subtle.ConstantTimeCompare([]byte(s.Token), []byte(token)) == 1 {
			u, found = User{Name: s.Name, Groups: s.Groups}, true
		}
	}
	if !found {
		if h.Verify == nil {
			return User{}, errors.New("unknown token")
		}
		var err error
		if u, err = h.Verify(r.Context(), token); err != nil {
			return User{}, err
		}
	}
	return h.withAdmin(u), nil
}

// withAdmin marks the user as administrator if a group of theirs is one of
// the administrator groups.
func (h *Hub) withAdmin(u User) User {
	u.Admin = slices.ContainsFunc(u.Groups, func(g string) bool { return slices.Contains(h.AdminGroups, g) })
	return u
}

// allowed reports whether the user may capture workloads of the namespace:
// administrators always, everyone else if the cluster's RBAC lets them exec
// into the namespace's pods.
func (h *Hub) allowed(ctx context.Context, u User, cluster, namespace string) error {
	if u.Admin {
		return nil
	}
	r, err := h.agents.query(ctx, cluster, "", api.Query{Op: "review", Namespace: namespace, User: u.Name, Groups: u.Groups})
	if err != nil {
		return err
	}
	if !r.Allowed {
		return errStatus{http.StatusForbidden, "you need the right to exec into pods of this namespace (pods/exec)"}
	}
	return nil
}

// clusterOf returns the cluster whose agents join with the token.
func (h *Hub) clusterOf(token string) (string, bool) {
	name, known := "", false
	for _, c := range h.Clusters {
		if subtle.ConstantTimeCompare([]byte(c.Token), []byte(token)) == 1 {
			name, known = c.Name, true
		}
	}
	return name, known
}

// clusterNames lists the configured clusters by name.
func (h *Hub) clusterNames() []string {
	names := []string{}
	for _, c := range h.Clusters {
		names = append(names, c.Name)
	}
	slices.Sort(names)
	return names
}

func (h *Hub) listClusters(w http.ResponseWriter, r *http.Request, _ User) error {
	names := h.clusterNames()
	type cluster struct {
		Name  string   `json:"name"`
		Nodes []string `json:"nodes"` // nodes whose agent is connected
		// Versions is what each of those agents says it runs, by node: the
		// hub's cluster is upgraded first and the others after it, and
		// here it shows which are done.
		Versions map[string]string `json:"versions,omitempty"`
	}
	out := []cluster{}
	for _, n := range names {
		nodes, versions := h.agents.nodesAndVersions(n)
		out = append(out, cluster{n, nodes, versions})
	}
	return reply(w, out)
}

func (h *Hub) listNamespaces(w http.ResponseWriter, r *http.Request, u User) error {
	list, err := h.namespaces(r.Context(), u, r.PathValue("cluster"))
	if err != nil {
		return err
	}
	return reply(w, list)
}

// namespaces lists the namespaces of a cluster whose workloads the user may
// capture: all for an administrator.
func (h *Hub) namespaces(ctx context.Context, u User, cluster string) ([]string, error) {
	q := api.Query{Op: "namespaces", User: u.Name, Groups: u.Groups}
	if u.Admin {
		q.User, q.Groups = "", nil
	}
	res, err := h.agents.query(ctx, cluster, "", q)
	if res.Namespaces == nil {
		res.Namespaces = []string{}
	}
	return res.Namespaces, err
}

// listContainers names the containers of the workload in the query.
func (h *Hub) listContainers(w http.ResponseWriter, r *http.Request, u User) error {
	cluster, namespace, workload := r.PathValue("cluster"), r.PathValue("namespace"), r.URL.Query().Get("workload")
	if !api.ValidWorkload(workload) {
		return errWorkloadRequired
	}
	if err := h.allowed(r.Context(), u, cluster, namespace); err != nil {
		return err
	}
	res, err := h.agents.query(r.Context(), cluster, "", api.Query{Op: "workload", Namespace: namespace, Workload: workload})
	if err != nil {
		return err
	}
	return reply(w, res.Containers)
}

func (h *Hub) listWorkloads(w http.ResponseWriter, r *http.Request, u User) error {
	workloads, err := h.workloads(r.Context(), u, r.PathValue("cluster"), r.PathValue("namespace"))
	if err != nil {
		return err
	}
	return reply(w, workloads)
}

// workloads lists the workloads of a namespace that the user may capture
// in. A namespace without any has an empty list: the console's form and an
// agent read a list.
func (h *Hub) workloads(ctx context.Context, u User, cluster, namespace string) ([]string, error) {
	if err := h.allowed(ctx, u, cluster, namespace); err != nil {
		return nil, err
	}
	res, err := h.agents.query(ctx, cluster, "", api.Query{Op: "workloads", Namespace: namespace})
	if err != nil {
		return nil, err
	}
	return append([]string{}, res.Workloads...), nil
}

// decode reads a request that a person or their program wrote, and says
// what is wrong with one that it does not understand: the field whose
// value is of the wrong kind, and the field that is none, which a typing
// error makes of one that is and which would otherwise be left out without
// a word.
func decode(r *http.Request, into any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	err := d.Decode(into)
	var kind *json.UnmarshalTypeError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, io.EOF):
		return errStatus{http.StatusBadRequest, "the request has no body"}
	case errors.As(err, &kind) && kind.Field == "":
		return errStatus{http.StatusBadRequest, "the request must be a JSON object, and is " + kind.Value}
	case errors.As(err, &kind):
		want := map[reflect.Kind]string{reflect.String: "a text", reflect.Bool: "true or false", reflect.Slice: "a list", reflect.Map: "an object", reflect.Struct: "an object"}[kind.Type.Kind()]
		if want == "" {
			want = "a number"
		}
		return errStatus{http.StatusBadRequest, fmt.Sprintf("%s must be %s, and is %s", kind.Field, want, kind.Value)}
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return errStatus{http.StatusBadRequest, "the request has no field " + strings.TrimPrefix(err.Error(), "json: unknown field ")}
	}
	return errStatus{http.StatusBadRequest, "the request is not JSON: " + err.Error()}
}

func (h *Hub) createCapture(w http.ResponseWriter, r *http.Request, u User) error {
	var in api.CaptureRequest
	if err := decode(r, &in); err != nil {
		return err
	}
	c, err := h.Request(r.Context(), u, in)
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusCreated)
	return reply(w, c)
}

// Request validates and records a capture. A sensitive capture waits for an
// administrator; any other starts at once.
func (h *Hub) Request(ctx context.Context, u User, in api.CaptureRequest) (api.Capture, error) {
	in.Watch, in.Trigger, in.On = "", "", ""
	if err := in.Validate(); err != nil {
		return api.Capture{}, errStatus{http.StatusBadRequest, err.Error()}
	}
	for _, rec := range in.Recordings {
		if _, ok := rec.Params["before"]; ok {
			return api.Capture{}, errStatus{http.StatusBadRequest, "before only applies to a watch: a capture that starts now has nothing running beforehand"}
		}
	}
	if err := h.reasoned(in); err != nil {
		return api.Capture{}, err
	}
	if err := h.allowed(ctx, u, in.Cluster, in.Namespace); err != nil {
		return api.Capture{}, err
	}
	res, err := h.agents.query(ctx, in.Cluster, "", api.Query{Op: "resolve", Namespace: in.Namespace, Workload: in.Workload, All: true})
	if err != nil {
		return api.Capture{}, err
	}
	pods, err := recordingPods(in, res.Pods)
	if err != nil {
		return api.Capture{}, err
	}
	return h.record(ctx, u, in, pods, "capture.request", "")
}

func recordingPods(in api.CaptureRequest, resolved []api.Pod) ([]api.Pod, error) {
	// The pod's state and its logs are recorded of a pod that does not run
	// as well: they say why it does not. Everything else needs it to run.
	needsRunning := slices.ContainsFunc(in.Recordings, api.Recording.NeedsRunning)
	requested := make(map[string]bool, len(in.Pods))
	for _, name := range in.Pods {
		requested[name] = true
	}
	pods := resolved[:0]
	for _, pod := range resolved {
		if (!needsRunning || pod.Phase == "") && (len(requested) == 0 || requested[pod.Name]) {
			pods = append(pods, pod)
		}
	}
	if len(pods) > 0 {
		return pods, nil
	}

	// No pod matched, so resolved still contains the original list for the diagnostic.
	var running, idle []string
	for _, p := range resolved {
		if p.Phase == "" {
			running = append(running, p.Name)
		} else {
			idle = append(idle, p.Name+" is "+p.Phase)
		}
	}
	switch {
	case len(running) == 0 && len(idle) == 0:
		return nil, errStatus{http.StatusUnprocessableEntity, "no pod of " + in.Workload + " is running, so there is nothing to record now: record once one runs, or choose a condition, and the watch waits for a pod"}
	case len(running) == 0 && needsRunning:
		return nil, errStatus{http.StatusUnprocessableEntity, "no pod of " + in.Workload + " is running (" + strings.Join(idle, ", ") + "): only pod state and logs can be recorded of a pod that does not run, and they say why it does not"}
	}
	have, what := running, "running are "
	if !needsRunning {
		have, what = append(running, idle...), "its pods are "
	}
	return nil, errStatus{http.StatusUnprocessableEntity, fmt.Sprintf("none of the pods named (%s) is a pod of %s that can be recorded; %s%s", strings.Join(in.Pods, ", "), in.Workload, what, strings.Join(have, ", "))}
}

// record stores a checked capture for the pods, under the audit action, and
// starts it unless it needs approval. The capture of an approved watch
// carries the watch's approver and needs none.
func (h *Hub) record(ctx context.Context, u User, in api.CaptureRequest, pods []api.Pod, action, approver string) (api.Capture, error) {
	c := api.Capture{ID: uuid.NewString(), CaptureRequest: in, Requester: u.Name, Sensitive: in.Sensitive(), State: api.StateQueued, Approver: approver}
	if approver != "" {
		// The capture of an approved watch has the watch's approvers.
		c.Approvals = strings.Split(approver, ", ")
	}
	if c.Sensitive && approver == "" {
		// Asking this user for their own approval would add nothing: it is
		// the first, and the only one where one is enough.
		if h.approvesOwn(u) {
			c.Approvals = []string{u.Name}
		}
		if h.startsOwn(u) {
			c.Approver = u.Name
		} else {
			c.State = api.StatePendingApproval
		}
	}
	for _, p := range pods {
		c.Tasks = append(c.Tasks, api.Task{Pod: p.Name, Node: p.Node, State: api.StateQueued})
	}
	if err := ctx.Err(); err != nil {
		return api.Capture{}, err
	}
	// Once insertion starts, a disconnect must let the hub learn the outcome,
	// audit the capture and send its tasks to already connected agents.
	ctx = context.WithoutCancel(ctx)
	if err := h.Store.CreateCapture(ctx, c, h.Retention); err != nil {
		return api.Capture{}, err
	}
	if err := h.Store.Audit(ctx, u.Name, action, c.ID, in); err != nil {
		return api.Capture{}, err
	}
	if c.Sensitive && len(c.Approvals) > 0 && approver == "" {
		if err := h.Store.Audit(ctx, u.Name, "capture.approve", c.ID, map[string]bool{"own": true}); err != nil {
			return api.Capture{}, err
		}
	}
	if c.State == api.StateQueued {
		h.dispatch(c)
	}
	h.notify(c.ID)
	h.Wake()
	return h.Store.Capture(ctx, c.ID)
}

// Wake makes the retention loop look for the next expiry again.
func (h *Hub) Wake() {
	select {
	case h.changed <- struct{}{}:
	default:
	}
}

// dispatch pushes the capture's tasks to the agents that are connected. An
// agent that is not receives its queued tasks when it connects.
func (h *Hub) dispatch(c api.Capture) {
	for _, t := range c.Tasks {
		if t.State == api.StateQueued {
			h.agents.send(c.Cluster, t.Node, api.Command{Type: "task", ID: c.ID, Task: &api.TaskAssignment{Pod: t.Pod, Request: c.CaptureRequest, Stopped: c.StoppedAt != nil}})
		}
	}
}

// visible returns the capture if the user may see it: their own, or any for
// an administrator.
func (h *Hub) visible(ctx context.Context, u User, id string) (api.Capture, error) {
	c, err := h.loadVisible(ctx, u, id, h.Store.Capture)
	if err == nil {
		c.RemainingSeconds = remaining(c, time.Now())
	}
	return c, err
}

// loadVisible applies the same access rules to full captures and file lookups.
func (h *Hub) loadVisible(ctx context.Context, u User, id string, load func(context.Context, string) (api.Capture, error)) (api.Capture, error) {
	if uuid.Validate(id) != nil {
		return api.Capture{}, ErrNotFound
	}
	c, err := load(ctx, id)
	if err != nil {
		return c, err
	}
	// A shared capture is also there for everyone who may capture in its
	// namespace, which the cluster's RBAC tells; for anyone else it does
	// not exist.
	// And a request that awaits approval for who may approve it: to decide
	// it they see who asks, for what and why. With the decision it is gone
	// for them again: what is recorded is not theirs.
	if !owns(u, c) && (!c.Shared || h.allowed(ctx, u, c.Cluster, c.Namespace) != nil) &&
		(c.State != api.StatePendingApproval || !h.approves(ctx, u, c.Cluster, c.Namespace)) {
		return c, ErrNotFound
	}
	return c, nil
}

// owns tells whether the capture is the user's to change: its requester's
// and every administrator's. Others may only look at one that is shared.
func owns(u User, c api.Capture) bool { return u.Admin || c.Requester == u.Name }

// own returns the capture if the user may change it.
func (h *Hub) own(ctx context.Context, u User, id string) (api.Capture, error) {
	c, err := h.visible(ctx, u, id)
	if err == nil && !owns(u, c) {
		err = errStatus{http.StatusForbidden, "only its requester and administrators may change a capture"}
	}
	return c, err
}

// keepCapture keeps one capture beyond the retention, for an administrator:
// {"days": 30, "reason": "..."} keeps it for that many days from now, at
// the most what the installation allows, once it has ended; {"days": 0}
// gives a kept one back to the retention with the time it had before, which
// deletes it at once if that has passed. An
// investigation can outlast a week; the alternative was a download, which
// takes the evidence out of Asservat's control.
func (h *Hub) keepCapture(w http.ResponseWriter, r *http.Request, u User) error {
	var in struct {
		Days   int
		Reason string
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	c, err := h.visible(r.Context(), u, r.PathValue("id"))
	if err != nil {
		return err
	}
	if !u.Admin {
		return errStatus{http.StatusForbidden, "only administrators keep a capture beyond the retention"}
	}
	most, reason := int(h.MaxKeep/(24*time.Hour)), strings.TrimSpace(in.Reason)
	if in.Days == 0 {
		// Only what is kept is released, and to the time it had before:
		// nothing expires earlier for it than it would have.
		expires, err := h.Store.Release(r.Context(), c.ID)
		if errors.Is(err, ErrNotFound) {
			return errStatus{http.StatusConflict, "nobody keeps this capture"}
		}
		if err != nil {
			return err
		}
		err = h.Store.auditCommitted(r.Context(), u.Name, "capture.release", c.ID, nil)
		h.Wake() // the restored expiry may already be due
		if err != nil {
			return err
		}
		h.notify(c.ID)
		c.ExpiresAt, c.KeptBy, c.KeptReason = expires, "", ""
		return reply(w, c)
	}
	switch {
	case most == 0:
		return errStatus{http.StatusBadRequest, "this installation keeps nothing beyond its retention (hub.maxKeep)"}
	case in.Days < 0 || in.Days > most:
		return errStatus{http.StatusBadRequest, fmt.Sprintf("a capture can be kept for 1 to %d days from today (hub.maxKeep)", most)}
	case reason == "":
		return errStatus{http.StatusBadRequest, "give a reason: the audit log keeps why evidence is held for longer"}
	}
	until, err := h.Store.Keep(r.Context(), c.ID, time.Duration(in.Days)*24*time.Hour, u.Name, reason)
	if errors.Is(err, ErrNotFound) {
		return errStatus{http.StatusConflict, "a capture is kept once it has ended"}
	}
	if err != nil {
		return err
	}
	err = h.Store.auditCommitted(r.Context(), u.Name, "capture.keep", c.ID, map[string]any{"reason": reason, "until": until.UTC().Format(time.RFC3339)})
	h.Wake() // an administrator may shorten an existing hold
	if err != nil {
		return err
	}
	h.notify(c.ID)
	c.ExpiresAt, c.KeptBy, c.KeptReason = until, u.Name, reason
	return reply(w, c)
}

// shareCapture shares a capture with everyone who may capture in its
// namespace, or takes that back.
func (h *Hub) shareCapture(w http.ResponseWriter, r *http.Request, u User) error {
	var in struct{ Shared bool }
	if err := decode(r, &in); err != nil {
		return err
	}
	c, err := h.own(r.Context(), u, r.PathValue("id"))
	if err != nil {
		return err
	}
	if err := h.Store.Share(r.Context(), c.ID, in.Shared); err != nil {
		return err
	}
	// What a colleague has open of it closes with the sharing.
	if !in.Shared {
		h.views.endOf(c.ID, true)
	}
	action := "capture.share"
	if !in.Shared {
		action = "capture.unshare"
	}
	if err := h.Store.auditCommitted(r.Context(), u.Name, action, c.ID, nil); err != nil {
		return err
	}
	h.notify(c.ID)
	c.Shared = in.Shared
	return reply(w, c)
}

// remaining returns how many seconds of the time frame the capture's
// running recordings still have, or nil if none runs over time.
func remaining(c api.Capture, now time.Time) *int {
	if c.State != api.StateRunning {
		return nil
	}
	frame := time.Duration(c.DurationSeconds) * time.Second
	var most *int
	for _, t := range c.Tasks {
		for _, status := range t.Recordings {
			rec := c.Recording(status.Kind)
			if rec == nil || !rec.Timed(frame > 0) || status.State != api.StateRunning && status.State != api.StateWaiting {
				continue
			}
			left := frame // a waiting recording has all of it ahead
			if status.StartedAt != nil {
				left = max(0, frame-now.Sub(*status.StartedAt))
			}
			if seconds := int(left.Round(time.Second) / time.Second); most == nil || seconds > *most {
				most = &seconds
			}
		}
	}
	return most
}

// defaultPage is the length of a list page unless the caller sets limit.
const defaultPage = 50

// page reads the before and limit query parameters of a list request.
func page(r *http.Request) (*time.Time, int, error) {
	var before *time.Time
	limit := defaultPage
	if v := r.URL.Query().Get("before"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return before, 0, errStatus{http.StatusBadRequest, "before must be an RFC 3339 time"}
		}
		before = &t
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return before, 0, errStatus{http.StatusBadRequest, "limit must be a positive number"}
		}
		limit = n
	}
	return before, limit, nil
}

// beforeSequence breaks ties at the cursor time for capture numbers and audit IDs.
func beforeSequence(r *http.Request, parameter string) (int64, error) {
	if value := r.URL.Query().Get(parameter); value != "" {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return 0, errStatus{http.StatusBadRequest, parameter + " must be a number"}
		}
		return n, nil
	}
	if r.URL.Query().Get("before") != "" {
		return 0, nil // A time alone means strictly older.
	}
	return math.MaxInt64, nil
}

func (h *Hub) listCaptures(w http.ResponseWriter, r *http.Request, u User) error {
	before, limit, err := page(r)
	if err != nil {
		return err
	}
	beforeNumber, err := beforeSequence(r, "beforeNumber")
	if err != nil {
		return err
	}
	// state: those in progress ("active") or those that have ended ("done"), among all of them.
	var active *bool
	switch state := r.URL.Query().Get("state"); state {
	case "":
	case "active", "done":
		is := state == "active"
		active = &is
	default:
		return errStatus{http.StatusBadRequest, `state is "active", for captures in progress, or "done", for those that have ended`}
	}
	// q: the words to find, all of them, in any order.
	list, err := h.captures(r.Context(), u, before, beforeNumber, limit, strings.Fields(r.URL.Query().Get("q")), active)
	if err != nil {
		return err
	}
	return reply(w, list)
}

// captureProgress says how many of the captures that the user sees are in
// progress: the number beside "Captures" in the console, which is of all of
// them and not of the page that is listed.
func (h *Hub) captureProgress(w http.ResponseWriter, r *http.Request, u User) error {
	requester, shared, err := h.sees(r.Context(), u)
	if err != nil {
		return err
	}
	active, err := h.Store.InProgress(r.Context(), requester, shared)
	if err != nil {
		return err
	}
	return reply(w, map[string]int{"active": active})
}

// sees is whose captures a user sees: their own and what is shared in
// namespaces in which they may capture, or everyone's (no requester) for an
// administrator.
func (h *Hub) sees(ctx context.Context, u User) (requester string, shared []Place, err error) {
	if u.Admin {
		return "", nil, nil
	}
	// Of the namespaces that hold what others shared, those in which
	// this user may capture. A cluster that does not answer shares nothing.
	places, err := h.Store.SharedPlaces(ctx, u.Name)
	if err != nil || len(places) == 0 {
		return u.Name, nil, err
	}
	// A stalled cluster must not hold up grants from other clusters.
	// Ask one namespace at a time per cluster to avoid flooding its agent.
	byCluster := make(map[string][]Place)
	for _, place := range places {
		byCluster[place.Cluster] = append(byCluster[place.Cluster], place)
	}
	ctx, cancel := context.WithTimeout(ctx, listPermissionWait)
	defer cancel()
	answers := make(chan []Place, len(byCluster))
	for _, group := range byCluster {
		go func() {
			var allowed []Place
			for _, place := range group {
				if ctx.Err() != nil {
					break
				}
				if h.allowed(ctx, u, place.Cluster, place.Namespace) == nil {
					allowed = append(allowed, place)
				}
			}
			answers <- allowed
		}()
	}
	for range byCluster {
		shared = append(shared, (<-answers)...)
	}
	return u.Name, shared, nil
}

// captures lists the user's captures, or everyone's for an administrator.
func (h *Hub) captures(ctx context.Context, u User, before *time.Time, beforeNumber int64, limit int, words []string, active *bool) ([]api.Capture, error) {
	requester, shared, err := h.sees(ctx, u)
	if err != nil {
		return nil, err
	}
	list, err := h.Store.Captures(ctx, requester, shared, before, beforeNumber, limit, words, active)
	if list == nil {
		list = []api.Capture{}
	}
	for i := range list {
		list[i].RemainingSeconds = remaining(list[i], time.Now())
	}
	return list, err
}

func (h *Hub) getCapture(w http.ResponseWriter, r *http.Request, u User) error {
	c, err := h.visible(r.Context(), u, r.PathValue("id"))
	if err != nil {
		return err
	}
	return reply(w, c)
}

func (h *Hub) decide(state string) func(http.ResponseWriter, *http.Request, User) error {
	return func(w http.ResponseWriter, r *http.Request, u User) error {
		var why string
		if state == api.StateDenied {
			var err error
			if why, err = denialReason(r); err != nil {
				return err
			}
		}
		c, err := h.Decide(r.Context(), u, r.PathValue("id"), state, why)
		if err != nil {
			return err
		}
		return reply(w, c)
	}
}

// reasoned refuses a request that needs approval and gives no reason, where
// the installation asks for one: the approver decides by it, and the audit
// log keeps it. An administrator's own request says why as well.
func (h *Hub) reasoned(in api.CaptureRequest) error {
	if h.RequireReason && in.Sensitive() && strings.TrimSpace(in.Reason) == "" {
		return errStatus{http.StatusBadRequest, "give a reason: this installation asks for one where a recording needs approval"}
	}
	return nil
}

// approvesOwn reports whether the user's sensitive requests need nobody
// else: an administrator of an installation that allows self-approval.
func (h *Hub) approvesOwn(u User) bool { return u.Admin && h.AllowSelfApproval }

// needed is how many approvals a request that needs approval needs.
func (h *Hub) needed() int { return max(h.Approvals, 1) }

// startsOwn reports whether the user's sensitive requests start at once:
// their own approval counts, and it is the only one that is needed.
func (h *Hub) startsOwn(u User) bool { return h.approvesOwn(u) && h.needed() == 1 }

// mayApprove refuses the approval of one's own request, unless the
// installation allows it to its administrators.
func (h *Hub) mayApprove(u User, requester string) error {
	if requester == u.Name && !h.approvesOwn(u) {
		return errStatus{http.StatusForbidden, "another person must approve your request"}
	}
	return nil
}

// approves reports whether the user may approve and deny requests for a
// namespace: an administrator may everywhere, anyone else where the
// cluster's RBAC lets them (the verb "approve" on "captures" of the group
// asservat.io in the namespace). A cluster that does not answer lets
// nobody.
func (h *Hub) approves(ctx context.Context, u User, cluster, namespace string) bool {
	if u.Admin {
		return true
	}
	r, err := h.agents.query(ctx, cluster, "", api.Query{Op: "approves", Namespace: namespace, User: u.Name, Groups: u.Groups})
	return err == nil && r.Allowed
}

// decides returns nil if the user may decide a request of the requester
// for the namespace. Who may not is told so if the request is theirs to
// see, and otherwise that there is none.
func (h *Hub) decides(ctx context.Context, u User, cluster, namespace, requester string) error {
	if h.approves(ctx, u, cluster, namespace) {
		return nil
	}
	if requester == u.Name {
		return errStatus{http.StatusForbidden, "approving takes an administrator, or someone whom the cluster lets approve in this namespace"}
	}
	return ErrNotFound
}

// A console list waits at most this long for cluster permissions. RBAC
// normally answers within milliseconds. After the deadline the list
// includes only places whose permission was confirmed.
const listPermissionWait = 5 * time.Second

// listApprovals lists the requests that wait for this user's word: those
// of others, in namespaces where the user may approve. Where several
// approvals are needed, one that the user has approved stays in the list,
// with the names so far, until it is decided: they see whom else to ask.
func (h *Hub) listApprovals(w http.ResponseWriter, r *http.Request, u User) error {
	captures, watches, err := h.Store.Awaiting(r.Context(), u.Name)
	if err != nil {
		return err
	}
	// Each namespace is asked about once, all of them at the same time and
	// none for longer than a few seconds: the console asks for this list
	// with every change, and a cluster that is slow to answer must not hold
	// it up. Such a cluster lets nobody approve this time.
	asked := map[Place]bool{}
	for _, c := range captures {
		asked[Place{c.Cluster, c.Namespace}] = false
	}
	for _, watch := range watches {
		asked[Place{watch.Cluster, watch.Namespace}] = false
	}
	ctx, cancel := context.WithTimeout(r.Context(), listPermissionWait)
	defer cancel()
	var answers sync.WaitGroup
	var mu sync.Mutex
	// The places first: the answers are written into the map while they are asked.
	for _, place := range slices.Collect(maps.Keys(asked)) {
		answers.Go(func() {
			may := h.approves(ctx, u, place.Cluster, place.Namespace)
			mu.Lock()
			asked[place] = may
			mu.Unlock()
		})
	}
	answers.Wait()
	list := struct {
		Captures []api.Capture `json:"captures"`
		Watches  []api.Watch   `json:"watches"`
	}{[]api.Capture{}, []api.Watch{}}
	for _, c := range captures {
		if asked[Place{c.Cluster, c.Namespace}] {
			list.Captures = append(list.Captures, c)
		}
	}
	for _, watch := range watches {
		if asked[Place{watch.Cluster, watch.Namespace}] {
			list.Watches = append(list.Watches, watch)
		}
	}
	return reply(w, list)
}

// Decide approves (Queued) or denies a capture that awaits approval.
func (h *Hub) Decide(ctx context.Context, u User, id, state, why string) (api.Capture, error) {
	if uuid.Validate(id) != nil {
		return api.Capture{}, ErrNotFound
	}
	c, err := h.Store.Capture(ctx, id)
	if err != nil {
		return c, err
	}
	if err := h.decides(ctx, u, c.Cluster, c.Namespace, c.Requester); err != nil {
		return api.Capture{}, err
	}
	if state == api.StateQueued {
		if err := h.mayApprove(u, c.Requester); err != nil {
			return c, err
		}
	}
	if state == api.StateQueued && slices.Contains(c.Approvals, u.Name) {
		return c, errStatus{http.StatusConflict, "you have approved this request; it needs another person's approval"}
	}
	decided, err := h.Store.Decide(ctx, id, u.Name, state, h.needed(), why)
	if err != nil {
		return c, err
	}
	if decided == "" {
		return c, errStatus{http.StatusConflict, "the capture is not awaiting approval"}
	}
	ctx = context.WithoutCancel(ctx)
	action := "capture.approve"
	if state == api.StateDenied {
		action = "capture.deny"
	}
	var detail any
	if state == api.StateDenied && why != "" {
		detail = map[string]string{"why": why}
	}
	if err := h.Store.Audit(ctx, u.Name, action, id, detail); err != nil {
		return c, err
	}
	h.notify(id)
	now, err := h.Store.Capture(ctx, id)
	// It starts with the last of the approvals it needs.
	if err == nil && decided == api.StateQueued && (now.State == api.StateQueued || now.State == api.StateRunning) {
		h.dispatch(now)
	}
	return now, err
}

// stopCapture ends the recordings that run over time now and keeps what
// they recorded: the capture then completes as if its time frame had ended.
func (h *Hub) stopCapture(w http.ResponseWriter, r *http.Request, u User) error {
	return h.Stop(r.Context(), u, r.PathValue("id"))
}

// Stop and cancel apply to all of a capture's tasks on the receiving node.
func (h *Hub) sendCaptureControl(c api.Capture, kind string) {
	sent := make(map[string]bool)
	for _, task := range c.Tasks {
		if !sent[task.Node] {
			h.agents.send(c.Cluster, task.Node, api.Command{Type: kind, ID: c.ID})
			sent[task.Node] = true
		}
	}
}

// Stop ends a running capture of the user's before its time and keeps what
// it has recorded so far.
func (h *Hub) Stop(ctx context.Context, u User, id string) error {
	c, err := h.own(ctx, u, id)
	if err != nil {
		return err
	}
	if err := h.stop(ctx, c); err != nil {
		return err
	}
	return h.Store.auditCommitted(ctx, u.Name, "capture.stop", c.ID, nil)
}

// stop marks a capture stopped and tells its agents and the console.
func (h *Hub) stop(ctx context.Context, c api.Capture) error {
	// The stop is recorded first: an agent that is away, or receives its
	// task only later, learns it with the task.
	stopped, err := h.Store.Stop(ctx, c.ID)
	if err != nil {
		return err
	}
	if !stopped {
		return errStatus{http.StatusConflict, "the capture is not running"}
	}
	h.sendCaptureControl(c, "stop")
	h.notify(c.ID)
	return nil
}

// Drain is what a hub does that is told to stop, as with every upgrade: it
// ends the running captures as a user's stop does, so that they keep what
// they have recorded, and waits until the files that agents are sending
// have arrived, or until ctx ends. Without it the restart cut those
// uploads off, and packets or a profile that a tool wrote while it ran
// were lost. What rests on a node is sent again when the hub is back.
func (h *Hub) Drain(ctx context.Context) error {
	running, err := h.Store.Running(ctx)
	if err != nil {
		return err
	}
	// Told of every change from here on: an agent's report that its task has ended is one.
	changes, unsubscribe := h.subscribe()
	defer unsubscribe()
	var awaited []string
	for _, id := range running {
		c, err := h.Store.Capture(ctx, id)
		if err == nil && c.StoppedAt == nil {
			err = h.stop(ctx, c)
			if err == nil {
				err = h.Store.Audit(ctx, "hub", "capture.stop", c.ID, map[string]string{"why": "the hub was stopped"})
			}
		}
		if err != nil {
			slog.Warn("a running capture was not stopped with the hub", "capture", id, "error", err)
			continue
		}
		awaited = append(awaited, id)
	}
	// They end when their agents have sent what was recorded, some of it
	// only once the recording has ended, and have reported: until then the
	// hub stays, and until no file is on its way any more.
	for {
		still := 0
		if len(awaited) > 0 {
			clusters, nodes := h.agents.connectedNodes()
			still, err = h.Store.DrainingCaptures(ctx, awaited, clusters, nodes)
			if err != nil {
				return err
			}
		}
		h.mu.Lock()
		quiet := h.quiet
		if h.uploads == 0 {
			quiet = nil
		}
		h.mu.Unlock()
		if still == 0 && quiet == nil {
			return nil
		}
		select {
		case <-changes[captureHint]:
		case <-changes[auditHint]:
		case <-changes[agentHint]:
		case <-quiet:
		case <-ctx.Done():
			return fmt.Errorf("%d captures had not ended when the hub stopped: %w", still, ctx.Err())
		}
	}
}

// uploading counts the files that agents are sending: one more, or one less.
func (h *Hub) uploading(delta int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.uploads += delta
	if h.uploads == 0 {
		close(h.quiet)
		h.quiet = make(chan struct{})
	}
}

func (h *Hub) cancelCapture(w http.ResponseWriter, r *http.Request, u User) error {
	c, err := h.own(r.Context(), u, r.PathValue("id"))
	if err != nil {
		return err
	}
	ok, err := h.Store.Cancel(r.Context(), c.ID)
	if err != nil {
		return err
	}
	if !ok {
		return errStatus{http.StatusConflict, "the capture has already finished"}
	}
	h.sendCaptureControl(c, "cancel")
	h.notify(c.ID)
	return h.Store.auditCommitted(r.Context(), u.Name, "capture.cancel", c.ID, nil)
}

func (h *Hub) deleteCapture(w http.ResponseWriter, r *http.Request, u User) error {
	c, err := h.own(r.Context(), u, r.PathValue("id"))
	if err != nil {
		return err
	}
	return h.remove(r.Context(), c.ID, u.Name, "capture.delete")
}

const expireAction = "capture.expire"

// remove deletes a capture before canceling its tasks and deleting its blobs.
func (h *Hub) remove(ctx context.Context, id, actor, action string) error {
	deleted, err := h.Store.deleteCapture(ctx, id, action == expireAction)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	// The rows that identified these blobs are gone. Finish cleanup and
	// record who deleted them even if the request or retention loop ends.
	ctx = context.WithoutCancel(ctx)
	for _, node := range deleted.nodes {
		h.agents.send(deleted.cluster, node, api.Command{Type: "cancel", ID: id})
	}
	h.views.endOf(id, false)
	for _, b := range deleted.blobs {
		if err := h.Blobs.Delete(ctx, b); err != nil {
			slog.Error("blob not deleted", "blob", b, "error", err)
		}
	}
	h.notify(id)
	return h.Store.Audit(ctx, actor, action, id, nil)
}

func (h *Hub) download(w http.ResponseWriter, r *http.Request, u User) error {
	c, a, err := h.visibleArtifact(r.Context(), u, r.PathValue("id"), r.PathValue("name"))
	if err != nil {
		return err
	}
	blob, key, err := h.openArtifact(r.Context(), a, r.Method == http.MethodHead)
	if err != nil {
		return err
	}
	if blob != nil {
		defer blob.Close()
	}
	// A download that broke off is taken up where it stopped: a core has
	// gigabytes. The file's checksum tells a client that it is the same file.
	etag := `"` + a.SHA256 + `"`
	from, to, ranged := byteRange(r.Header.Get("Range"), a.Size)
	if match := r.Header.Get("If-Range"); match != "" && match != etag {
		ranged = false
	}
	if r.Method == http.MethodGet && ranged && from >= a.Size {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", a.Size))
		return errStatus{http.StatusRequestedRangeNotSatisfiable, "the file ends before this range"}
	}
	action := "artifact.download"
	if r.Method == http.MethodHead {
		action = "artifact.headers"
	}
	if err := h.Store.Audit(r.Context(), u.Name, action, c.ID, map[string]string{"name": a.Name}); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", path.Base(a.Name)))
	w.Header().Set("X-Checksum-Sha256", a.SHA256)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("ETag", etag)
	// Range applies to GET. HEAD reports the complete file's metadata.
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Length", strconv.FormatInt(a.Size, 10))
		return nil
	}
	var out io.Writer = w
	var asked *window
	if ranged {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, a.Size))
		w.Header().Set("Content-Length", strconv.FormatInt(to-from+1, 10))
		w.WriteHeader(http.StatusPartialContent)
		// A stored file is encrypted piece after piece and, of a core,
		// without its holes, so a part of it is read from its beginning:
		// what is left out costs the hub time and the connection nothing,
		// and a core's holes are passed over at once.
		asked = &window{w: w, skip: from, max: to - from + 1}
		out = asked
	} else {
		w.Header().Set("Content-Length", strconv.FormatInt(a.Size, 10))
	}
	// The reading ends with the part: by then all of it is written, whatever the reader makes of being stopped.
	if err := unpacked(r.Context(), out, blob, key, a.Packed); err != nil && (asked == nil || !asked.full()) {
		// The headers are sent; aborting the response tells the client.
		panic(http.ErrAbortHandler)
	}
	return nil
}

// byteRange reads a Range header that asks for one range of a file's
// bytes from a given one on, "bytes=100-" or "bytes=100-199": what a
// client sends that takes up a download. Anything else, several ranges or
// the last so many bytes, is answered with the whole file, which the
// protocol allows.
func byteRange(header string, size int64) (from, to int64, ok bool) {
	spec, found := strings.CutPrefix(header, "bytes=")
	first, last, dash := strings.Cut(spec, "-")
	from, err := strconv.ParseInt(first, 10, 64)
	if !found || !dash || err != nil || from < 0 {
		return 0, 0, false
	}
	to = size - 1
	if last != "" {
		end, err := strconv.ParseInt(last, 10, 64)
		if err != nil || end < from {
			return 0, 0, false
		}
		to = min(to, end)
	}
	return from, to, true
}

// downloadAll sends a capture's files in one piece: a tar of the files as
// they are, in their own formats, in a directory that names the capture,
// with the list of their checksums ("sha256sum -c SHA256SUMS" checks them).
// It is for whoever may download each of them, and recorded once.
func (h *Hub) downloadAll(w http.ResponseWriter, r *http.Request, u User) error {
	c, err := h.loadVisible(r.Context(), u, r.PathValue("id"), h.Store.captureForFile)
	if err != nil {
		return err
	}
	artifacts, err := h.Store.archiveArtifacts(r.Context(), c.ID)
	if err != nil {
		return err
	}
	if len(artifacts) == 0 {
		return errStatus{http.StatusNotFound, "the capture has no files"}
	}
	action := "capture.download"
	if r.Method == http.MethodHead {
		action = "capture.headers"
	}
	if err := h.Store.Audit(r.Context(), u.Name, action, c.ID, map[string]int{"files": len(artifacts)}); err != nil {
		return err
	}
	dir := fmt.Sprintf("capture-%04d", c.Number)
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", dir+".tar"))
	if r.Method == http.MethodHead {
		return nil
	}
	out := tar.NewWriter(w)
	// The headers are sent: what fails from here on ends the response, which tells the client.
	abort := func(err error) error {
		slog.Warn("a capture's archive was not sent to its end", "capture", c.ID, "error", err)
		panic(http.ErrAbortHandler)
	}
	var sums strings.Builder
	for _, a := range artifacts {
		// Opening a core can replace its description while the core streams.
		// Read that file's current blob, size and checksum together.
		if strings.HasSuffix(a.Name, coredesc.Suffix) {
			a, err = h.Store.Artifact(r.Context(), c.ID, a.Name)
			if err != nil {
				return abort(err)
			}
		}
		err := out.WriteHeader(&tar.Header{Name: dir + "/" + a.Name, Size: a.Size, Mode: 0o600, ModTime: c.CreatedAt, Typeflag: tar.TypeReg})
		if err == nil {
			err = h.plain(r.Context(), a, out)
		}
		if err != nil {
			return abort(err)
		}
		fmt.Fprintf(&sums, "%s  %s\n", a.SHA256, a.Name)
	}
	err = out.WriteHeader(&tar.Header{Name: dir + "/SHA256SUMS", Size: int64(sums.Len()), Mode: 0o600, ModTime: c.CreatedAt, Typeflag: tar.TypeReg})
	if err == nil {
		_, err = out.Write([]byte(sums.String()))
	}
	if err == nil {
		err = out.Close()
	}
	if err != nil {
		return abort(err)
	}
	return nil
}

func (h *Hub) auditLog(w http.ResponseWriter, r *http.Request, _ User) error {
	before, limit, err := page(r)
	if err != nil {
		return err
	}
	beforeID, err := beforeSequence(r, "beforeId")
	if err != nil {
		return err
	}
	// Narrowed to one capture or one person, where the request names them.
	capture, actor := r.URL.Query().Get("capture"), r.URL.Query().Get("actor")
	if capture != "" && uuid.Validate(capture) != nil {
		return errStatus{http.StatusBadRequest, "capture must be a capture's ID"}
	}
	list, err := h.Store.AuditLog(r.Context(), before, beforeID, limit, capture, actor)
	if err != nil {
		return err
	}
	if list == nil {
		list = []AuditEntry{}
	}
	return reply(w, list)
}

type hintKind int

const (
	captureHint hintKind = iota
	auditHint
	agentHint
	hintKinds
)

// Each signal means the corresponding list needs a refresh. One pending
// signal per kind is enough, however many times that list has changed.
type eventHints [hintKinds]chan struct{}

func (h *Hub) subscribe() (eventHints, func()) {
	var hints eventHints
	for i := range hints {
		hints[i] = make(chan struct{}, 1)
	}
	h.mu.Lock()
	h.watchers[hints] = struct{}{}
	h.mu.Unlock()
	return hints, func() {
		h.mu.Lock()
		delete(h.watchers, hints)
		h.mu.Unlock()
	}
}

// notify tells the event streams that a capture or the watches changed.
func (h *Hub) notify(id string) { h.hint(captureHint) }

// hint tells every open console that something changed: "changed" for
// captures and watches, "audit" for an entry of the audit log, "agents"
// for an agent that came or went, which only the watches show.
func (h *Hub) hint(what hintKind) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for hints := range h.watchers {
		// The hint names nothing: every signed-in user has this stream, and
		// that a capture exists is its requester's to know.
		select {
		case hints[what] <- struct{}{}:
		default: // a refresh of this kind is already pending
		}
	}
}

// events streams a hint whenever a capture or a watch changes (Server-Sent
// Events). A client reloads what it shows; the hint itself carries no data.
func (h *Hub) events(w http.ResponseWriter, r *http.Request, _ User) error {
	hints, unsubscribe := h.subscribe()
	defer unsubscribe()
	h.stream(r.Context(), w, ": connected", hints)
	return nil
}

// stream writes an event stream (Server-Sent Events) until ctx ends: first
// what it begins with, then every event that arrives, each as one line.
// While there is nothing to say it writes an empty comment at every beat,
// which a browser ignores. No event tells that a proxy on the way is about
// to give up a silent connection, so this goes by the clock.
func (h *Hub) stream(ctx context.Context, w http.ResponseWriter, first string, events eventHints) {
	w.Header().Set("Content-Type", "text/event-stream")
	rc := http.NewResponseController(w)
	fmt.Fprintf(w, "%s\n\n", first)
	rc.Flush()
	beat := time.NewTicker(h.StreamBeat)
	defer beat.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-events[captureHint]:
			fmt.Fprint(w, "data: changed\n\n")
		case <-events[auditHint]:
			fmt.Fprint(w, "data: audit\n\n")
		case <-events[agentHint]:
			fmt.Fprint(w, "data: agents\n\n")
		case <-beat.C:
			fmt.Fprint(w, ":\n\n")
		}
		rc.Flush()
	}
}

// RunRetention deletes captures when their retention ends. It sleeps until
// the next expiry and wakes when captures are created or their deadlines change.
func (h *Hub) RunRetention(ctx context.Context) {
	for {
		ids, next, err := h.Store.Expired(ctx)
		for _, id := range ids {
			if e := h.remove(ctx, id, "retention", expireAction); e != nil {
				err = e
			}
		}
		var timer <-chan time.Time
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			slog.Error("retention", "error", err)
			timer = time.After(time.Minute) // retry after a failure
		case next != nil:
			timer = time.After(time.Until(*next))
		}
		select {
		case <-ctx.Done():
			return
		case <-h.changed:
		case <-timer:
		}
	}
}
