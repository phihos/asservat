package hub_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"asservat.local/asservat/internal/api"
	"asservat.local/asservat/internal/hub"
)

// approving starts a hub with one cluster, whose agent lets alice and bob
// capture in every namespace, and with the people of an installation:
// alice and bob who request, root and olga who administer, carol whom the
// cluster's RBAC lets approve in the namespace payments, as it does bob,
// and dave who may nothing.
func approving(t *testing.T, change func(*hub.Config)) (fixture, string) {
	t.Helper()
	dsn := os.Getenv("ASSERVAT_TEST_DSN")
	if dsn == "" {
		t.Skip("ASSERVAT_TEST_DSN is not set")
	}
	store, err := hub.OpenStore(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	cluster := fmt.Sprintf("apv%x", time.Now().UnixNano()) // one of its own for every hub of a test
	joined := hub.Cluster{Name: cluster, Token: "join-token-of-the-cluster-that-approves-" + cluster}
	c := hub.Config{Store: store, Blobs: hub.DirBlobs(t.TempDir()), MasterKey: bytes.Repeat([]byte{7}, 32), Retention: time.Hour, AdminGroups: []string{"admins"}, Clusters: []hub.Cluster{joined},
		Users: []hub.StaticUser{{Name: "alice", Token: "alice-token"}, {Name: "bob", Token: "bob-token"}, {Name: "carol", Token: "carol-token"}, {Name: "dave", Token: "dave-token"},
			{Name: "root", Token: "root-token", Groups: []string{"admins"}}, {Name: "olga", Token: "olga-token", Groups: []string{"admins"}}}}
	if change != nil {
		change(&c)
	}
	h, err := hub.New(c)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h.Handler())
	t.Cleanup(server.Close) // after the agent's stream, which is closed by a later cleanup
	f := fixture{t, server.URL}
	scriptedAgent(t, f, joined.Token, "node-a", func(q api.Query) api.Reply {
		allowed := q.User == "alice" || q.User == "bob"
		if q.Op == "approves" {
			allowed = (q.User == "carol" || q.User == "bob") && q.Namespace == "payments"
		}
		return api.Reply{Allowed: allowed, Pods: []api.Pod{{Name: "api-1", Node: "node-a"}}, Selector: "app=api"}
	})
	// The database is the other tests' too, which know these people: what
	// was requested here goes with the test.
	t.Cleanup(func() {
		for _, kind := range []string{"watches", "captures"} {
			var made []struct{ ID, Cluster string }
			_, b := f.call("root-token", "GET", "/api/"+kind, nil)
			json.Unmarshal(b, &made)
			for _, m := range made {
				if m.Cluster == cluster {
					f.call("root-token", "DELETE", "/api/"+kind+"/"+m.ID, nil)
				}
			}
		}
	})
	return f, cluster
}

// An installation can ask that whoever requests a recording that needs
// approval says why: the approver decides by it, and the audit log keeps it.
func TestASensitiveRequestCanBeMadeToGiveItsReason(t *testing.T) {
	f, cluster := approving(t, func(c *hub.Config) { c.RequireReason = true })
	request := func(kind, reason string) api.CaptureRequest {
		return api.CaptureRequest{Cluster: cluster, Namespace: "payments", Workload: "Deployment/api", Reason: reason, Recordings: []api.Recording{{Kind: kind}}}
	}
	for _, path := range []string{"/api/captures", "/api/watches"} {
		for _, reason := range []string{"", "   "} {
			code, b := f.call("alice-token", "POST", path, request(api.KindCoredump, reason))
			if code != 400 || !strings.Contains(string(b), "reason") {
				t.Fatalf("%s: a core dump without a reason (%q): %d %s", path, reason, code, b)
			}
		}
		// An administrator's own request says why as well.
		if code, b := f.call("root-token", "POST", path, request(api.KindCoredump, "")); code != 400 {
			t.Fatalf("%s: an administrator's core dump without a reason: %d %s", path, code, b)
		}
		code, b := f.call("alice-token", "POST", path, request(api.KindCoredump, "the api hangs after the deploy of 14:00"))
		var made struct{ Reason string }
		json.Unmarshal(b, &made)
		if code != 201 || made.Reason != "the api hangs after the deploy of 14:00" {
			t.Fatalf("%s: a core dump with its reason: %d %s", path, code, b)
		}
		// What needs no approval needs no reason.
		if code, b := f.call("alice-token", "POST", path, request(api.KindLogs, "")); code != 201 {
			t.Fatalf("%s: logs without a reason: %d %s", path, code, b)
		}
	}
	var me struct{ ReasonRequired bool }
	if _, b := f.call("alice-token", "GET", "/api/me", nil); json.Unmarshal(b, &me) != nil || !me.ReasonRequired {
		t.Fatalf("the console is not told that a reason is required: %s", b)
	}

	// Without the setting nothing changes.
	f, cluster = approving(t, nil)
	if code, b := f.call("alice-token", "POST", "/api/captures", request(api.KindCoredump, "")); code != 201 {
		t.Fatalf("a core dump without a reason where none is required: %d %s", code, b)
	}
}

// An installation can ask for more than one approval. Each is another
// person's, none the requester's, and the recording starts with the last.
// One person's refusal is enough to deny.
func TestARequestCanNeedSeveralApprovals(t *testing.T) {
	f, cluster := approving(t, func(c *hub.Config) { c.Approvals = 2 })
	sensitive := api.CaptureRequest{Cluster: cluster, Namespace: "payments", Workload: "Deployment/api", Recordings: []api.Recording{{Kind: api.KindCoredump}}}
	type decided struct {
		State, Approver string
		Approvals       []string
	}
	ask := func(token, method, path string, body any) (int, decided) {
		t.Helper()
		code, b := f.call(token, method, path, body)
		var d decided
		json.Unmarshal(b, &d)
		return code, d
	}
	request := func(token, path string) string {
		t.Helper()
		code, b := f.call(token, "POST", path, sensitive)
		var made struct{ ID, State, Approver string }
		json.Unmarshal(b, &made)
		if code != 201 || made.Approver != "" || made.State != "" && made.State != api.StatePendingApproval {
			t.Fatalf("%s: a sensitive request: %d %s", path, code, b)
		}
		return made.ID
	}
	var me struct{ ApprovalsNeeded int }
	if _, b := f.call("alice-token", "GET", "/api/me", nil); json.Unmarshal(b, &me) != nil || me.ApprovalsNeeded != 2 {
		t.Fatalf("the console is not told how many approvals a request needs: %s", b)
	}

	for _, kind := range []string{"captures", "watches"} {
		at := "/api/" + kind + "/" + request("alice-token", "/api/"+kind)
		// The first approval starts nothing.
		code, d := ask("root-token", "POST", at+"/approve", nil)
		if code != 200 || d.Approver != "" || len(d.Approvals) != 1 || d.Approvals[0] != "root" || kind == "captures" && d.State != api.StatePendingApproval {
			t.Fatalf("%s: the first of two approvals: %d %+v", kind, code, d)
		}
		// The same person's second word is none.
		if code, _ := ask("root-token", "POST", at+"/approve", nil); code != 409 {
			t.Fatalf("%s: one administrator approved twice: %d", kind, code)
		}
		if code, _ := ask("alice-token", "POST", at+"/approve", nil); code != 403 {
			t.Fatalf("%s: the requester approved: %d", kind, code)
		}
		code, d = ask("olga-token", "POST", at+"/approve", nil)
		if code != 200 || d.Approver != "root, olga" || len(d.Approvals) != 2 || kind == "captures" && d.State == api.StatePendingApproval {
			t.Fatalf("%s: the second of two approvals: %d %+v", kind, code, d)
		}
		if code, _ := ask("olga-token", "POST", at+"/approve", nil); code != 409 {
			t.Fatalf("%s: approved once more after it was approved: %d", kind, code)
		}
	}

	// One refusal denies, also after an approval.
	at := "/api/captures/" + request("alice-token", "/api/captures")
	ask("root-token", "POST", at+"/approve", nil)
	if code, d := ask("olga-token", "POST", at+"/deny", nil); code != 200 || d.State != api.StateDenied {
		t.Fatalf("a refusal after an approval: %d %+v", code, d)
	}

	// Where an administrator may approve their own, theirs is the first.
	f, cluster = approving(t, func(c *hub.Config) { c.Approvals, c.AllowSelfApproval = 2, true })
	sensitive.Cluster = cluster
	code, b := f.call("root-token", "POST", "/api/captures", sensitive)
	var own struct {
		ID, State, Approver string
		Approvals           []string
	}
	json.Unmarshal(b, &own)
	if code != 201 || own.State != api.StatePendingApproval || own.Approver != "" || len(own.Approvals) != 1 || own.Approvals[0] != "root" {
		t.Fatalf("an administrator's own request of two approvals: %d %s", code, b)
	}
	if code, d := ask("olga-token", "POST", "/api/captures/"+own.ID+"/approve", nil); code != 200 || d.Approver != "root, olga" || d.State == api.StatePendingApproval {
		t.Fatalf("the second approval of an administrator's own request: %d %+v", code, d)
	}
}

// What was approved before a request could need several approvals reads
// as approved by its approver, also in the list of who approved: the hub
// fills that in when it starts. Who refused a capture approved it not.
func TestApprovalsFromBeforeNameTheirApprover(t *testing.T) {
	f, cluster := approving(t, nil)
	sensitive := api.CaptureRequest{Cluster: cluster, Namespace: "payments", Workload: "Deployment/api", Recordings: []api.Recording{{Kind: api.KindCoredump}}}
	ids := map[string]string{}
	for _, decision := range []string{"approve", "deny"} {
		code, b := f.call("alice-token", "POST", "/api/captures", sensitive)
		var made struct{ ID string }
		json.Unmarshal(b, &made)
		if code != 201 {
			t.Fatal(code, string(b))
		}
		if code, b := f.call("root-token", "POST", "/api/captures/"+made.ID+"/"+decision, nil); code != 200 {
			t.Fatal(decision, code, string(b))
		}
		ids[decision] = made.ID
	}
	// As a hub from before left them: an approver, and no list.
	store, err := hub.OpenStore(t.Context(), os.Getenv("ASSERVAT_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.ForgetApprovals(t.Context(), cluster); err != nil {
		t.Fatal(err)
	}
	// A hub that starts opens its store, which brings the schema up to date.
	again, err := hub.OpenStore(t.Context(), os.Getenv("ASSERVAT_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
	for decision, want := range map[string]string{"approve": "root", "deny": ""} {
		_, b := f.call("root-token", "GET", "/api/captures/"+ids[decision], nil)
		var c struct {
			Approver  string
			Approvals []string
		}
		json.Unmarshal(b, &c)
		if c.Approver != "root" || strings.Join(c.Approvals, ",") != want {
			t.Fatalf("a capture that was decided (%s) before: approver %q, approvals %v", decision, c.Approver, c.Approvals)
		}
	}
}

// Who may approve in a namespace is the cluster's RBAC's to say, as who may
// capture there is: someone it lets approve sees the requests that wait
// in that namespace and decides them, without being an administrator and
// without getting at what is recorded.
func TestApprovingIsARightOfItsOwn(t *testing.T) {
	f, cluster := approving(t, nil)
	sensitive := func(namespace, reason string) api.CaptureRequest {
		return api.CaptureRequest{Cluster: cluster, Namespace: namespace, Workload: "Deployment/api", Reason: reason, Recordings: []api.Recording{{Kind: api.KindCoredump}}}
	}
	type request struct {
		ID, State, Approver, Requester, Namespace, Reason string
	}
	make1 := func(token, path string, in api.CaptureRequest) request {
		t.Helper()
		code, b := f.call(token, "POST", path, in)
		var r request
		json.Unmarshal(b, &r)
		if code != 201 {
			t.Fatalf("%s: %d %s", path, code, b)
		}
		return r
	}
	waiting := func(token string) (captures, watches []request) {
		t.Helper()
		code, b := f.call(token, "GET", "/api/approvals", nil)
		var list struct{ Captures, Watches []request }
		if json.Unmarshal(b, &list) != nil || code != 200 {
			t.Fatalf("approvals of %s: %d %s", token, code, b)
		}
		return list.Captures, list.Watches
	}
	// Who asks is told whom to ask: the hub cannot tell anyone outside itself that a request waits.
	if _, b := f.call("alice-token", "GET", "/api/me", nil); !strings.Contains(string(b), `"approverGroups":["admins"]`) {
		t.Fatalf("the hub does not say which groups approve everywhere: %s", b)
	}
	payments := make1("alice-token", "/api/captures", sensitive("payments", "the api hangs"))
	orders := make1("alice-token", "/api/captures", sensitive("orders", "the orders too"))
	watch := make1("alice-token", "/api/watches", sensitive("payments", "when it crashes"))

	// Carol is shown what waits where she may approve, with who asks and why.
	captures, watches := waiting("carol-token")
	if len(captures) != 1 || captures[0].ID != payments.ID || captures[0].Requester != "alice" || captures[0].Reason != "the api hangs" || len(watches) != 1 || watches[0].ID != watch.ID {
		t.Fatalf("what waits for carol: %+v %+v", captures, watches)
	}
	// Others are shown nothing: not who may nothing, not the requester of her own.
	for _, token := range []string{"dave-token", "alice-token"} {
		if captures, watches := waiting(token); len(captures) != 0 || len(watches) != 0 {
			t.Fatalf("what waits for %s: %+v %+v", token, captures, watches)
		}
	}
	// An administrator approves everywhere, as before.
	if captures, watches := waiting("root-token"); len(captures) < 2 || len(watches) < 1 {
		t.Fatalf("what waits for an administrator: %+v %+v", captures, watches)
	}
	if code, _ := f.call("carol-token", "GET", "/api/captures/"+payments.ID, nil); code != 200 {
		t.Fatal("carol does not see the request she is to decide:", code)
	}
	for token, path := range map[string]string{"dave-token": payments.ID, "carol-token": orders.ID} {
		for _, act := range []string{"", "/approve", "/deny"} {
			method := "POST"
			if act == "" {
				method = "GET"
			}
			if code, _ := f.call(token, method, "/api/captures/"+path+act, nil); code != 404 {
				t.Fatalf("%s %s of a request that is not theirs to decide: %d", token, act, code)
			}
		}
	}
	if code, _ := f.call("dave-token", "POST", "/api/watches/"+watch.ID+"/approve", nil); code != 404 {
		t.Fatal("dave approved a watch:", code)
	}

	code, b := f.call("carol-token", "POST", "/api/captures/"+payments.ID+"/approve", nil)
	var decided request
	json.Unmarshal(b, &decided)
	if code != 200 || decided.Approver != "carol" || decided.State == api.StatePendingApproval {
		t.Fatalf("carol's approval: %d %s", code, b)
	}
	// What is recorded is not hers: with her decision the request is gone for her.
	if code, _ := f.call("carol-token", "GET", "/api/captures/"+payments.ID, nil); code != 404 {
		t.Fatal("carol sees the capture that she approved:", code)
	}
	code, b = f.call("carol-token", "POST", "/api/watches/"+watch.ID+"/approve", nil)
	json.Unmarshal(b, &decided)
	if code != 200 || decided.Approver != "carol" {
		t.Fatalf("carol's approval of a watch: %d %s", code, b)
	}
	if captures, watches := waiting("carol-token"); len(captures) != 0 || len(watches) != 0 {
		t.Fatalf("what waits for carol after she decided: %+v %+v", captures, watches)
	}
	// She may refuse as well.
	refused := make1("alice-token", "/api/captures", sensitive("payments", "once more"))
	// And she says why, for the requester to read and the audit log to keep.
	if code, b := f.call("carol-token", "POST", "/api/captures/"+refused.ID+"/deny", map[string]string{"reason": "ask the data owner first"}); code != 200 || !strings.Contains(string(b), api.StateDenied) {
		t.Fatalf("carol's refusal: %d %s", code, b)
	}
	if _, b := f.call("alice-token", "GET", "/api/captures/"+refused.ID, nil); !strings.Contains(string(b), `"message":"ask the data owner first"`) || !strings.Contains(string(b), `"approver":"carol"`) {
		t.Fatalf("the requester is not told why and by whom: %s", b)
	}
	if _, b := f.call("root-token", "GET", "/api/audit?limit=3", nil); !strings.Contains(string(b), "ask the data owner first") {
		t.Fatalf("the audit log does not keep why the request was denied: %s", b)
	}
	// Nobody approves their own request, also not who may approve there.
	own := make1("bob-token", "/api/captures", sensitive("payments", "bob's own"))
	if code, _ := f.call("bob-token", "POST", "/api/captures/"+own.ID+"/approve", nil); code != 403 {
		t.Fatal("bob approved his own request:", code)
	}
	if captures, _ := waiting("bob-token"); len(captures) != 0 {
		t.Fatalf("bob is shown his own request to approve: %+v", captures)
	}
	// Another person's pending request in the same namespace still needs Bob's decision.
	make1("bob-token", "/api/watches", sensitive("payments", "bob's watch"))
	other := make1("alice-token", "/api/watches", sensitive("payments", "alice's watch"))
	if captures, watches := waiting("bob-token"); len(captures) != 0 || len(watches) != 1 || watches[0].ID != other.ID {
		t.Fatalf("bob's approval list with requests from both people: %+v %+v", captures, watches)
	}
	// A requester who may not approve is told so, of a request that is theirs to see.
	if code, _ := f.call("alice-token", "POST", "/api/captures/"+orders.ID+"/approve", nil); code != 403 {
		t.Fatal("alice approving her own:", code)
	}

	// Where several approvals are needed, hers and an administrator's count alike.
	f, cluster = approving(t, func(c *hub.Config) { c.Approvals = 2 })
	two := make1("alice-token", "/api/captures", sensitive("payments", "two are needed"))
	if code, _ := f.call("carol-token", "POST", "/api/captures/"+two.ID+"/approve", nil); code != 200 {
		t.Fatal("the first of two approvals, carol's:", code)
	}
	// It waits for another, and she sees it wait.
	if captures, _ := waiting("carol-token"); len(captures) != 1 || captures[0].ID != two.ID {
		t.Fatalf("carol is not shown the request wait that has her approval: %+v", captures)
	}
	code, b = f.call("root-token", "POST", "/api/captures/"+two.ID+"/approve", nil)
	json.Unmarshal(b, &decided)
	if code != 200 || decided.Approver != "carol, root" {
		t.Fatalf("the second of two approvals: %d %s", code, b)
	}
}

// Where a request needs several approvals, who has given theirs still sees
// it wait, with the names so far, until it is decided: it is how they know
// whom else to ask.
func TestWhoApprovedSeesTheRequestWaitForTheOthers(t *testing.T) {
	f, cluster := approving(t, func(c *hub.Config) { c.Approvals = 2 })
	code, b := f.call("alice-token", "POST", "/api/captures", api.CaptureRequest{Cluster: cluster, Namespace: "payments", Workload: "Deployment/api", Recordings: []api.Recording{{Kind: api.KindCoredump}}})
	var asked struct{ ID string }
	if json.Unmarshal(b, &asked) != nil || code != 201 {
		t.Fatal(code, string(b))
	}
	waiting := func() []string {
		t.Helper()
		code, b := f.call("carol-token", "GET", "/api/approvals", nil)
		var list struct {
			Captures []struct {
				ID        string
				Approvals []string
			}
		}
		if json.Unmarshal(b, &list) != nil || code != 200 {
			t.Fatal(code, string(b))
		}
		for _, c := range list.Captures {
			if c.ID == asked.ID {
				return append([]string{"waits"}, c.Approvals...)
			}
		}
		return nil
	}
	if code, b := f.call("carol-token", "POST", "/api/captures/"+asked.ID+"/approve", nil); code != 200 {
		t.Fatal(code, string(b))
	}
	if got := waiting(); !slices.Equal(got, []string{"waits", "carol"}) {
		t.Fatalf("after her approval of two carol is shown: %v", got)
	}
	if code, b := f.call("root-token", "POST", "/api/captures/"+asked.ID+"/approve", nil); code != 200 {
		t.Fatal(code, string(b))
	}
	if got := waiting(); got != nil {
		t.Fatalf("once it is decided carol is still shown: %v", got)
	}
}

// Who may approve a watch may refuse it too: it was only an administrator
// who could, by deleting it, and a watch that an approver did not want
// waited for ever. A refused watch stays for who asked for it, with who
// refused it and why, and the audit log says who refused it and what it
// was. One that has started is not refused any more, and nobody refuses
// who may not approve.
func TestAWatchThatAwaitsApprovalCanBeRefused(t *testing.T) {
	f, cluster := approving(t, nil)
	sensitive := api.CaptureRequest{Cluster: cluster, Namespace: "payments", Workload: "Deployment/api", Reason: "when it crashes", Recordings: []api.Recording{{Kind: api.KindCoredump}}}
	create := func() string {
		t.Helper()
		code, b := f.call("alice-token", "POST", "/api/watches", sensitive)
		var w struct{ ID string }
		if json.Unmarshal(b, &w) != nil || code != 201 {
			t.Fatalf("the watch: %d %s", code, b)
		}
		return w.ID
	}
	watch := create()
	// A watch says how many agents of its cluster are connected: with none it would watch nothing.
	if _, b := f.call("alice-token", "GET", "/api/watches", nil); !strings.Contains(string(b), `"agents":1`) {
		t.Fatalf("the watch does not say that an agent of its cluster is connected: %s", b)
	}
	for _, token := range []string{"dave-token", "alice-token"} {
		if code, _ := f.call(token, "POST", "/api/watches/"+watch+"/deny", nil); code == 200 {
			t.Fatalf("%s refused a watch", token)
		}
	}
	if code, b := f.call("carol-token", "POST", "/api/watches/"+watch+"/deny", map[string]string{"reason": "not on production"}); code != 200 {
		t.Fatalf("carol's refusal: %d %s", code, b)
	}
	// Who asked learns of it: the watch stays in their list, refused, with by whom and why, until they remove it.
	if _, b := f.call("alice-token", "GET", "/api/watches", nil); !strings.Contains(string(b), watch) || !strings.Contains(string(b), `"deniedBy":"carol"`) || !strings.Contains(string(b), `"deniedReason":"not on production"`) {
		t.Fatalf("alice is not told that her watch was refused, by whom and why: %s", b)
	}
	// It awaits nothing any more, and is not to approve or to refuse again.
	if _, b := f.call("carol-token", "GET", "/api/approvals", nil); strings.Contains(string(b), watch) {
		t.Fatalf("a refused watch still awaits carol's word: %s", b)
	}
	for _, act := range []string{"approve", "deny"} {
		if code, _ := f.call("carol-token", "POST", "/api/watches/"+watch+"/"+act, nil); code != 409 {
			t.Fatalf("%s of a refused watch: %d", act, code)
		}
	}
	if code, _ := f.call("alice-token", "DELETE", "/api/watches/"+watch, nil); code/100 != 2 {
		t.Fatal("alice removing her refused watch:", code)
	}
	if _, b := f.call("alice-token", "GET", "/api/watches", nil); strings.Contains(string(b), watch) {
		t.Fatalf("the removed watch is still there: %s", b)
	}
	_, b := f.call("root-token", "GET", "/api/audit?limit=20", nil)
	if !strings.Contains(string(b), `"watch.deny"`) || !strings.Contains(string(b), "Deployment/api") || !strings.Contains(string(b), "not on production") {
		t.Fatalf("the audit log does not say that the watch was refused, and which: %s", b)
	}
	// Approved, it is no longer to refuse: it runs, and ends by being deleted.
	started := create()
	if code, b := f.call("carol-token", "POST", "/api/watches/"+started+"/approve", nil); code != 200 {
		t.Fatalf("carol's approval: %d %s", code, b)
	}
	if code, _ := f.call("carol-token", "POST", "/api/watches/"+started+"/deny", nil); code != 409 {
		t.Fatal("a watch that runs was refused:", code)
	}
	if _, b := f.call("alice-token", "GET", "/api/watches", nil); !strings.Contains(string(b), started) {
		t.Fatalf("the watch that runs is gone: %s", b)
	}
	// Where several approvals are needed, one refusal is enough, also after an approval.
	f, cluster = approving(t, func(c *hub.Config) { c.Approvals = 2 })
	sensitive.Cluster = cluster
	half := create()
	if code, b := f.call("carol-token", "POST", "/api/watches/"+half+"/approve", nil); code != 200 {
		t.Fatalf("the first of two approvals: %d %s", code, b)
	}
	if code, b := f.call("root-token", "POST", "/api/watches/"+half+"/deny", nil); code != 200 {
		t.Fatalf("a refusal after one of two approvals: %d %s", code, b)
	}
	if _, b := f.call("alice-token", "GET", "/api/watches", nil); !strings.Contains(string(b), `"deniedBy":"root"`) {
		t.Fatalf("the watch that was refused after an approval does not say so: %s", b)
	}
}

// A watch shows what it has recorded so far: the captures it made, by
// their numbers. A row that only counted down said neither that the watch
// had fired nor where what it recorded was.
func TestAWatchListsTheCapturesItMade(t *testing.T) {
	f, cluster := approving(t, nil)
	code, b := f.call("alice-token", "POST", "/api/watches", map[string]any{"cluster": cluster, "namespace": "payments", "workload": "Deployment/api", "recordings": []api.Recording{{Kind: api.KindPodState}}, "count": 3})
	var watch struct{ ID string }
	if json.Unmarshal(b, &watch) != nil || code != 201 {
		t.Fatalf("the watch: %d %s", code, b)
	}
	listed := func() string {
		_, b := f.call("alice-token", "GET", "/api/watches", nil)
		return string(b)
	}
	if strings.Contains(listed(), `"captures"`) {
		t.Fatalf("a watch that has recorded nothing lists captures: %s", listed())
	}
	code, b = f.call("alice-token", "POST", "/api/watches/"+watch.ID+"/record", nil)
	var made struct {
		ID     string
		Number int
	}
	if json.Unmarshal(b, &made) != nil || code > 299 || made.ID == "" {
		t.Fatalf("recording now: %d %s", code, b)
	}
	if want := fmt.Sprintf(`"captures":[{"id":%q,"number":%d}]`, made.ID, made.Number); !strings.Contains(listed(), want) {
		t.Fatalf("the watch does not list the capture it made: %s, want %s", listed(), want)
	}
}

// An agent that speaks MCP is told what it speaks to: the version that the
// hub runs, as the console and the clusters page say it.
func TestMCPSaysWhichVersionTheHubRuns(t *testing.T) {
	f, _ := approving(t, func(c *hub.Config) { c.Version = "1a2b3c4" })
	code, b := f.call("alice-token", "POST", "/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	if code != 200 || !strings.Contains(string(b), `"version":"1a2b3c4"`) {
		t.Fatalf("initialize: %d %s", code, b)
	}
}

// What an agent gets wrong it is told in a way it can act on: an argument
// that is missing is named, and what is not found says that it may also
// not be the agent's to see.
func TestMCPNamesWhatACallLacks(t *testing.T) {
	f, _ := approving(t, nil)
	tool := func(name string, arguments map[string]any) string {
		t.Helper()
		code, b := f.call("alice-token", "POST", "/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": arguments}})
		var said struct {
			Result struct {
				Content []struct{ Text string }
				IsError bool
			}
		}
		if json.Unmarshal(b, &said) != nil || code != 200 || len(said.Result.Content) != 1 || !said.Result.IsError {
			t.Fatalf("%s: %d %s", name, code, b)
		}
		return said.Result.Content[0].Text
	}
	if said := tool("get_capture", nil); !strings.Contains(said, `"id"`) || !strings.Contains(said, "required") {
		t.Errorf("get_capture without an id says: %s", said)
	}
	if said := tool("list_workloads", map[string]any{"cluster": "", "namespace": "payments"}); !strings.Contains(said, `"cluster"`) {
		t.Errorf("list_workloads with an empty cluster says: %s", said)
	}
	if said := tool("get_capture", map[string]any{"id": "00000000-0000-4000-8000-000000000000"}); !strings.Contains(said, "not found") || !strings.Contains(said, "may not see") {
		t.Errorf("a capture that is not there says: %s", said)
	}
	if said := tool("no_such_tool", nil); !strings.Contains(said, "list_captures") {
		t.Errorf("an unknown tool does not name the tools: %s", said)
	}
}

// A request that is not understood is told what is wrong with it: the
// field that has the wrong kind of value, the field that is none, the
// cluster that is not there, and which of the names is no name. "Invalid
// JSON" and "no agent is connected" sent a caller looking in the wrong place.
func TestARequestIsToldWhatIsWrongWithIt(t *testing.T) {
	f, cluster := approving(t, nil)
	post := func(path, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("POST", f.url+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer alice-token")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		var said struct{ Error string }
		json.Unmarshal(b, &said)
		return res.StatusCode, said.Error
	}
	where := `"cluster":"` + cluster + `","namespace":"payments","workload":"Deployment/api"`
	for _, c := range []struct {
		path, body string
		code       int
		says       []string
	}{
		{"/api/captures", `{` + where + `,"kind":"logs","durationSeconds":"ten"}`, 400, []string{"durationSeconds", "number"}},
		{"/api/captures", `{` + where + `,"recordings":"logs"}`, 400, []string{"recordings", "list"}},
		{"/api/captures", `{` + where + `,"kind":"logs","durationSecond":60}`, 400, []string{`"durationSecond"`}},
		{"/api/watches", `{` + where + `,"kind":"logs","when":{"kind":"crash"},"times":3}`, 400, []string{`"times"`}},
		{"/api/captures", `{not json`, 400, []string{"JSON"}},
		{"/api/captures", ``, 400, []string{"no body"}},
		{"/api/captures", `"logs"`, 400, []string{"object", "string"}},
		{"/api/captures", `{"cluster":"a/b","namespace":"c/d","workload":"Deployment/api","kind":"logs"}`, 400, []string{"cluster", `"a/b"`}},
		{"/api/captures", `{"cluster":"nowhere","namespace":"payments","workload":"Deployment/api","kind":"logs"}`, 404, []string{`"nowhere"`, cluster}},
		{"/api/captures", `{"cluster":"` + cluster + `","namespace":"a/b","workload":"Deployment/api","kind":"logs"}`, 400, []string{"namespace", `"a/b"`}},
		{"/api/captures", `{"namespace":"payments","workload":"Deployment/api","kind":"logs"}`, 400, []string{"cluster"}},
	} {
		code, said := post(c.path, c.body)
		for _, word := range c.says {
			if code != c.code || !strings.Contains(said, word) || strings.Contains(said, "Go struct") {
				t.Errorf("%s %s\n is answered %d %s, wanted %d with %q", c.path, c.body, code, strings.TrimSpace(said), c.code, c.says)
				break
			}
		}
	}
}

// The search of the list of captures looks through all of them, not the
// page that happens to be loaded: the hub is asked, and finds a capture by
// its number, its workload, namespace and requester, by why it was made,
// and by what was recorded, in the words the console shows it in. Every
// word has to be found; what the user may not see is not found.
func TestCapturesAreFoundAmongAllOfThem(t *testing.T) {
	f, cluster := approving(t, nil)
	ask := func(token, namespace, reason, kind string) (id string, number int64) {
		t.Helper()
		code, b := f.call(token, "POST", "/api/captures", api.CaptureRequest{Cluster: cluster, Namespace: namespace, Workload: "Deployment/api", Reason: reason, Recordings: []api.Recording{{Kind: kind}}})
		var c struct {
			ID     string
			Number int64
		}
		if json.Unmarshal(b, &c) != nil || code != 201 {
			t.Fatal(code, string(b))
		}
		return c.ID, c.Number
	}
	ledger, number := ask("alice-token", "payments", "the ledger loses connections", api.KindCoredump)
	orders, _ := ask("alice-token", "orders", "slow checkout", api.KindCoredump)
	bobs, _ := ask("bob-token", "payments", "the ledger again", api.KindCoredump)
	found := func(token, q string) []string {
		t.Helper()
		code, b := f.call(token, "GET", "/api/captures?limit=1&q="+url.QueryEscape(q), nil)
		var list []struct{ ID string }
		if json.Unmarshal(b, &list) != nil || code != 200 {
			t.Fatal(q, code, string(b))
		}
		ids := []string{}
		for _, c := range list {
			ids = append(ids, c.ID)
		}
		return ids
	}
	for q, want := range map[string]string{
		"ledger loses": ledger, "LEDGER connections": ledger, fmt.Sprintf("%04d", number): ledger, "checkout": orders, "orders core dump": orders,
		"alice payments": ledger, "pending payments loses": ledger,
	} {
		if got := found("alice-token", q); !slices.Equal(got, []string{want}) {
			t.Errorf("alice looking for %q found %v, not %s", q, got, want)
		}
	}
	for _, q := range []string{"ledger nothing-of-the-kind", "again", "bob"} {
		if got := found("alice-token", q); len(got) != 0 {
			t.Errorf("alice looking for %q found %v", q, got)
		}
	}
	// An administrator finds everyone's; the page is as long as asked for, the newest first.
	if got := found("root-token", "ledger"); !slices.Equal(got, []string{bobs}) {
		t.Errorf("the newest capture about the ledger: %v, not %s", got, bobs)
	}
	// Those in progress and those that have ended are told apart by the hub as well, among all of them: the
	// one that was withdrawn has ended, the others still wait.
	if code, b := f.call("alice-token", "POST", "/api/captures/"+orders+"/cancel", nil); code != 200 {
		t.Fatal("withdrawing a request:", code, string(b))
	}
	listed := func(query string) []string {
		t.Helper()
		code, b := f.call("alice-token", "GET", "/api/captures?"+query, nil)
		var list []struct{ ID string }
		if json.Unmarshal(b, &list) != nil || code != 200 {
			t.Fatal(query, code, string(b))
		}
		ids := []string{}
		for _, c := range list {
			ids = append(ids, c.ID)
		}
		return ids
	}
	// Other tests leave captures of alice's in the database: what counts is where these two stand.
	if got := listed("state=active"); !slices.Contains(got, ledger) || slices.Contains(got, orders) {
		t.Errorf("alice's captures in progress have the one that waits: %v, and the one that was withdrawn: %v", slices.Contains(got, ledger), slices.Contains(got, orders))
	}
	if got := listed("state=done"); !slices.Contains(got, orders) || slices.Contains(got, ledger) {
		t.Errorf("alice's captures that have ended have the one that was withdrawn: %v, and the one that waits: %v", slices.Contains(got, orders), slices.Contains(got, ledger))
	}
	if got := listed("state=done&q=ledger+loses"); slices.Contains(got, ledger) {
		t.Errorf("ended and about the ledger: %v", got)
	}
	// How many are in progress is a number of the hub's, of all that the user sees and not of a page.
	progress := func(token string) int {
		t.Helper()
		code, b := f.call(token, "GET", "/api/captures/progress", nil)
		var said struct{ Active int }
		if json.Unmarshal(b, &said) != nil || code != 200 {
			t.Fatal("the count of captures in progress:", code, string(b))
		}
		return said.Active
	}
	before, everyones := progress("alice-token"), progress("root-token")
	if before < 1 || everyones < before+1 {
		t.Errorf("in progress: %d of alice's, %d of everyone's", before, everyones)
	}
	if code, b := f.call("alice-token", "POST", "/api/captures/"+ledger+"/cancel", nil); code != 200 {
		t.Fatal(code, string(b))
	}
	if after := progress("alice-token"); after != before-1 {
		t.Errorf("after one was withdrawn %d are in progress, and %d were before", after, before)
	}
	if code, _ := f.call("alice-token", "GET", "/api/captures?state=sideways", nil); code != 400 {
		t.Errorf("a state that is none is answered %d", code)
	}
}

// What the hub answers about evidence is kept by nobody on the way: not by
// the browser's cache, which a shared computer hands to the next person,
// and not by anything between the two (Cache-Control: no-store, as OWASP's
// REST security cheat sheet asks for responses with sensitive data). The
// pages and their styles hold no evidence and may be kept.
func TestWhatTheHubAnswersAboutEvidenceIsNotKept(t *testing.T) {
	f, _ := approving(t, nil)
	header := func(path string) string {
		t.Helper()
		req, _ := http.NewRequest("GET", f.url+path, nil)
		req.Header.Set("Authorization", "Bearer alice-token")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.Header.Get("Cache-Control")
	}
	for _, path := range []string{"/api/me", "/api/captures", "/api/watches", "/api/captures/00000000-0000-4000-8000-000000000000", "/api/captures/00000000-0000-4000-8000-000000000000/artifacts/p/core.x"} {
		if got := header(path); got != "no-store" {
			t.Errorf("%s is answered with Cache-Control %q", path, got)
		}
	}
	if got := header("/assets/identity.css"); got == "no-store" || got == "" {
		t.Errorf("a style sheet is answered with Cache-Control %q", got)
	}
}
