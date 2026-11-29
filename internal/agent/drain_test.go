package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"asservat.local/asservat/internal/api"
)

// An agent that is told to stop, as every upgrade tells each of them, does
// not take the captures on its node with it: it ends their time frames, as
// a user's stop does, waits until they have sent what they recorded, and
// starts nothing new meanwhile. Before, its recordings ended with it and
// their captures failed without a file.
func TestAnAgentThatIsToldToStopLetsItsCapturesFinish(t *testing.T) {
	a := &Agent{running: map[string]task{}}
	frame, stop := context.WithCancel(t.Context())
	a.running["c1/pod-1"] = task{cancel: func() { t.Error("a capture was abandoned") }, stop: stop}

	drained := make(chan struct{})
	go func() { a.Drain(10 * time.Second); close(drained) }()
	select {
	case <-frame.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the running capture's time frame was not ended")
	}
	select {
	case <-drained:
		t.Fatal("the agent did not wait for the capture to send what it has")
	case <-time.After(200 * time.Millisecond):
	}
	// What it ends says so: nobody asked for this stop.
	if !a.going() {
		t.Fatal("an agent that was told to stop does not know that it is going")
	}
	// Nothing new begins on an agent that is going.
	a.start(t.Context(), "c2", api.TaskAssignment{Pod: "pod-2"})
	a.mu.Lock()
	_, begun := a.running["c2/pod-2"]
	a.mu.Unlock()
	if begun {
		t.Fatal("an agent that is going began a capture")
	}
	// The capture has sent its files and reported.
	a.ended("c1/pod-1")
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent went on waiting after its capture had ended")
	}

	// It does not wait for ever for one that does not end, and not at all with nothing running.
	a = &Agent{running: map[string]task{"c3/pod-3": {cancel: func() {}, stop: func() {}}}}
	began := time.Now()
	a.Drain(300 * time.Millisecond)
	if waited := time.Since(began); waited < 250*time.Millisecond || waited > 3*time.Second {
		t.Fatalf("with a capture that does not end the agent waited %s", waited)
	}
	a = &Agent{running: map[string]task{}}
	began = time.Now()
	a.Drain(10 * time.Second)
	if time.Since(began) > time.Second {
		t.Fatal("an idle agent waited before it went")
	}
}

// An agent that cannot get to the hub says which of three things it is, and
// what to do about the two that are the operator's to mend: a join token
// the hub does not know, a hub that cannot be reached, and a stream that
// was open and ended. It said "hub stream ended" for all of them.
func TestAnAgentSaysWhyItIsNotConnected(t *testing.T) {
	for _, c := range []struct {
		err       error
		connected bool
		want      string
	}{
		{refused{errors.New(`GET /agent/stream?node=n: 401 Unauthorized {"error":"unknown cluster token"}`)}, false, "join token"},
		{errors.New(`Get "http://10.0.0.9:30080/agent/stream": dial tcp 10.0.0.9:30080: i/o timeout`), false, "cannot be reached"},
		{errors.New("unexpected EOF"), true, "ended"},
		{refused{errors.New("GET /agent/stream?node=n: 404 Not Found <html>")}, false, "does not take this agent"},
		{errors.New(`Get "https://hub.example/agent/stream": tls: failed to verify certificate: x509: certificate signed by unknown authority`), false, "agent.caCert"},
	} {
		said := whyNotConnected(c.err, c.connected, false, "http://hub.example")
		if !strings.Contains(said, c.want) {
			t.Errorf("for %q (connected: %v) the agent says %q, without %q", c.err, c.connected, said, c.want)
		}
	}
	// The token's line says where the token has to be known, and the address's line names the address.
	if said := whyNotConnected(errors.New("x: 401 Unauthorized"), false, false, "http://hub.example"); !strings.Contains(said, "hub.clusters") {
		t.Errorf("a refused token is said as %q", said)
	}
	if said := whyNotConnected(errors.New("dial tcp: i/o timeout"), false, false, "http://hub.example"); !strings.Contains(said, "http://hub.example") {
		t.Errorf("an unreachable hub is said as %q", said)
	}
	// A hub that this agent reached before is not said to be at a wrong address: it restarts with every upgrade.
	if said := whyNotConnected(errors.New("dial tcp: connection refused"), false, true, "http://hub.example"); strings.Contains(said, "agent.hubURL") || !strings.Contains(said, "restarting") {
		t.Errorf("a hub that was reached before and is away is said as %q", said)
	}
}

// A capture that was deleted or cancelled while it ran wants no result: the
// hub's "not found" for the last report is what is expected then, and no
// warning in the log of every node it ran on. Other refusals stay warnings.
func TestAReportForACaptureThatIsGoneIsNoWarning(t *testing.T) {
	for err, want := range map[error]bool{
		refused{errors.New(`POST /agent/captures/x/status: 404 Not Found {"error":"not found"}`)}:            true,
		refused{errors.New(`POST /agent/captures/x/status: 409 Conflict {"error":"the capture has ended"}`)}: true,
		refused{errors.New(`POST /agent/captures/x/status: 500 Internal Server Error`)}:                      false,
		errors.New("dial tcp: connection refused"):                                                           false,
	} {
		if gone(err) != want {
			t.Errorf("gone(%q) = %v, want %v", err, !want, want)
		}
	}
}
