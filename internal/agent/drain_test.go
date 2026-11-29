package agent

import (
	"context"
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
