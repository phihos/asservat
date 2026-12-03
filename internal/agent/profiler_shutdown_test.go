package agent

import (
	"context"
	"testing"
	"time"
)

func awaitProfilerSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// Exercise the real shutdown barrier used by sampler.run and sampler.halt,
// with a Close that cannot finish until the test releases an in-flight batch.
func TestProfilerShutdownRepeatedStartStop(t *testing.T) {
	var shutdown profilerShutdown
	shutdown.wait() // the first start has no predecessor
	for cycle := 0; cycle < 10; cycle++ {
		ctx, cancel := context.WithCancel(context.Background())
		entered, release := make(chan struct{}), make(chan struct{})
		reclaiming, reclaimed, finishReclaim := make(chan struct{}), make(chan struct{}), make(chan struct{})
		shutdown.stop(cancel, func() {
			if ctx.Err() == nil {
				t.Error("Close called before cancellation")
			}
			close(entered)
			<-release
		}, func() {
			close(reclaiming)
			<-finishReclaim
			close(reclaimed)
		})
		if ctx.Err() == nil {
			t.Fatal("stop returned without canceling the run")
		}
		awaitProfilerSignal(t, entered, "Close to start")
		select {
		case <-shutdown.closed:
			t.Fatal("shutdown completed while Close was blocked")
		default:
		}
		restarted := make(chan struct{})
		go func() {
			shutdown.wait()
			close(restarted)
		}()
		select {
		case <-restarted:
			t.Fatal("next profiler started before Close returned")
		case <-time.After(10 * time.Millisecond):
			// The next start must be blocked by Close, not by a fixed delay.
		}
		close(release)
		awaitProfilerSignal(t, reclaiming, "reclamation to start")
		awaitProfilerSignal(t, restarted, "restart while reclamation is blocked")
		close(finishReclaim)
		awaitProfilerSignal(t, reclaimed, "reclamation to finish")
	}
}
