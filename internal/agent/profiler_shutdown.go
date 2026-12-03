package agent

// profilerShutdown serializes profiler runs without delaying the end of a
// capture. Its methods are called under sampler.running.
type profilerShutdown struct {
	closed chan struct{}
}

func (s *profilerShutdown) wait() {
	if s.closed != nil {
		<-s.closed
		s.closed = nil
	}
}

func (s *profilerShutdown) stop(cancel, closeProfiler, reclaim func()) {
	cancel()
	closed := make(chan struct{})
	s.closed = closed
	go func() {
		// Close joins the trace reader and drains the process manager's queue.
		// No fixed grace period is needed, and reclamation is not a barrier.
		closeProfiler()
		close(closed)
		reclaim()
	}()
}
