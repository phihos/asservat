package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8swatch "k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"

	"asservat.local/asservat/internal/api"
)

func TestEndedTraceIncludesLateReadExitLine(t *testing.T) {
	crash := time.Unix(100, 0)
	trace := &lines{before: 5 * time.Second}
	trace.text.add(crash.Add(1003*time.Millisecond), time.Minute, 4096, []byte("+++ exited with 3 +++\n"))
	trace.ended.Store(true)
	a := Agent{traces: map[string]*lines{"watch/pod": trace}, calls: map[string]setAside{}}
	a.saveCrashBuffers(api.Watch{ID: "watch"}, "pod", "trigger", crash)
	if got := string(a.calls["trigger"].content); got != "+++ exited with 3 +++\n" {
		t.Fatalf("exit line read after the reported second = %q", got)
	}
}

func TestCrashTraceWindowSurvivesDelayedPodUpdate(t *testing.T) {
	const window = 5 * time.Second
	crash := time.Now().Add(-2 * window).Truncate(time.Second)
	trace := &lines{name: "app.strace", before: window}
	trace.text.add(crash.Add(-window-time.Second), time.Minute, 4096, []byte("too old\n"))
	trace.text.add(crash.Add(-time.Second), time.Minute, 4096, []byte("last call\n"))
	trace.text.add(crash, time.Minute, 4096, []byte("exit\n"))
	trace.text.add(crash.Add(time.Second), time.Minute, 4096, []byte("after crash\n"))
	packets := &ring{before: window, header: []byte("header:")}
	for _, item := range []struct {
		offset time.Duration
		packet string
	}{{-window - time.Second, "old"}, {-time.Second, "last"}, {time.Second, "late"}} {
		packets.packets.add(crash.Add(item.offset), time.Minute, 4096, []byte(item.packet))
	}
	reported := make(chan string, 1)
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report api.Trigger
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Error(err)
		}
		reported <- report.ID
	}))
	defer hub.Close()
	a := Agent{Node: "node", HTTP: hub.Client(), HubURL: hub.URL, traces: map[string]*lines{"watch/pod": trace}, calls: map[string]setAside{}, rings: map[string]*ring{"watch/pod": packets}, snapshots: map[string][]byte{}}
	w := api.Watch{ID: "watch", CaptureRequest: api.CaptureRequest{Namespace: "ns", Workload: "Pod/pod", Recordings: []api.Recording{{Kind: api.KindPcap}, {Kind: api.KindStrace, Params: map[string]string{"before": "true"}}}}}
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	stream := observeTestPods(t, ctx, &a, w)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod", Namespace: "ns", UID: "fixture"}, Spec: corev1.PodSpec{NodeName: "node"}}
	stream.Add(pod)
	dead := pod.DeepCopy()
	dead.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ContainerID: "fixture", ExitCode: 3, FinishedAt: metav1.NewTime(crash)}}}}
	stream.Modify(dead)
	select {
	case id := <-reported:
		a.mu.Lock()
		got := string(a.calls[id].content)
		pcap := string(a.snapshots[id])
		a.mu.Unlock()
		if pcap != "header:last" {
			t.Fatalf("packets before the reported crash = %q", pcap)
		}
		if got != "last call\nexit\n" {
			t.Fatalf("system calls before the reported crash = %q", got)
		}
	case <-ctx.Done():
		t.Fatal("no crash reported")
	}
}

// A shared pod watch can be open before the watch under test subscribes.
type testPodInformer struct {
	cache.SharedInformer
	registered chan struct{}
}

func (i testPodInformer) AddEventHandler(handler cache.ResourceEventHandler) (cache.ResourceEventHandlerRegistration, error) {
	reg, err := i.SharedInformer.AddEventHandler(handler)
	if err == nil {
		close(i.registered)
	}
	return reg, err
}

func observeTestPods(t *testing.T, parent context.Context, a *Agent, w api.Watch) *k8swatch.RaceFreeFakeWatcher {
	t.Helper()
	ctx, stop := context.WithCancel(parent)
	stream := k8swatch.NewRaceFreeFake()
	listening := make(chan struct{})
	kube := fake.NewClientset()
	kube.PrependWatchReactor("pods", func(k8stesting.Action) (bool, k8swatch.Interface, error) {
		close(listening)
		return true, stream, nil
	})
	a.Kube = kube
	informer, release := a.podWatch(ctx)
	t.Cleanup(release)
	registered := make(chan struct{})
	a.pods.informer = testPodInformer{informer, registered}
	done := make(chan struct{})
	go func() { defer close(done); a.observe(ctx, ctx, w) }()
	t.Cleanup(func() { stop(); <-done })
	select {
	case <-listening:
	case <-ctx.Done():
		t.Fatal("pod watch did not start")
	}
	select {
	case <-registered:
	case <-ctx.Done():
		t.Fatal("pod event handler did not register")
	}
	return stream
}

func TestLeavingWatchedWorkloadReleasesPodRecordings(t *testing.T) {
	for _, event := range []string{"removed", "relabeled", "replaced"} {
		t.Run(event, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			packets, stopPackets := context.WithCancel(ctx)
			defer stopPackets()
			trace, stopTrace := context.WithCancel(ctx)
			defer stopTrace()
			cpu, stopCPU := context.WithCancel(ctx)
			defer stopCPU()
			memory, stopMemory := context.WithCancel(ctx)
			defer stopMemory()
			key := "watch/pod"
			a := Agent{Node: "node", rings: map[string]*ring{key: {stop: stopPackets}}, traces: map[string]*lines{key: {stop: stopTrace}},
				kept: map[string]*kept{key + "/cpu": {stop: stopCPU}, key + "/memory": {stop: stopMemory}}}
			w := api.Watch{ID: "watch", Selector: "app=web", CaptureRequest: api.CaptureRequest{Namespace: "ns", Workload: "Deployment/web"}}
			stream := observeTestPods(t, ctx, &a, w)
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod", Namespace: "ns", UID: "original", Labels: map[string]string{"app": "web"}}, Spec: corev1.PodSpec{NodeName: "node"}}
			stream.Add(pod)
			switch event {
			case "removed":
				stream.Delete(pod)
			case "relabeled":
				next := pod.DeepCopy()
				next.Labels["app"] = "other"
				stream.Modify(next)
			case "replaced":
				next := pod.DeepCopy()
				next.UID = "replacement"
				stream.Modify(next)
			}
			<-packets.Done()
			a.mu.Lock()
			defer a.mu.Unlock()
			if ctx.Err() != nil || trace.Err() == nil || cpu.Err() == nil || memory.Err() == nil || len(a.traces)+len(a.rings)+len(a.kept) != 0 {
				t.Fatalf("after %s: context %v, cancellation trace=%v cpu=%v memory=%v, retained %d traces, %d packet buffers, %d profiles", event, ctx.Err(), trace.Err(), cpu.Err(), memory.Err(), len(a.traces), len(a.rings), len(a.kept))
			}
		})
	}
}
