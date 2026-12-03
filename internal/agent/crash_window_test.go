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
	stream := k8swatch.NewRaceFreeFake()
	listening := make(chan struct{})
	kube := fake.NewClientset()
	kube.PrependWatchReactor("pods", func(k8stesting.Action) (bool, k8swatch.Interface, error) {
		close(listening)
		return true, stream, nil
	})
	reported := make(chan string, 1)
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report api.Trigger
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Error(err)
		}
		reported <- report.ID
	}))
	defer hub.Close()
	a := Agent{Kube: kube, Node: "node", HTTP: hub.Client(), HubURL: hub.URL, traces: map[string]*lines{"watch/pod": trace}, calls: map[string]setAside{}, rings: map[string]*ring{"watch/pod": packets}, snapshots: map[string][]byte{}}
	w := api.Watch{ID: "watch", CaptureRequest: api.CaptureRequest{Namespace: "ns", Workload: "Pod/pod", Recordings: []api.Recording{{Kind: api.KindPcap}, {Kind: api.KindStrace, Params: map[string]string{"before": "true"}}}}}
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	done := make(chan struct{})
	go func() { defer close(done); a.observe(ctx, ctx, w) }()
	defer func() { stop(); <-done }()
	select {
	case <-listening:
	case <-ctx.Done():
		t.Fatal("pod watch did not start")
	}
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
