package agent

import (
	"context"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// Every pod can be chosen: by its Deployment, StatefulSet or DaemonSet where
// one of them selects it, and by its own name otherwise. That is so for a
// pod nobody owns, and for one that a Job or an operator's resource owns,
// which was not offered at all. A pod that has ended well is not offered by
// name: a Job leaves those behind. One that has failed is.
func TestWorkloadsOfferEveryPod(t *testing.T) {
	pod := func(name, owner string, phase corev1.PodPhase, labels map[string]string) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop", Labels: labels}, Spec: corev1.PodSpec{NodeName: "node-a"}, Status: corev1.PodStatus{Phase: phase}}
		if owner != "" {
			p.OwnerReferences = []metav1.OwnerReference{{Kind: owner, Name: "owner"}}
		}
		return p
	}
	selects := func(app string) *metav1.LabelSelector {
		return &metav1.LabelSelector{MatchLabels: map[string]string{"app": app}}
	}
	a := &Agent{Kube: fake.NewClientset(
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop"}, Spec: appsv1.DeploymentSpec{Selector: selects("web")}},
		&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "queue", Namespace: "shop"}, Spec: appsv1.StatefulSetSpec{Selector: selects("queue")}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "logs", Namespace: "shop"}, Spec: appsv1.DaemonSetSpec{Selector: selects("logs")}},
		pod("web-5d6f-abc", "ReplicaSet", corev1.PodRunning, map[string]string{"app": "web"}),
		pod("queue-0", "StatefulSet", corev1.PodRunning, map[string]string{"app": "queue"}),
		pod("logs-x2x", "DaemonSet", corev1.PodRunning, map[string]string{"app": "logs"}),
		pod("bare", "", corev1.PodRunning, nil),
		pod("import-7k2", "Job", corev1.PodRunning, map[string]string{"job-name": "import"}),
		pod("import-old", "Job", corev1.PodSucceeded, map[string]string{"job-name": "import"}),
		// One that failed is what its logs are wanted of.
		pod("import-failed", "Job", corev1.PodFailed, map[string]string{"job-name": "import"}),
		pod("db-1", "Cluster", corev1.PodRunning, map[string]string{"cnpg.io/cluster": "db"}),
		// A ReplicaSet without a Deployment, as a rollout controller makes them.
		pod("canary-9f-q", "ReplicaSet", corev1.PodPending, map[string]string{"app": "canary"}),
	)}
	got, err := a.workloads(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"DaemonSet/logs", "Deployment/web", "Pod/bare", "Pod/canary-9f-q", "Pod/db-1", "Pod/import-7k2", "Pod/import-failed", "StatefulSet/queue"}
	if !slices.Equal(got, want) {
		t.Fatalf("the workloads offered:\n%v\nwanted:\n%v", got, want)
	}
}

// The pods of a workload are those that run. Asked for all of them, the
// agent names those that do not run as well, with their phase: their state
// and logs say why. One that has no node yet is this agent's to record.
func TestResolveNamesPodsThatDoNotRunWhenAsked(t *testing.T) {
	pod := func(name, node string, phase corev1.PodPhase) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop", Labels: map[string]string{"app": "web"}}, Spec: corev1.PodSpec{NodeName: node}, Status: corev1.PodStatus{Phase: phase}}
	}
	a := &Agent{Node: "node-a", Kube: fake.NewClientset(
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop"}, Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}},
		pod("web-1", "node-b", corev1.PodRunning), pod("web-2", "node-c", corev1.PodPending), pod("web-3", "", corev1.PodPending), pod("web-4", "node-b", corev1.PodFailed))}
	said := func(all bool) []string {
		t.Helper()
		pods, err := a.resolve(context.Background(), "shop", "Deployment/web", all)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range pods {
			out = append(out, p.Name+"@"+p.Node+":"+p.Phase)
		}
		return out
	}
	if got := said(false); !slices.Equal(got, []string{"web-1@node-b:"}) {
		t.Errorf("the pods of the workload: %v", got)
	}
	if got := said(true); !slices.Equal(got, []string{"web-1@node-b:", "web-2@node-c:Pending", "web-3@node-a:Pending", "web-4@node-b:Failed"}) {
		t.Errorf("all pods of the workload: %v", got)
	}
}
