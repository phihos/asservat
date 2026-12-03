package hub

import (
	"slices"
	"testing"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestAgentWatchesRequireANodeTriggerOrBuffer(t *testing.T) {
	store := OpenTestStore(t)
	ctx := t.Context()
	cluster := uuid.NewString()
	want := map[string]bool{}
	for _, tc := range []struct {
		condition string
		recording api.Recording
		onNode    bool
	}{
		{api.OnTime, api.Recording{Kind: api.KindPodState}, false},
		{api.OnAlert, api.Recording{Kind: api.KindLogs}, false},
		{api.OnTime, api.Recording{Kind: api.KindPcap}, true},
		{api.OnAlert, api.Recording{Kind: api.KindCPU}, true},
		{api.OnTime, api.Recording{Kind: api.KindStrace, Params: map[string]string{"before": "true"}}, true},
		{api.OnAlert, api.Recording{Kind: api.KindMemory, Params: map[string]string{"before": "true"}}, true},
		{api.OnAlert, api.Recording{Kind: api.KindPcap, Params: map[string]string{"before": "false"}}, false},
		{api.OnCrash, api.Recording{Kind: api.KindPodState}, true},
		{"", api.Recording{Kind: api.KindLogs}, true},
	} {
		w := api.Watch{ID: uuid.NewString(), Requester: "fixture", Remaining: 1, When: api.Condition{Kind: tc.condition},
			CaptureRequest: api.CaptureRequest{Cluster: cluster, Kind: tc.recording.Kind, Params: tc.recording.Params}}
		if err := store.CreateWatch(ctx, &w, nil); err != nil {
			t.Fatal(err)
		}
		defer store.DeleteWatch(ctx, w.ID)
		want[w.ID] = tc.onNode
	}
	list, err := store.ActiveWatches(ctx, cluster)
	if err != nil {
		t.Fatal(err)
	}
	for id, expected := range want {
		if got := slices.ContainsFunc(list, func(w api.Watch) bool { return w.ID == id }); got != expected {
			t.Errorf("watch %s sent to agent = %v, want %v", id, got, expected)
		}
	}
}
