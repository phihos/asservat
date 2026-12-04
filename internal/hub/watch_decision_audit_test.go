package hub

import (
	"testing"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestWatchDecisionCanRetryAfterAuditFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		needed int
		deny   bool
	}{{"partial approval", 2, false}, {"final approval", 1, false}, {"denial", 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store := storeAcceptingOnlyAudit(t, "capture.request")
			h := Hub{Config: Config{Store: store, Approvals: tc.needed}, agents: newAgents()}
			w := api.Watch{ID: uuid.NewString(), Requester: "requester", Sensitive: true, Remaining: 1, When: api.Condition{Kind: api.OnCrash}, CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString(), Namespace: "test", Workload: "Deployment/example", Kind: api.KindCoredump}}
			if err := store.CreateWatch(ctx, &w, nil); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteWatch(ctx, w.ID)
			node := h.agents.connect(w.Cluster, "node", "")
			actor := User{Name: uuid.NewString(), Admin: true}
			decide := func() error {
				if tc.deny {
					return h.DenyWatch(ctx, actor, w.ID, "fixture reason")
				}
				_, err := h.ApproveWatch(ctx, actor, w.ID)
				return err
			}
			if err := decide(); err == nil {
				t.Fatal("expected audit failure")
			}
			before, _, err := store.Watch(ctx, w.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(before.Approvals) != 0 || before.Approver != "" || before.DeniedBy != "" || len(node) != 0 {
				t.Errorf("failed audit left approvals %v, approver %q, denier %q and %d agent updates", before.Approvals, before.Approver, before.DeniedBy, len(node))
			}
			if _, err := store.db.Exec(ctx, "DROP TABLE pg_temp.audit"); err != nil {
				t.Fatal(err)
			}
			if err := decide(); err != nil {
				t.Fatal("retry:", err)
			}
			after, _, err := store.Watch(ctx, w.ID)
			if err != nil {
				t.Fatal(err)
			}
			action := "watch.approve"
			if tc.deny {
				action = "watch.deny"
				if after.DeniedBy != actor.Name || after.DeniedReason != "fixture reason" {
					t.Fatal(after)
				}
			} else if len(after.Approvals) != 1 || after.Approvals[0] != actor.Name || (after.Approver == actor.Name) != (tc.needed == 1) {
				t.Fatal(after)
			}
			if len(node) != 1 {
				t.Fatalf("got %d agent updates after retry, want one", len(node))
			}
			update := <-node
			armed := !tc.deny && tc.needed == 1
			if update.Type != "watches" || (armed && (len(update.Watches) != 1 || update.Watches[0].ID != w.ID)) || (!armed && len(update.Watches) != 0) {
				t.Fatalf("unexpected watch update after retry: %+v", update)
			}
			audit, err := store.AuditLog(ctx, nil, 0, 2, "", actor.Name)
			if err != nil || len(audit) != 1 || audit[0].Action != action {
				t.Fatal(audit, err)
			}
		})
	}
}
