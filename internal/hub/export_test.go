package hub

import (
	"context"
	"os"
	"testing"
)

// OpenTestStore opens the configured PostgreSQL database for one test.
func OpenTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("ASSERVAT_TEST_DSN")
	if dsn == "" {
		t.Skip("ASSERVAT_TEST_DSN is not set")
	}
	store, err := OpenStore(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store
}

// ForgetApprovals leaves the cluster's captures as a hub from before the
// list of approvals left them: with an approver, and no list.
func (s *Store) ForgetApprovals(ctx context.Context, cluster string) error {
	_, err := s.db.Exec(ctx, `UPDATE captures SET approvals = '{}' WHERE cluster = $1`, cluster)
	return err
}
