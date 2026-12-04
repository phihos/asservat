package hub

import (
	"bytes"
	"io"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"

	"asservat.local/asservat/internal/api"
)

// Drop the database's reply to the count update, after the server answers.
type lostCountReply struct {
	io.Reader
	io.Writer
	waiting atomic.Bool
}

func (c *lostCountReply) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("UPDATE watches SET remaining")) {
		c.waiting.Store(true)
	}
	return c.Writer.Write(p)
}

func (c *lostCountReply) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	if n > 0 && c.waiting.Swap(false) {
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

func TestLostWatchCountReplyLeavesTriggerAvailable(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	config := store.db.Config()
	config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	config.ConnConfig.BuildFrontend = func(r io.Reader, w io.Writer) *pgproto3.Frontend {
		conn := &lostCountReply{Reader: r, Writer: w}
		return pgproto3.NewFrontend(conn, conn)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	interrupted := &Store{db: pool}
	for _, event := range []string{"agent", "scheduled"} {
		t.Run(event, func(t *testing.T) {
			w := api.Watch{ID: uuid.NewString(), Requester: "fixture", Remaining: 1, CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString()}}
			if err := store.CreateWatch(ctx, &w, nil); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteWatch(ctx, w.ID)
			key := ""
			if event == "scheduled" {
				key = "time fixture"
			}
			fire := func(s *Store) error {
				h := Hub{Config: Config{Store: s}, agents: newAgents()}
				request := w.CaptureRequest
				request.Watch = w.ID
				_, err := h.record(ctx, User{Name: w.Requester}, request, nil, "", key)
				return err
			}
			defer store.db.Exec(ctx, "DELETE FROM captures WHERE cluster=$1", w.Cluster)
			if err := fire(interrupted); err == nil {
				t.Fatal("expected the lost database reply")
			}
			if err := fire(store); err != nil {
				t.Fatalf("retry could not use the last recording slot: %v", err)
			}
		})
	}
}
