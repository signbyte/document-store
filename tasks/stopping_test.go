package tasks

import (
	"context"
	"testing"
	"time"

	"github.com/signbyte/document-store/documents"
	"github.com/signbyte/document-store/kms"
	"github.com/signbyte/document-store/s3"
	"github.com/signbyte/document-store/store"
)

// endless is a store that always has another full batch to sweep.
type endless struct {
	store.Store

	calls *int
}

func (e endless) SweepRetention(context.Context, time.Time, int) ([]store.PurgedRef, error) {
	*e.calls++
	if *e.calls > 3 {
		return nil, nil
	}

	return []store.PurgedRef{{ID: "a", StorageRef: "k"}}, nil
}

func TestASweepTakesNoNewBatchWhileStopping(t *testing.T) {
	keys, _, err := kms.NewLocal(nil)
	if err != nil {
		t.Fatalf("kms: %v", err)
	}
	calls := 0
	svc := documents.New(endless{Store: store.NewMemory(), calls: &calls}, s3.NewMemory(), keys, time.Hour)
	svc.Stop()

	(&retentionTask{cfg: RetentionConfig{Service: svc, Batch: 1}}).runOnce(context.Background())

	if calls != 0 {
		t.Fatalf("%d batches taken while stopping", calls)
	}
}
