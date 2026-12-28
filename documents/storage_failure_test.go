package documents

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/signbyte/document-store/kms"
	"github.com/signbyte/document-store/s3"
	"github.com/signbyte/document-store/store"
)

// ctxBlob answers as a network store does when its caller is gone.
type ctxBlob struct{ s3.Store }

func (b ctxBlob) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	return b.Store.Get(ctx, key)
}

// A read given up by its caller says nothing about the stored document: it is
// unavailable, not damaged.
func TestContentReadOfACancelledRequestIsUnavailable(t *testing.T) {
	keys, _, err := kms.NewLocal(nil)
	if err != nil {
		t.Fatalf("kms: %v", err)
	}
	svc := New(store.NewMemory(), ctxBlob{s3.NewMemory()}, keys, time.Hour)

	doc, err := svc.Ingest(context.Background(), IngestInput{Owner: "owner-1", Filename: "a.txt", Data: []byte("a")})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err = svc.Content(ctx, doc.ID, store.Caller{Sub: "owner-1"})
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Content = %v, want ErrUnavailable carrying context.Canceled", err)
	}
	if errors.Is(err, ErrIntegrity) {
		t.Fatalf("Content = %v, must not be ErrIntegrity", err)
	}
}
