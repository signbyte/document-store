package documents

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/signbyte/document-store/kms"
	"github.com/signbyte/document-store/s3"
	"github.com/signbyte/document-store/store"
)

// hangingBlob is a file store that, once told to, answers nothing until the
// caller gives up.
type hangingBlob struct {
	s3.Store

	puts, deletes bool
	deleting      chan string
	removals      int
}

func (b *hangingBlob) Put(ctx context.Context, key string, data []byte) error {
	if !b.puts {
		return b.Store.Put(ctx, key, data)
	}
	<-ctx.Done()

	return ctx.Err()
}

func (b *hangingBlob) Delete(ctx context.Context, key string) error {
	b.removals++
	if !b.deletes {
		return b.Store.Delete(ctx, key)
	}
	if b.deleting != nil {
		b.deleting <- key
		b.deleting = nil
	}
	<-ctx.Done()

	return ctx.Err()
}

func overHanging(t *testing.T, blob *hangingBlob) (*Service, *observer.ObservedLogs) {
	t.Helper()
	keys, _, err := kms.NewLocal(nil)
	if err != nil {
		t.Fatalf("kms: %v", err)
	}
	core, logs := observer.New(zap.ErrorLevel)

	return New(store.NewMemory(), blob, keys, time.Millisecond).WithLogger(zap.New(core)), logs
}

func TestAStopDoesNotWaitForTheRemovalsOfASweep(t *testing.T) {
	blob := &hangingBlob{Store: s3.NewMemory()}
	svc, logs := overHanging(t, blob)
	ctx := context.Background()
	for i := range 3 {
		if _, err := svc.Ingest(ctx, IngestInput{Owner: "o", Filename: fmt.Sprintf("%d.txt", i), Data: []byte("x")}); err != nil {
			t.Fatalf("Ingest: %v", err)
		}
	}
	deleting := make(chan string, 1)
	blob.deletes, blob.deleting = true, deleting

	done := make(chan int, 1)
	go func() {
		n, err := svc.Sweep(ctx, time.Now().Add(time.Hour), 10)
		if err != nil {
			n = -1
		}
		done <- n
	}()
	<-deleting
	svc.Stop()

	select {
	case n := <-done:
		if n != 3 {
			t.Fatalf("swept %d, want 3", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the sweep is still waiting for the file store after the stop")
	}
	named := map[any]bool{}
	for _, line := range logs.All() {
		named[line.ContextMap()["object_key"]] = true
	}
	if len(named) != 3 || blob.removals != 1 {
		t.Fatalf("%d keys named after %d removals tried, want 3 and 1", len(named), blob.removals)
	}
}

func TestAWriteTheFileStoreNeverAnswersEnds(t *testing.T) {
	blob := &hangingBlob{Store: s3.NewMemory(), puts: true, deletes: true}
	svc, logs := overHanging(t, blob)
	svc.putBase = 50 * time.Millisecond

	done := make(chan error, 1)
	go func() {
		_, err := svc.Ingest(context.Background(), IngestInput{Owner: "o", Filename: "a.txt", Data: []byte("x")})
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Ingest = %v, want ErrUnavailable", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the write has no limit")
	}
	// A store that does not answer a write is not asked to remove.
	if lines := logs.All(); blob.removals != 0 || len(lines) != 1 || lines[0].ContextMap()["object_key"] == nil {
		t.Fatalf("%d removals, %d lines", blob.removals, len(lines))
	}
}

func TestTheTimeForAWriteGrowsWithTheFile(t *testing.T) {
	svc, _ := overHanging(t, &hangingBlob{Store: s3.NewMemory()})

	if small, large := svc.putLimit(1), svc.putLimit(64<<20); small < 30*time.Second || large < small+time.Minute {
		t.Fatalf("limits %v and %v", small, large)
	}
}
