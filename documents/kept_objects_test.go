package documents

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/signbyte/document-store/kms"
	"github.com/signbyte/document-store/packaging"
	"github.com/signbyte/document-store/s3"
	"github.com/signbyte/document-store/store"
)

// objects is a file store that knows what it holds. As one reached over the
// network, it does nothing for a caller that is gone.
type objects struct {
	s3.Store

	held   map[string]bool
	putErr error
}

func newObjects() *objects { return &objects{Store: s3.NewMemory(), held: map[string]bool{}} }

func (o *objects) Put(ctx context.Context, key string, data []byte) error {
	if o.putErr != nil {
		return o.putErr
	}
	o.held[key] = true

	return o.Store.Put(ctx, key, data)
}

func (o *objects) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(o.held, key)

	return o.Store.Delete(ctx, key)
}

// failingWrites is a metadata store whose writes fail with err.
type failingWrites struct {
	store.Store

	err    error
	before func()
	calls  *int
}

func (f failingWrites) fail() error {
	*f.calls++
	if f.before != nil {
		f.before()
	}

	return f.err
}

func (f failingWrites) Insert(context.Context, store.InsertInput) (string, error) {
	return "", f.fail()
}

func (f failingWrites) Bundle(context.Context, store.BundleInput) (string, []store.PurgedRef, error) {
	return "", nil, f.fail()
}

func (f failingWrites) Rebundle(context.Context, store.RebundleInput) (*store.Document, *store.PurgedRef, []store.PurgedRef, error) {
	return nil, nil, nil, f.fail()
}

func (f failingWrites) ReplaceContainerBlob(context.Context, store.ReplaceInput) (*store.Document, *store.PurgedRef, error) {
	return nil, nil, f.fail()
}

// road is one way new bytes are written over a set of stored documents.
type road struct {
	name string
	run  func(context.Context, *Service) error
}

// prepared stores what the roads work on, and answers the roads.
func prepared(t *testing.T, svc *Service) []road {
	t.Helper()
	ctx := context.Background()
	ingest := func(in IngestInput) *store.Document {
		doc, err := svc.Ingest(ctx, in)
		if err != nil {
			t.Fatalf("Ingest: %v", err)
		}

		return doc
	}
	loose := ingest(IngestInput{Owner: "owner-1", Filename: "private-name.txt", Data: []byte("first")})
	absorbed := ingest(IngestInput{Owner: "owner-1", Filename: "second.txt", Data: []byte("second")})
	bundle, err := svc.Bundle(ctx, "owner-1", "", []string{absorbed.ID}, "")
	if err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	pdf := []byte("%PDF-1.7 signed")
	signed := ingest(IngestInput{Owner: "owner-1", Kind: "pdf", Status: "signed", Filename: "c.pdf", Data: pdf})

	return []road{
		{"ingest", func(ctx context.Context, s *Service) error {
			_, err := s.Ingest(ctx, IngestInput{Owner: "owner-1", Filename: "private-name.txt", Data: []byte("new")})

			return err
		}},
		{"bundle", func(ctx context.Context, s *Service) error {
			_, err := s.Bundle(ctx, "owner-1", "", []string{loose.ID}, "")

			return err
		}},
		{"rebundle", func(ctx context.Context, s *Service) error {
			_, err := s.Rebundle(ctx, "owner-1", bundle.ID, []BundleEntry{{Name: "second.txt"}})

			return err
		}},
		{"replace", func(ctx context.Context, s *Service) error {
			_, err := s.ReplaceContainer(ctx, store.Caller{Sub: "owner-1"}, signed, signed.ContentHash,
				pdf, append(pdf, " twice"...))

			return err
		}},
	}
}

type fixture struct {
	svc   *Service
	mem   *store.Memory
	blob  *objects
	keys  kms.KMS
	roads []road
	logs  *observer.ObservedLogs
	log   *zap.Logger
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	keys, _, err := kms.NewLocal(nil)
	if err != nil {
		t.Fatalf("kms: %v", err)
	}
	core, logs := observer.New(zap.ErrorLevel)
	f := &fixture{mem: store.NewMemory(), blob: newObjects(), keys: keys, logs: logs, log: zap.New(core)}
	f.svc = New(f.mem, f.blob, keys, time.Hour)
	f.roads = prepared(t, f.svc)

	return f
}

// over is the service with a metadata store whose writes fail.
func (f *fixture) over(failing failingWrites) *Service {
	failing.Store = f.mem

	return New(failing, f.blob, f.keys, time.Hour).WithLogger(f.log)
}

func (f *fixture) keysHeld() map[string]bool {
	held := map[string]bool{}
	for k := range f.blob.held {
		held[k] = true
	}

	return held
}

// added are the keys the file store holds that it did not before.
func (f *fixture) added(t *testing.T, before map[string]bool) []string {
	t.Helper()
	for k := range before {
		if !f.blob.held[k] {
			t.Fatalf("a file stored before (%s) is gone after a failed write", k)
		}
	}
	var added []string
	for k := range f.blob.held {
		if !before[k] {
			added = append(added, k)
		}
	}

	return added
}

func TestTheNewFileAfterAFailedWrite(t *testing.T) {
	cases := []struct {
		name string
		err  error
		kept int
	}{
		{"the outcome is not known",
			fmt.Errorf("lost: %w: %w", store.ErrUnavailable, store.ErrOutcomeUnknown), 1},
		{"refused", store.ErrChainAdvanced, 0},
		{"a fault in the SQL", errors.New("function does not exist"), 0},
		{"never reached", fmt.Errorf("refused: %w", store.ErrUnavailable), 0},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			for _, road := range f.roads {
				before, calls := f.keysHeld(), 0
				f.logs.TakeAll()

				err := road.run(context.Background(), f.over(failingWrites{err: c.err, calls: &calls}))

				if !errors.Is(err, c.err) || calls != 1 {
					t.Fatalf("%s: err = %v after %d writes", road.name, err, calls)
				}
				added := f.added(t, before)
				if len(added) != c.kept {
					t.Fatalf("%s: %d new files left, want %d", road.name, len(added), c.kept)
				}
				lines := f.logs.TakeAll()
				if len(lines) != c.kept {
					t.Fatalf("%s: %d error lines, want %d", road.name, len(lines), c.kept)
				}
				for _, line := range lines {
					fields := fmt.Sprint(line.Message, line.ContextMap())
					if line.ContextMap()["object_key"] != added[0] {
						t.Fatalf("%s: the line does not name the object: %s", road.name, fields)
					}
					if strings.Contains(fields, "owner-1") || strings.Contains(fields, "private-name") {
						t.Fatalf("%s: the line names the person or the file: %s", road.name, fields)
					}
				}
			}
		})
	}
}

// A refused write leaves no file even when the caller has gone meanwhile.
func TestARefusedWriteOfACallerThatLeftLeavesNoFile(t *testing.T) {
	f := newFixture(t)
	for _, road := range f.roads {
		ctx, cancel := context.WithCancel(context.Background())
		before, calls := f.keysHeld(), 0

		_ = road.run(ctx, f.over(failingWrites{err: store.ErrChainAdvanced, before: cancel, calls: &calls}))

		if added := f.added(t, before); calls != 1 || len(added) != 0 {
			t.Fatalf("%s: %d writes, %d new files left", road.name, calls, len(added))
		}
		cancel()
	}
}

func TestAFileStoreThatCannotBeWrittenIsUnavailable(t *testing.T) {
	f := newFixture(t)
	for _, road := range f.roads {
		calls := 0
		f.blob.putErr = errors.New("connection refused")

		err := road.run(context.Background(), f.over(failingWrites{err: errors.New("not to be called"), calls: &calls}))

		if !errors.Is(err, ErrUnavailable) || calls != 0 {
			t.Fatalf("%s: err = %v after %d writes, want ErrUnavailable and none", road.name, err, calls)
		}
	}
}

// The database takes the call and the connection ends before the answer: the row
// may be there, so the file stays.
func TestTheFileStaysWhenTheDatabaseGoesBeforeItAnswers(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	called := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		backend := pgproto3.NewBackend(conn, conn)
		if _, err := backend.ReceiveStartupMessage(); err != nil {
			return
		}
		backend.Send(&pgproto3.AuthenticationOk{})
		backend.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
		backend.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
		backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if err := backend.Flush(); err != nil {
			return
		}
		msg, err := backend.Receive()
		if query, ok := msg.(*pgproto3.Query); err == nil && ok {
			called <- query.String
		}
	}()
	db, err := store.NewPostgres(context.Background(),
		"postgres://u:p@"+listener.Addr().String()+"/d?sslmode=disable&default_query_exec_mode=simple_protocol")
	if err != nil {
		t.Fatalf("NewPostgres: %v", err)
	}
	defer db.Close()
	keys, _, err := kms.NewLocal(nil)
	if err != nil {
		t.Fatalf("kms: %v", err)
	}
	blob := newObjects()

	_, err = New(db, blob, keys, time.Hour).Ingest(context.Background(),
		IngestInput{Owner: "owner-1", Filename: "a.txt", Mime: packaging.MimeType, Data: []byte("a")})

	if !errors.Is(err, store.ErrOutcomeUnknown) || len(called) != 1 {
		t.Fatalf("Ingest = %v, calls taken %d", err, len(called))
	}
	if len(blob.held) != 1 {
		t.Fatalf("%d files held, want the one the row may point at", len(blob.held))
	}
}
