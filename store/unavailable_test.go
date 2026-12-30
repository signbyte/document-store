package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

// fakeDatabase answers on a local port as a database does up to the first call,
// and then does what answer says. It returns the address to connect to.
func fakeDatabase(t *testing.T, answer func(*pgproto3.Backend, net.Conn)) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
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
				if _, err := backend.Receive(); err != nil {
					return
				}
				answer(backend, conn)
			}()
		}
	}()

	return "postgres://u:p@" + listener.Addr().String() + "/d?sslmode=disable&default_query_exec_mode=simple_protocol"
}

// refusing answers every call with an error of this SQLSTATE and message.
func refusing(code, message string) func(*pgproto3.Backend, net.Conn) {
	return func(backend *pgproto3.Backend, _ net.Conn) {
		backend.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: code, Message: message})
		backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if err := backend.Flush(); err != nil {
			return
		}
		// Held open until the client goes.
		for {
			if _, err := backend.Receive(); err != nil {
				return
			}
		}
	}
}

func getFrom(ctx context.Context, t *testing.T, dsn string) error {
	t.Helper()
	db, err := NewPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatalf("NewPostgres: %v", err)
	}
	t.Cleanup(db.Close)
	_, err = db.Get(ctx, "01", Caller{Sub: "owner-1"})
	if err == nil {
		t.Fatal("Get succeeded against a fake database")
	}

	return err
}

func TestACallTheDatabaseDidNotAnswerIsUnavailable(t *testing.T) {
	lost := func(_ *pgproto3.Backend, conn net.Conn) { _ = conn.Close() }
	silent := func(backend *pgproto3.Backend, _ net.Conn) {
		for {
			if _, err := backend.Receive(); err != nil {
				return
			}
		}
	}

	cases := []struct {
		name        string
		dsn         string
		deadline    time.Duration
		unavailable bool
	}{
		{"nothing listens", "postgres://u:p@127.0.0.1:1/d", 0, true},
		{"the connection is lost", fakeDatabase(t, lost), 0, true},
		{"no answer in time", fakeDatabase(t, silent), 300 * time.Millisecond, true},
		{"connection exception", fakeDatabase(t, refusing("08006", "connection failure")), 0, true},
		{"shutting down", fakeDatabase(t, refusing("57P01", "terminating connection")), 0, true},
		{"starting up", fakeDatabase(t, refusing("57P03", "the database system is starting up")), 0, true},
		{"too many connections", fakeDatabase(t, refusing("53300", "too many connections")), 0, true},
		{"no such function", fakeDatabase(t, refusing("42883", "function does not exist")), 0, false},
		{"statement cancelled", fakeDatabase(t, refusing("57014", "canceling statement")), 0, false},
		{"disk full", fakeDatabase(t, refusing("53100", "disk full")), 0, false},
		{"not the envelope", fakeDatabase(t, refusing("P0001", "raised by hand")), 0, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			if c.deadline > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, c.deadline)
				defer cancel()
			}
			err := getFrom(ctx, t, c.dsn)
			if errors.Is(err, ErrUnavailable) != c.unavailable {
				t.Fatalf("Get = %v, unavailable want %v", err, c.unavailable)
			}
		})
	}
}

func TestARefusalByTheProcedureStaysWhatItWas(t *testing.T) {
	dsn := fakeDatabase(t, refusing("P0001", `{"result":"error","code":"document:legal_hold","message":"held"}`))

	err := getFrom(context.Background(), t, dsn)

	if !errors.Is(err, ErrLegalHold) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("Get = %v, want ErrLegalHold alone", err)
	}
}

func TestACallItsCallerGaveUpIsNotAnOutage(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := getFrom(ctx, t, "postgres://u:p@127.0.0.1:1/d")

	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("Get = %v, want the cancellation alone", err)
	}
}

// However the driver words it, a call its caller cancelled is not an outage.
func TestACancellationInsideAnotherFaultIsNotAnOutage(t *testing.T) {
	err := fmt.Errorf("%w: %w", io.ErrUnexpectedEOF, context.Canceled)

	if unreachable(err) {
		t.Fatalf("unreachable(%v) = true", err)
	}
	if !unreachable(io.ErrUnexpectedEOF) {
		t.Fatal("a cut connection is not reported as unreachable")
	}
}
