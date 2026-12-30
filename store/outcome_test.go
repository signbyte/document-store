package store

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
)

// insertInto sends one write to the database at dsn and answers what it said.
func insertInto(t *testing.T, dsn string) error {
	t.Helper()

	db, err := NewPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatalf("NewPostgres: %v", err)
	}
	defer db.Close()

	_, err = db.Insert(context.Background(), InsertInput{Owner: "owner-1"})

	return err
}

// returning answers a call with one row holding result.
func returning(result string) func(*pgproto3.Backend, net.Conn) {
	return func(backend *pgproto3.Backend, _ net.Conn) {
		backend.Send(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{
			{Name: []byte("po_data"), DataTypeOID: 3802, DataTypeSize: -1},
		}})
		backend.Send(&pgproto3.DataRow{Values: [][]byte{[]byte(result)}})
		backend.Send(&pgproto3.CommandComplete{CommandTag: []byte("CALL")})
		backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if err := backend.Flush(); err != nil {
			return
		}
		for {
			if _, err := backend.Receive(); err != nil {
				return
			}
		}
	}
}

func TestWhetherAFailedCallMayHaveBeenCarriedOut(t *testing.T) {
	answering := func(severity, code string) func(*pgproto3.Backend, net.Conn) {
		return func(backend *pgproto3.Backend, _ net.Conn) {
			backend.Send(&pgproto3.ErrorResponse{Severity: severity, SeverityUnlocalized: severity, Code: code, Message: "m"})
			if severity == "ERROR" {
				backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			}
			_ = backend.Flush()
		}
	}
	cases := []struct {
		name    string
		answer  func(*pgproto3.Backend, net.Conn)
		unknown bool
	}{
		{"refused by the procedure", answering("ERROR", "P0001"), false},
		{"refused in the result", returning(`{"result":"error","code":"err:document:notFound"}`), false},
		{"a fault in the SQL", answering("ERROR", "42883"), false},
		{"the statement was cancelled", answering("ERROR", "57014"), false},
		{"an error of the connection", answering("ERROR", "08006"), true},
		{"the session was ended", answering("FATAL", "57P01"), true},
		{"the connection was lost", func(_ *pgproto3.Backend, conn net.Conn) { _ = conn.Close() }, true},
		{"a result that cannot be read", returning(`[`), true},
		{"a written row that cannot be read", returning(`{"result":"success","data":[]}`), true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := insertInto(t, fakeDatabase(t, c.answer))
			if err == nil || errors.Is(err, ErrOutcomeUnknown) != c.unknown {
				t.Fatalf("Insert = %v, outcome unknown want %v", err, c.unknown)
			}
		})
	}

	t.Run("no connection", func(t *testing.T) {
		err := insertInto(t, "postgres://u:p@127.0.0.1:1/d?connect_timeout=2")
		if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("Insert = %v, want unavailable and nothing written", err)
		}
	})
}
