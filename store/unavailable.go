package store

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// unreachable tells whether a failed call means that the database did not answer:
// there is no connection, it was lost, the server is going away or has no
// connection to spare, or the wait ran out. A refusal by a procedure, a fault in
// the SQL and a call its own caller gave up are none of these.
func unreachable(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}

	// No connection was made, whatever the reason the server or the network gave.
	var connect *pgconn.ConnectError
	if errors.As(err, &connect) {
		return true
	}

	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		// Classes 08 (connection) and 57P (shutting down, starting up), and
		// 53300 (too many connections).
		return strings.HasPrefix(pgErr.Code, "08") || strings.HasPrefix(pgErr.Code, "57P") || pgErr.Code == "53300"
	}

	var network net.Error

	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, pgconn.ErrConnClosed)
}
