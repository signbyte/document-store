package store

import (
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// outcomeUnknown tells whether a failed call may have been carried out all the
// same. It is certain that it was not when no connection was made, when nothing
// of the call was sent, and when the server answered the statement with an
// error, which rolls it back. Anything else (a connection lost, a wait that ran
// out or was given up, a server ending the session) may have come after the
// commit.
func outcomeUnknown(err error) bool {
	var connect *pgconn.ConnectError
	if errors.As(err, &connect) || pgconn.SafeToRetry(err) {
		return false
	}

	// FATAL and PANIC end the session and say nothing of the statement. Nor does
	// an error of the connection (class 08), with which a pooler may answer for a
	// server it lost.
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if strings.HasPrefix(pgErr.Code, "08") {
			return true
		}

		return pgErr.SeverityUnlocalized != "ERROR" && pgErr.Severity != "ERROR"
	}

	return true
}
