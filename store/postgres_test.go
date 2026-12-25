package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
)

// The refusal of a hold carries the holder and the instant the database answers
// in data, and its message names neither. Without them the refusal is the bare
// sentinel's kind with nothing filled in.
func TestRefusalOfAHoldCarriesItsHolder(t *testing.T) {
	err := refusal("document.hold_for_signing", envelope{
		Result: "error",
		Code:   "document:in_another_signing",
		Data:   json.RawMessage(`{"holder":"holder-7Q2","held_at":"2030-01-02T03:04:05.123456+00:00"}`),
	})
	qt.Check(t, qt.ErrorIs(err, ErrInAnotherSigning))
	qt.Check(t, qt.Equals(err.Error(), ErrInAnotherSigning.Error()))
	var held *HeldError
	qt.Assert(t, qt.IsTrue(errors.As(err, &held)))
	qt.Check(t, qt.Equals(held.Holder, "holder-7Q2"))
	qt.Check(t, qt.IsTrue(held.HeldAt.Equal(time.Date(2030, 1, 2, 3, 4, 5, 123456000, time.UTC))))

	err = refusal("document.hold_for_signing", envelope{
		Result: "error",
		Code:   "document:in_another_signing",
		Data:   json.RawMessage(`{"holder":null,"held_at":null}`),
	})
	held = nil
	qt.Assert(t, qt.IsTrue(errors.As(err, &held)))
	qt.Check(t, qt.Equals(held.Holder, ""))
	qt.Check(t, qt.IsTrue(held.HeldAt.IsZero()))

	err = refusal("document.get", envelope{Result: "error", Code: "document:not_found"})
	qt.Check(t, qt.ErrorIs(err, ErrNotFound))
}
