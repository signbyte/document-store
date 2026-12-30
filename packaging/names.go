package packaging

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// ErrTurningName is returned for a container in which a name holds a character
// that turns the direction of writing, and so can show a false ending.
var ErrTurningName = errors.New("the container holds a name with a bidirectional-override character, which can show a false ending")

// turnsDirection tells the characters that turn the direction of writing. They
// are the set that go-docgate (filename.go) refuses in an uploaded file's own
// name; the two sets belong together.
func turnsDirection(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// refuseTurning refuses a name with such a character. The error says which
// character, and not in which name: a name may hold a person's name and number.
func refuseTurning(names []string) error {
	for _, n := range names {
		if i := strings.IndexFunc(n, turnsDirection); i >= 0 {
			r, _ := utf8.DecodeRuneInString(n[i:])

			return fmt.Errorf("%w: U+%04X", ErrTurningName, r)
		}
	}

	return nil
}

// CheckNewNames refuses a new form of a container that brings in a name with a
// character that turns the direction of writing. A name the stored container
// already has stays. Bytes that are not a readable ZIP pass: the comparison of
// the two reports that.
func CheckNewNames(current, next []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(next), int64(len(next)))
	if err != nil {
		return nil
	}

	var held []string
	if old, err := zip.NewReader(bytes.NewReader(current), int64(len(current))); err == nil {
		held = entryNames(old)
	}

	return refuseTurning(slices.DeleteFunc(entryNames(zr), func(n string) bool { return slices.Contains(held, n) }))
}
