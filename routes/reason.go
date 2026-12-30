package routes

import (
	"errors"
	"strings"

	"github.com/gmb-lib/go-asice"
	"github.com/gmb-lib/go-docgate"

	"github.com/signbyte/document-store/packaging"
)

// containerFaults are the faults of an uploaded or new file, the narrower before
// the wider. Each says what is wrong in words of its own.
var containerFaults = []error{
	packaging.ErrChangedAfterSigning,
	packaging.ErrMixedSignatures,
	packaging.ErrDuplicateNames,
	packaging.ErrUnreadableSignatures,
	asice.ErrSHA1Digest,
	asice.ErrDuplicateEntry,
	asice.ErrBadDocumentName,
	asice.ErrAmbiguousArchive,
	// The two counts before the bound they are also reported as.
	asice.ErrTooManyEntries,
	asice.ErrTooManySignatures,
	asice.ErrTooLarge,
	asice.ErrFileCountMismatch,
	asice.ErrFilenameMismatch,
	asice.ErrDigestMismatch,
	asice.ErrSignatureTargetMismatch,
	asice.ErrMalformedXAdES,
	asice.ErrUnsupportedDigest,
	asice.ErrNoSignatures,
	asice.ErrNoDocuments,
	asice.ErrInvalidContainer,
	docgate.ErrTooLarge,
	docgate.ErrUnsupportedType,
	docgate.ErrNoSignature,
	docgate.ErrMalformed,
}

// causeKept are the faults after which the library writes a fixed phrase, a
// count or a quoted name, and nothing else: what follows them is kept where it
// quotes nothing. Others list names as they are, or carry text from the file.
var causeKept = map[error]bool{
	asice.ErrAmbiguousArchive:  true,
	asice.ErrTooLarge:          true,
	asice.ErrTooManyEntries:    true,
	asice.ErrTooManySignatures: true,
}

// withCause is the fault's sentence with the cause the library wrote after it.
// What stands in front of the fault may be a name and is dropped.
func withCause(text string, fault error) string {
	sentence := fault.Error()
	if i := strings.LastIndex(text, sentence); causeKept[fault] && i >= 0 {
		if rest := text[i:]; !strings.ContainsRune(rest, '"') {
			return rest
		}
	}

	return sentence
}

// reason says why a file was refused, for an answer, an event or a log line.
// The text of a library's error quotes names of files, which may hold a person's
// name and number, so it is not used. ok is false for an error that is not about
// a file.
func reason(err error) (text string, ok bool) {
	// Ours: it names the character and no file.
	if errors.Is(err, packaging.ErrTurningName) {
		return err.Error(), true
	}
	// The gate's own rules on a name and a size quote nothing.
	own := err.Error()
	if strings.HasPrefix(own, "docgate: ") && !strings.ContainsRune(own, '"') && !strings.Contains(own, "asice: ") {
		return own, true
	}
	for _, fault := range containerFaults {
		if errors.Is(err, fault) {
			return withCause(own, fault), true
		}
	}

	return "the file could not be read", false
}

// why is reason for a place that is reached only for a fault of a file.
func why(err error) string {
	text, _ := reason(err)

	return text
}
