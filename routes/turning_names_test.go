package routes

import (
	"testing"

	asice "github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/audit"
)

// turningName reads as "invoiceexe.pdf" where the direction is obeyed.
func turningName(r rune) string { return "invoice" + string(r) + "fdp.exe" }

// The ends of both ranges of characters that turn the direction of writing, and
// some between.
var turningRunes = []rune{'\u202a', '\u202b', '\u202d', '\u202e', '\u2066', '\u2067', '\u2069'}

func containerHolding(t *testing.T, names ...string) []byte {
	t.Helper()
	files := make([]asice.File, len(names))
	for i, name := range names {
		files[i] = asice.File{Name: name, Data: []byte("content of a file")}
	}

	return containerOf(t, files, makeXAdES(t, "NAMED", files))
}

func TestUploadOfAContainerHoldingATurningNameIsRefused(t *testing.T) {
	for _, r := range turningRunes {
		n := newNamesApp(t)
		// Beside an ordinary file, and in a folder of the container.
		for _, data := range [][]byte{
			containerHolding(t, "letter.txt", turningName(r)),
			containerHolding(t, "folder"+string(r)+"/letter.txt"),
		} {
			resp := postUpload(t, n.client, "owner-1", "x.asice", data)
			assertRefused(t, resp.StatusCode(), bodyOf(t, resp), fasthttp.StatusUnprocessableEntity,
				"err:document:malformedUpload")
			fasthttp.ReleaseResponse(resp)
		}
		qt.Check(t, qt.Equals(n.eventsOf(audit.EventIntegrityFailure), 2), qt.Commentf("%U", r))
		qt.Check(t, qt.Equals(*n.added, 0), qt.Commentf("%U", r))
	}
}

// Characters next to the two ranges, and marks that do not turn what follows
// them, are names like any other.
func TestUploadOfAContainerHoldingOtherNamesIsStored(t *testing.T) {
	n := newNamesApp(t)
	for _, name := range []string{
		"l\u012bgums.pdf", "a\u200eb.txt", "a\u200fb.txt", "a\u061cb.txt", "a\u2029b.txt", "a\u202fb.txt",
		"a\u2065b.txt", "a\u206ab.txt", "a b'(c).txt",
	} {
		resp := postUpload(t, n.client, "owner-1", "x.asice", containerHolding(t, name))
		qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated), qt.Commentf("%q", name))
		fasthttp.ReleaseResponse(resp)
	}
}

func TestAssembleOfADocumentWithATurningNameIsRefused(t *testing.T) {
	n := newNamesApp(t)
	docs := []asice.File{{Name: turningName('\u202e'), Data: []byte("content of a file")}}

	status, body := assembleOf(t, n, docs, makeXAdES(t, "NAMED", docs))

	assertRefused(t, status, body, fasthttp.StatusUnprocessableEntity, "err:document:malformedUpload")
	qt.Check(t, qt.Equals(n.eventsOf(audit.EventIntegrityFailure), 1))
	qt.Check(t, qt.Equals(*n.added, 0))
}

// A new form of a stored document cannot bring such a name in.
func TestNewFormHoldingATurningNameIsRefused(t *testing.T) {
	n := newNamesApp(t)
	id := assembleContainer(t, n.client, "owner-1", []asice.File{signedFile}, "GOOD")
	held := contentOf(t, n.client, id, "owner-1")
	before := *n.added

	status, body := postFile(t, n.client, "/api/v1/documents/"+id+"/archived", "archived",
		containerHolding(t, "a.txt", turningName('\u202e')), nil, "owner-1", "")

	assertRefused(t, status, body, fasthttp.StatusUnprocessableEntity, "err:document:malformedUpload")
	qt.Check(t, qt.Equals(n.eventsOf(audit.EventIntegrityFailure), 1))
	qt.Check(t, qt.Equals(*n.added, before))
	qt.Check(t, qt.DeepEquals(contentOf(t, n.client, id, "owner-1"), held))
}

// A container stored before is read, listed and signed as it was.
func TestStoredContainerHoldingATurningNameStaysUsable(t *testing.T) {
	n := newNamesApp(t)
	docs := []asice.File{{Name: turningName('\u202e'), Data: []byte("content of a file")}}
	id := n.storeBehind(t, containerOf(t, docs, makeXAdES(t, "NAMED", docs)), "signed")

	status, _, _ := getAs(t, n.client, "/api/v1/documents/"+id+"/content", "owner-1")
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
	status, _, _ = getAs(t, n.client, "/api/v1/documents/"+id+"/data-objects", "owner-1")
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))

	status, body := postFile(t, n.client, "/api/v1/documents/"+id+"/add-signature", "signature",
		makeXAdES(t, "SECOND", docs), nil, "owner-1", "")
	qt.Check(t, qt.Equals(status, fasthttp.StatusCreated), qt.Commentf("%s", body))
}
