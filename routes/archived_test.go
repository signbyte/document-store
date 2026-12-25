package routes

import (
	"encoding/json"
	"testing"

	"azugo.io/azugo"
	asice "github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/documents"
	"github.com/signbyte/document-store/routes/response"
)

// A PDF gets its archive timestamp appended, so the archived form is the signed
// one with more after it.
var fakeArchived = []byte(string(fakeSignedPDF) + "\nfake archived (B-LTA) bytes\n%%EOF")

// signSamplePdf uploads a PDF as owner-1 and stores its signed form, answering
// the source id and the signed head.
func signSamplePdf(t *testing.T, app *azugo.TestApp) (string, response.SignedDocument) {
	t.Helper()

	srcID := ingestDoc(t, app, "owner-1", "contract.pdf", samplePDF()).ID
	status, body := postFile(t, app, "/api/v1/documents/"+srcID+"/signed", "signed", fakeSignedPDF, nil, "owner-1", "")
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated))
	var out response.SignedDocument
	qt.Assert(t, qt.IsNil(json.Unmarshal(body, &out)))

	return srcID, out
}

// assertRefused checks a refusal's status and code.
func assertRefused(t *testing.T, status int, body []byte, wantStatus int, code string) {
	t.Helper()

	qt.Check(t, qt.Equals(status, wantStatus))
	qt.Check(t, qt.StringContains(string(body), code))
}

// A caller that names the hash it read is refused when the head has another one,
// and nothing is stored; with the current hash the timestamp goes in.
func TestStoreArchivedExpectedHash(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	_, signed := signSamplePdf(t, app)
	path := "/api/v1/documents/" + signed.SignedDocumentID + "/archived"
	stale := map[string]string{"expectedHash": "c3RhbGU="}

	status, body := postFile(t, app, path, "archived", fakeArchived, stale, "owner-1", "")
	assertRefused(t, status, body, fasthttp.StatusConflict, "err:document:headMoved")
	qt.Check(t, qt.Equals(string(readContent(t, app, "owner-1", signed.SignedDocumentID)), string(fakeSignedPDF)))
	qt.Check(t, qt.Equals(getMeta(t, app, "owner-1", signed.SignedDocumentID).PreservationClass, "none"))

	status, _ = postFile(t, app, path, "archived", fakeArchived,
		map[string]string{"expectedHash": signed.ContentHash}, "owner-1", "")
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.Equals(string(readContent(t, app, "owner-1", signed.SignedDocumentID)), string(fakeArchived)))
}

// A second signature made on the PDF as it was before a timestamp must not take
// the timestamped PDF's place, however long it is.
func TestStoreSignedExpectedHashAfterTimestamp(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	_, signed := signSamplePdf(t, app)
	id := signed.SignedDocumentID
	status, _ := postFile(t, app, "/api/v1/documents/"+id+"/archived", "archived", fakeArchived, nil, "owner-1", "")
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))

	coSigned := []byte(string(fakeSignedPDF) + "\na second signature, made before the timestamp landed, and longer\n%%EOF")
	status, body := postFile(t, app, "/api/v1/documents/"+id+"/signed", "signed", coSigned,
		map[string]string{"expectedHash": signed.ContentHash}, "owner-1", "")
	assertRefused(t, status, body, fasthttp.StatusConflict, "err:document:headMoved")
	qt.Check(t, qt.Equals(string(readContent(t, app, "owner-1", id)), string(fakeArchived)))
}

// The same signed file sent again is answered as stored, also with the hash of the
// document as it was before the signature: the caller never learned that it went in.
// Nothing is stored twice, and what was added after it stays.
func TestStoreSignedAgainIsAnsweredAsStored(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	srcID, first := signSamplePdf(t, app)
	id := first.SignedDocumentID
	coSigned := []byte(string(fakeSignedPDF) + "\na second signature\n%%EOF")
	timestamped := []byte(string(coSigned) + "\nan archive timestamp\n%%EOF")
	path := "/api/v1/documents/" + id + "/signed"
	before := map[string]string{"expectedHash": first.ContentHash}

	send := func(path string, data []byte, fields map[string]string, want []byte) {
		t.Helper()
		status, body := postFile(t, app, path, "signed", data, fields, "owner-1", "")
		qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated), qt.Commentf("%s", body))
		var out response.SignedDocument
		qt.Assert(t, qt.IsNil(json.Unmarshal(body, &out)))
		qt.Check(t, qt.Equals(out.SignedDocumentID, id))
		qt.Check(t, qt.Equals(out.ContentHash, documents.CanonicalHash(want)))
		qt.Check(t, qt.Equals(string(readContent(t, app, "owner-1", id)), string(want)))
	}

	// The first signature, sent again to the source it was made on.
	source := getMeta(t, app, "owner-1", srcID)
	send("/api/v1/documents/"+srcID+"/signed", fakeSignedPDF, map[string]string{"expectedHash": source.ContentHash}, fakeSignedPDF)

	send(path, coSigned, before, coSigned)
	send(path, coSigned, before, coSigned)

	status, _ := postFile(t, app, "/api/v1/documents/"+id+"/archived", "archived", timestamped, nil, "owner-1", "")
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))
	send(path, coSigned, before, timestamped)
}

// Two first signatures made on the same source: the one that lands second was not
// made on the signed head, so it does not replace it.
func TestStoreSignedExpectedHashLostFirstSign(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	srcID, signed := signSamplePdf(t, app)
	source := getMeta(t, app, "owner-1", srcID)

	status, body := postFile(t, app, "/api/v1/documents/"+srcID+"/signed", "signed", fakeArchived,
		map[string]string{"expectedHash": source.ContentHash}, "owner-1", "")
	assertRefused(t, status, body, fasthttp.StatusConflict, "err:document:headMoved")
	qt.Check(t, qt.Equals(string(readContent(t, app, "owner-1", signed.SignedDocumentID)), string(fakeSignedPDF)))
}

func TestCompleteExpectedHash(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	docs := sampleDocs()
	id := assembleContainer(t, app, "owner-1", docs, "FIRST")
	before := getMeta(t, app, "owner-1", id).ContentHash
	path := "/api/v1/documents/" + id + "/complete"
	second := filelessSignature(t, "SECOND", docs)

	status, body := postFile(t, app, path, "container", second,
		map[string]string{"expectedHash": "c3RhbGU="}, "owner-1", "")
	assertRefused(t, status, body, fasthttp.StatusConflict, "err:document:headMoved")
	qt.Check(t, qt.Equals(getMeta(t, app, "owner-1", id).ContentHash, before))

	status, _ = postFile(t, app, path, "container", second,
		map[string]string{"expectedHash": before}, "owner-1", "")
	qt.Check(t, qt.Equals(status, fasthttp.StatusCreated))
}

// A file that is not the same document is refused and the stored one stays.
func TestStoreArchivedRefusesAnotherDocument(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	docs := sampleDocs()
	container := assembleContainer(t, app, "owner-1", docs, "FIRST")
	unsigned, err := asice.BuildUnsigned(docs)
	qt.Assert(t, qt.IsNil(err))
	_, signed := signSamplePdf(t, app)

	for _, tt := range []struct {
		id   string
		data []byte
	}{
		{container, unsigned},
		{container, []byte("an error page")},
		{signed.SignedDocumentID, []byte("%PDF-1.7\n%%EOF")},
		{signed.SignedDocumentID, unsigned},
	} {
		before := readContent(t, app, "owner-1", tt.id)
		status, body := postFile(t, app, "/api/v1/documents/"+tt.id+"/archived", "archived", tt.data, nil, "owner-1", "")
		assertRefused(t, status, body, fasthttp.StatusUnprocessableEntity, "err:document:notTheSameDocument")
		qt.Check(t, qt.DeepEquals(readContent(t, app, "owner-1", tt.id), before))
		qt.Check(t, qt.Equals(getMeta(t, app, "owner-1", tt.id).PreservationClass, "none"))
	}
}

// storeArchived refreshes a signed head IN PLACE: same document id, new bytes,
// no extra row — the chain still lists as one row, now the archived form.
func TestStoreArchivedReplacesSignedPdfInPlace(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	srcID := ingestDoc(t, app, "owner-1", "contract.pdf", samplePDF()).ID

	// Sign it (stores the kind "pdf" head).
	body, ct := buildMultipart(t, map[string]string{"mime": "application/pdf"},
		[]fileEntry{{"signed", "contract.pdf", fakeSignedPDF}})
	resp, err := tc.Post("/api/v1/documents/"+srcID+"/signed", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var signed response.SignedDocument
	decode(t, resp, &signed)
	fasthttp.ReleaseResponse(resp)

	// Archive-timestamp it: the head is replaced in place.
	body, ct = buildMultipart(t, nil, []fileEntry{{"archived", "contract.pdf", fakeArchived}})
	resp, err = tc.Post("/api/v1/documents/"+signed.SignedDocumentID+"/archived", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
	var out response.Archived
	decode(t, resp, &out)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(out.ID, signed.SignedDocumentID)) // same id — replaced, not re-created
	qt.Check(t, qt.Equals(out.Size, int64(len(fakeArchived))))

	// The bytes are the archived form now.
	resp, err = tc.Get("/api/v1/documents/"+out.ID+"/content",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	got := bodyOf(t, resp)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(string(got), string(fakeArchived)))

	// The archive is now a DURABLE fact: the head is upgraded to long-term
	// preservation (B-LTA), so the projection carries it after a reload — the
	// activity trail can show "archived" without relying on session state.
	resp, err = tc.Get("/api/v1/documents/"+out.ID,
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	var meta response.Document
	decode(t, resp, &meta)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(meta.PreservationClass, "preservation"))
}

// A plain source has nothing to archive — 422, never a silent replace.
func TestStoreArchivedRejectsSource(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	srcID := ingestDoc(t, app, "owner-1", "notes.txt", []byte("plain source")).ID

	body, ct := buildMultipart(t, nil, []fileEntry{{"archived", "notes.txt", fakeArchived}})
	resp, err := tc.Post("/api/v1/documents/"+srcID+"/archived", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusUnprocessableEntity))
	fasthttp.ReleaseResponse(resp)
}

// A caller off the chain ACL cannot archive (indistinguishable from absent).
func TestStoreArchivedACLScoped(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	srcID := ingestDoc(t, app, "owner-1", "contract.pdf", samplePDF()).ID
	body, ct := buildMultipart(t, map[string]string{"mime": "application/pdf"},
		[]fileEntry{{"signed", "contract.pdf", fakeSignedPDF}})
	resp, err := tc.Post("/api/v1/documents/"+srcID+"/signed", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	var signed response.SignedDocument
	decode(t, resp, &signed)
	fasthttp.ReleaseResponse(resp)

	body, ct = buildMultipart(t, nil, []fileEntry{{"archived", "contract.pdf", fakeArchived}})
	resp, err = tc.Post("/api/v1/documents/"+signed.SignedDocumentID+"/archived", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "mallory"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusNotFound))
	fasthttp.ReleaseResponse(resp)
}

// The archive act belongs to every party on the chain's access list, not only the
// uploader: a co-signer who archives the shared container gets the same answer as
// the owner, and the upgrade is recorded on the row for both to read. The swap and
// the recorded fact are one write — a co-signer's click must never replace the
// bytes and then report a failure.
func TestStoreArchivedByCoSignerRecordsPreservation(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	srcID := ingestDoc(t, app, "owner-1", "contract.pdf", samplePDF()).ID
	body, ct := buildMultipart(t, map[string]string{"mime": "application/pdf"},
		[]fileEntry{{"signed", "contract.pdf", fakeSignedPDF}})
	resp, err := tc.Post("/api/v1/documents/"+srcID+"/signed", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var signed response.SignedDocument
	decode(t, resp, &signed)
	fasthttp.ReleaseResponse(resp)

	// The workflow service grants the co-signer's serial on the chain at send.
	gr, err := tc.Post("/api/v1/documents/"+srcID+"/acl", []byte(`{"serial":"`+invitedSerial+`"}`),
		tc.WithHeader("Content-Type", "application/json"),
		tc.WithHeader("X-Test-Scopes", scopeGrant),
		tc.WithHeader("X-Test-Sub", "svc:envelope"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(gr.StatusCode(), fasthttp.StatusNoContent))
	fasthttp.ReleaseResponse(gr)

	// The co-signer (a different sub, on the list by serial) archives the head.
	body, ct = buildMultipart(t, nil, []fileEntry{{"archived", "contract.pdf", fakeArchived}})
	resp, err = tc.Post("/api/v1/documents/"+signed.SignedDocumentID+"/archived", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "cosigner-x"),
		tc.WithHeader("X-Test-Serial", invitedSerial))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
	var out response.Archived
	decode(t, resp, &out)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(out.ID, signed.SignedDocumentID))
	qt.Check(t, qt.Equals(out.Size, int64(len(fakeArchived))))

	// The fact is on the row: the owner reads it …
	resp, err = tc.Get("/api/v1/documents/"+out.ID,
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	var asOwner response.Document
	decode(t, resp, &asOwner)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(asOwner.PreservationClass, "preservation"))

	// … and so does the co-signer who applied it.
	resp, err = tc.Get("/api/v1/documents/"+out.ID,
		tc.WithHeader("X-Test-Scopes", scopeRead),
		tc.WithHeader("X-Test-Sub", "cosigner-x"),
		tc.WithHeader("X-Test-Serial", invitedSerial))
	qt.Assert(t, qt.IsNil(err))
	var asCoSigner response.Document
	decode(t, resp, &asCoSigner)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(asCoSigner.PreservationClass, "preservation"))
}
