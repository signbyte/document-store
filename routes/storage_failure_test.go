package routes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"testing"

	"azugo.io/azugo"
	asice "github.com/gmb-lib/go-asice"
	"github.com/gmb-lib/go-sec-events/secevents"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	api "github.com/signbyte/document-store"
	"github.com/signbyte/document-store/audit"
	"github.com/signbyte/document-store/kms"
	"github.com/signbyte/document-store/routes/response"
	"github.com/signbyte/document-store/s3"
	"github.com/signbyte/document-store/store"
)

// brokenStore is the metadata store with a failing or falsified read.
type brokenStore struct {
	store.Store

	getErr    error
	badKeyRef bool
	spare     string // this id is still read
}

func (s brokenStore) Get(ctx context.Context, id string, caller store.Caller) (*store.Document, error) {
	if s.getErr != nil && id != s.spare {
		return nil, s.getErr
	}

	doc, err := s.Store.Get(ctx, id, caller)
	if err == nil && s.badKeyRef {
		doc.EncryptionKeyRef = "not base64!"
	}

	return doc, err
}

// brokenBlob is the byte store with a failing read, a missing object or a
// changed byte. It counts the objects left behind: writes less removals.
type brokenBlob struct {
	s3.Store

	getErr  error
	missing bool
	flip    bool
	left    *int
}

func (b brokenBlob) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if b.getErr != nil {
		return nil, false, b.getErr
	}
	if b.missing {
		return nil, false, nil
	}

	data, found, err := b.Store.Get(ctx, key)
	if b.flip && len(data) > 0 {
		data[len(data)-1] ^= 0x01
	}

	return data, found, err
}

func (b brokenBlob) Put(ctx context.Context, key string, data []byte) error {
	*b.left++

	return b.Store.Put(ctx, key, data)
}

func (b brokenBlob) Delete(ctx context.Context, key string) error {
	*b.left--

	return b.Store.Delete(ctx, key)
}

// failure is one way the stored bytes cannot be had.
type failure struct {
	name  string
	store brokenStore
	blob  brokenBlob
	keys  bool // open with another master key

	status int
	code   string
	alarms int
}

func storageFailures() []failure {
	down := errors.New("connection refused")
	// The database, unlike the file store, says itself that it did not answer.
	noAnswer := fmt.Errorf("%w: %w", store.ErrUnavailable, down)

	return []failure{
		{name: "the database cannot be read", store: brokenStore{getErr: noAnswer},
			status: fasthttp.StatusServiceUnavailable, code: "err:document:unavailable"},
		{name: "the file store cannot be read", blob: brokenBlob{getErr: down},
			status: fasthttp.StatusServiceUnavailable, code: "err:document:unavailable"},
		{name: "the object is missing", blob: brokenBlob{missing: true},
			status: fasthttp.StatusGone, code: "err:document:gone"},
		{name: "the key reference is damaged", store: brokenStore{badKeyRef: true},
			status: fasthttp.StatusInternalServerError, code: "err:document:internal", alarms: 1},
		{name: "the key does not open", keys: true,
			status: fasthttp.StatusInternalServerError, code: "err:document:internal", alarms: 1},
		{name: "a byte was changed", blob: brokenBlob{flip: true},
			status: fasthttp.StatusInternalServerError, code: "err:document:internal", alarms: 1},
	}
}

// storedSet is one stored document of each shape the readers work on.
type storedSet struct {
	app    *api.App
	client *azugo.TestApp
	sink   *capSink

	source    string // a loose source
	container string // a signed ASiC-E container
	pdfSource string // a source PDF with a signed head
	pdfSigned string // that signed head
	bundle    string // an unsigned bundle
}

func storedDocuments(t *testing.T) *storedSet {
	t.Helper()

	app := api.TestApp(t)
	sink := &capSink{}
	app.SetAuditForTest(audit.New(secevents.NewEmitter(sink), nil, nil, "", nil))
	qt.Assert(t, qt.IsNil(Init(app)))
	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	t.Cleanup(ta.Stop)

	set := &storedSet{app: app, client: ta, sink: sink}
	set.source = ingestDoc(t, ta, "owner-1", "a.txt", []byte("first")).ID
	set.container = assembleContainer(t, ta, "owner-1", []asice.File{{Name: "doc.txt", Data: []byte("inner")}}, "S1")
	pdf, signed := signSamplePdf(t, ta)
	set.pdfSource, set.pdfSigned = pdf, signed.SignedDocumentID

	loose := ingestDoc(t, ta, "owner-1", "b.txt", []byte("second")).ID
	status, body := postJSON(t, ta, "/api/v1/documents/bundle", `{"sourceIds":["`+loose+`"]}`)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated))
	var bundle response.Document
	qt.Assert(t, qt.IsNil(json.Unmarshal(body, &bundle)))
	set.bundle = bundle.ID

	return set
}

// breakStorage puts the failure under the stored documents and answers the count
// of objects the file store gains from then on.
func (s *storedSet) breakStorage(t *testing.T, f failure) *int {
	t.Helper()

	left := new(int)
	s.app.SetDocumentsForTest(func(st store.Store, blob s3.Store, keys kms.KMS) (store.Store, s3.Store, kms.KMS) {
		brokenSt, brokenBl := f.store, f.blob
		brokenSt.Store, brokenBl.Store, brokenBl.left = st, blob, left
		// The parent a signed file is posted to is read by metadata alone before
		// the bytes are; it stays readable, so the failure meets the content read.
		brokenSt.spare = s.pdfSource
		if f.keys {
			other, _, err := kms.NewLocal(nil)
			qt.Assert(t, qt.IsNil(err))
			keys = other
		}

		return brokenSt, brokenBl, keys
	})

	return left
}

func (s *storedSet) alarms() int {
	n := 0
	for _, ev := range s.sink.events {
		if ev.EventType == audit.EventIntegrityFailure {
			n++
		}
	}

	return n
}

func postJSON(t *testing.T, app *azugo.TestApp, path, body string) (int, []byte) {
	t.Helper()
	tc := app.TestClient()
	resp, err := tc.Post(path, []byte(body),
		tc.WithHeader("Content-Type", "application/json"),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	return resp.StatusCode(), append([]byte(nil), bodyOf(t, resp)...)
}

// getAs reads path as sub and answers the status, the body and Retry-After.
func getAs(t *testing.T, app *azugo.TestApp, path, sub string) (int, []byte, string) {
	t.Helper()
	tc := app.TestClient()
	resp, err := tc.Get(path, tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", sub))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	return resp.StatusCode(), append([]byte(nil), bodyOf(t, resp)...), string(resp.Header.Peek("Retry-After"))
}

// Every route that reads stored bytes answers a store that cannot be read as
// unavailable and raises no alarm, and answers bytes that cannot be opened or
// verified with the alarm. None of them leaves anything stored.
func TestStorageFailureOfEveryReader(t *testing.T) {
	get := func(path func(*storedSet) string) func(*testing.T, *storedSet) (int, []byte, string) {
		return func(t *testing.T, s *storedSet) (int, []byte, string) {
			return getAs(t, s.client, path(s), "owner-1")
		}
	}
	file := func(path func(*storedSet) string, field string) func(*testing.T, *storedSet) (int, []byte, string) {
		return func(t *testing.T, s *storedSet) (int, []byte, string) {
			status, body := postFile(t, s.client, path(s), field, fakeArchived, nil, "owner-1", "")

			return status, body, ""
		}
	}
	doc := func(id, rest string) string { return "/api/v1/documents/" + id + rest }

	readers := []struct {
		name string
		call func(*testing.T, *storedSet) (int, []byte, string)
	}{
		{"content", get(func(s *storedSet) string { return doc(s.source, "/content") })},
		{"data objects", get(func(s *storedSet) string { return doc(s.container, "/data-objects") })},
		{"extract", get(func(s *storedSet) string { return doc(s.container, "/data-objects/doc.txt") })},
		{"complete", file(func(s *storedSet) string { return doc(s.container, "/complete") }, "container")},
		{"add signature", file(func(s *storedSet) string { return doc(s.container, "/add-signature") }, "signature")},
		{"signed", file(func(s *storedSet) string { return doc(s.pdfSource, "/signed") }, "signed")},
		{"archived", file(func(s *storedSet) string { return doc(s.pdfSigned, "/archived") }, "archived")},
		{"bundle", func(t *testing.T, s *storedSet) (int, []byte, string) {
			status, body := postJSON(t, s.client, "/api/v1/documents/bundle", `{"sourceIds":["`+s.source+`"]}`)

			return status, body, ""
		}},
		{"rebundle", func(t *testing.T, s *storedSet) (int, []byte, string) {
			status, body := postJSON(t, s.client, doc(s.bundle, "/rebundle"), `{"entries":[{"name":"b.txt"}]}`)

			return status, body, ""
		}},
	}

	for _, f := range storageFailures() {
		t.Run(f.name, func(t *testing.T) {
			set := storedDocuments(t)
			left := set.breakStorage(t, f)

			for _, reader := range readers {
				before := set.alarms()
				status, body, retryAfter := reader.call(t, set)

				qt.Check(t, qt.Equals(status, f.status), qt.Commentf("%s: %s", reader.name, body))
				qt.Check(t, qt.StringContains(string(body), f.code), qt.Commentf("%s", reader.name))
				qt.Check(t, qt.Equals(set.alarms()-before, f.alarms), qt.Commentf("%s", reader.name))

				// The test client's POST helpers answer no headers, so the header is
				// checked on the reads.
				if f.status == fasthttp.StatusServiceUnavailable &&
					(reader.name == "content" || reader.name == "data objects" || reader.name == "extract") {
					qt.Check(t, qt.Equals(retryAfter, strconv.Itoa(fileBusyRetryAfter)), qt.Commentf("%s", reader.name))
				}
			}

			qt.Check(t, qt.Equals(*left, 0))
		})
	}
}

// A source has no archive timestamp to carry, and is refused as that; when its
// bytes are damaged the reader says so first and raises the alarm.
func TestArchivedOnADamagedSourceRaisesTheAlarm(t *testing.T) {
	set := storedDocuments(t)
	set.breakStorage(t, failure{blob: brokenBlob{flip: true}})

	status, body := postFile(t, set.client, "/api/v1/documents/"+set.source+"/archived", "archived",
		fakeArchived, nil, "owner-1", "")

	assertRefused(t, status, body, fasthttp.StatusInternalServerError, "err:document:internal")
	qt.Check(t, qt.Equals(set.alarms(), 1))
}

// A caller with no right to a document is told it is not there, whatever state
// its bytes are in, and nothing is raised.
func TestNoRightToADamagedDocumentRaisesNothing(t *testing.T) {
	set := storedDocuments(t)
	set.breakStorage(t, failure{blob: brokenBlob{flip: true}})

	status, body, _ := getAs(t, set.client, "/api/v1/documents/"+set.source+"/content", "owner-2")

	assertRefused(t, status, body, fasthttp.StatusNotFound, "err:document:notFound")
	qt.Check(t, qt.Equals(set.alarms(), 0))
}
