package routes

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"hash/crc32"
	"testing"
	"time"

	"azugo.io/azugo"
	asice "github.com/gmb-lib/go-asice"
	"github.com/gmb-lib/go-sec-events/secevents"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	api "github.com/signbyte/document-store"
	"github.com/signbyte/document-store/audit"
	"github.com/signbyte/document-store/documents"
	"github.com/signbyte/document-store/kms"
	"github.com/signbyte/document-store/packaging"
	"github.com/signbyte/document-store/routes/response"
	"github.com/signbyte/document-store/s3"
	"github.com/signbyte/document-store/store"
)

const (
	forgedContract  = "%PDF-1.4 a false contract"
	genuineContract = "%PDF-1.4 the signed contract"
)

// handEntry is one entry of a ZIP written by hand, since the container builders
// are not asked to write a name twice.
type handEntry struct {
	name string
	data []byte
}

func zipByHand(t *testing.T, entries ...handEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		header, create := &zip.FileHeader{Name: e.name, Method: zip.Deflate}, zw.CreateHeader
		if e.name == "mimetype" {
			// Not packed, its size in front, as real containers have it.
			header.Method, create = zip.Store, zw.CreateRaw
			header.CRC32 = crc32.ChecksumIEEE(e.data)
			header.CompressedSize64, header.UncompressedSize64 = uint64(len(e.data)), uint64(len(e.data))
		}
		w, err := create(header)
		qt.Assert(t, qt.IsNil(err))
		_, err = w.Write(e.data)
		qt.Assert(t, qt.IsNil(err))
	}
	qt.Assert(t, qt.IsNil(zw.Close()))

	return buf.Bytes()
}

func contract() []asice.File {
	return []asice.File{{Name: "contract.pdf", Data: []byte(genuineContract)}}
}

// forgedFirst is a container whose signature fits the second of its two
// contract.pdf entries. marked leaves out the mimetype entry when false.
func forgedFirst(t *testing.T, marked bool) []byte {
	t.Helper()
	entries := []handEntry{
		{"contract.pdf", []byte(forgedContract)},
		{"contract.pdf", []byte(genuineContract)},
		{"META-INF/manifest.xml", []byte("<manifest/>")},
		{"META-INF/signatures0.xml", makeXAdES(t, "FIRST", contract())},
	}
	if marked {
		entries = append([]handEntry{{"mimetype", []byte(packaging.MimeType)}}, entries...)
	}

	return zipByHand(t, entries...)
}

// namesApp is an app whose security events, stored objects and backends a test
// can see.
type namesApp struct {
	storedSet

	st    store.Store
	blob  s3.Store
	keys  kms.KMS
	added *int // objects the service wrote, less those it removed
}

func newNamesApp(t *testing.T) *namesApp {
	t.Helper()

	app := api.TestApp(t)
	sink := &capSink{}
	app.SetAuditForTest(audit.New(secevents.NewEmitter(sink), nil, nil, "", nil))
	n := &namesApp{added: new(int)}
	app.SetDocumentsForTest(func(st store.Store, blob s3.Store, keys kms.KMS) (store.Store, s3.Store, kms.KMS) {
		n.st, n.blob, n.keys = st, blob, keys

		return st, brokenBlob{Store: blob, left: n.added}, keys
	})
	qt.Assert(t, qt.IsNil(Init(app)))
	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	t.Cleanup(ta.Stop)
	n.storedSet = storedSet{app: app, client: ta, sink: sink}

	return n
}

// storeBehind puts a container of owner-1 straight into the store and the file
// store, as one stored before such containers were refused.
func (n *namesApp) storeBehind(t *testing.T, data []byte, status string) string {
	t.Helper()

	plain, wrapped, err := n.keys.GenerateDataKey()
	qt.Assert(t, qt.IsNil(err))
	sealed, err := kms.Seal(plain, data)
	qt.Assert(t, qt.IsNil(err))
	ref := "stored-before-" + status
	qt.Assert(t, qt.IsNil(n.blob.Put(context.Background(), ref, sealed)))

	until := time.Now().Add(time.Hour)
	id, err := n.st.Insert(context.Background(), store.InsertInput{
		Owner:            "owner-1",
		Kind:             "container",
		Filename:         "contract.asice",
		StorageRef:       ref,
		ContentHash:      documents.CanonicalHash(data),
		Mime:             packaging.MimeType,
		Size:             int64(len(data)),
		Status:           status,
		EncryptionKeyRef: base64.StdEncoding.EncodeToString(wrapped),
		RetentionUntil:   &until,
	})
	qt.Assert(t, qt.IsNil(err))

	return id
}

func TestUploadOfAContainerWithOneNameTwiceIsRefused(t *testing.T) {
	for _, tt := range []struct {
		name     string
		filename string
		marked   bool
	}{
		{"as a container", "x.asice", true},
		{"as a ZIP", "x.zip", true},
		{"as a ZIP without the mimetype entry", "x.zip", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newNamesApp(t)

			resp := postUpload(t, n.client, "owner-1", tt.filename, forgedFirst(t, tt.marked))
			defer fasthttp.ReleaseResponse(resp)

			assertRefused(t, resp.StatusCode(), bodyOf(t, resp),
				fasthttp.StatusUnprocessableEntity, "err:document:malformedUpload")
			qt.Check(t, qt.Equals(*n.added, 0))
			qt.Check(t, qt.Equals(n.alarms(), 1))
		})
	}
}

func TestUploadOfAnOrdinaryZipWithOneNameTwiceIsStored(t *testing.T) {
	n := newNamesApp(t)

	resp := postUpload(t, n.client, "owner-1", "x.zip", zipByHand(t,
		handEntry{"a.txt", []byte("one")}, handEntry{"a.txt", []byte("two")}))
	defer fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	qt.Check(t, qt.Equals(*n.added, 1))
	qt.Check(t, qt.Equals(n.alarms(), 0))
}

// No inner file of such a container is listed or handed out.
func TestStoredContainerWithOneNameTwiceHandsOutNoInnerFile(t *testing.T) {
	n := newNamesApp(t)
	id := n.storeBehind(t, forgedFirst(t, true), "signed")

	for _, path := range []string{"/data-objects", "/data-objects/contract.pdf"} {
		before := n.alarms()

		status, body, _ := getAs(t, n.client, "/api/v1/documents/"+id+path, "owner-1")

		assertRefused(t, status, body, fasthttp.StatusUnprocessableEntity, "err:document:packagingFailed")
		qt.Check(t, qt.IsFalse(bytes.Contains(body, []byte("a false contract"))), qt.Commentf("%s", path))
		qt.Check(t, qt.IsFalse(bytes.Contains(body, []byte("the signed contract"))), qt.Commentf("%s", path))
		qt.Check(t, qt.Equals(n.alarms()-before, 1), qt.Commentf("%s", path))
	}
}

func TestStoredContainerWithOneNameTwiceIsNotChanged(t *testing.T) {
	n := newNamesApp(t)
	data := forgedFirst(t, true)
	id := n.storeBehind(t, data, "signed")

	for _, tt := range []struct {
		route, field string
		file         []byte
	}{
		{"/complete", "container", filelessSignature(t, "SECOND", contract())},
		{"/add-signature", "signature", makeXAdES(t, "SECOND", contract())},
	} {
		before := n.alarms()

		status, body := postFile(t, n.client, "/api/v1/documents/"+id+tt.route, tt.field, tt.file, nil, "owner-1", "")

		assertRefused(t, status, body, fasthttp.StatusUnprocessableEntity, "err:document:packagingFailed")
		qt.Check(t, qt.Equals(n.alarms()-before, 1), qt.Commentf("%s", tt.route))
		qt.Check(t, qt.DeepEquals(readContent(t, n.client, "owner-1", id), data), qt.Commentf("%s", tt.route))
	}
	qt.Check(t, qt.Equals(*n.added, 0))
}

func TestRebundleOfABundleWithOneNameTwiceIsRefused(t *testing.T) {
	n := newNamesApp(t)
	data := forgedFirst(t, true)
	id := n.storeBehind(t, data, "received")

	status, body := postJSON(t, n.client, "/api/v1/documents/"+id+"/rebundle", `{"entries":[{"name":"contract.pdf"}]}`)

	assertRefused(t, status, body, fasthttp.StatusUnprocessableEntity, "err:document:packagingFailed")
	qt.Check(t, qt.Equals(n.alarms(), 1))
	qt.Check(t, qt.Equals(*n.added, 0))
	qt.Check(t, qt.DeepEquals(readContent(t, n.client, "owner-1", id), data))
}

func TestAssembleOfTwoUploadsOfOneNameIsRefused(t *testing.T) {
	n := newNamesApp(t)
	body, ct := buildMultipart(t, nil, []fileEntry{
		{"documents", "contract.pdf", []byte(forgedContract)},
		{"documents", "contract.pdf", []byte(genuineContract)},
		{"signatures", "sig.xml", makeXAdES(t, "FIRST", contract())},
	})
	tc := n.client.TestClient()

	resp, err := tc.Post("/api/v1/documents/assemble", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	assertRefused(t, resp.StatusCode(), bodyOf(t, resp),
		fasthttp.StatusUnprocessableEntity, "err:document:packagingFailed")
	qt.Check(t, qt.Equals(*n.added, 0))
	qt.Check(t, qt.Equals(n.alarms(), 1))
}

func TestArchivedFormWithOneNameTwiceIsRefused(t *testing.T) {
	n := newNamesApp(t)
	id := assembleContainer(t, n.client, "owner-1", contract(), "FIRST")
	before := readContent(t, n.client, "owner-1", id)
	added := *n.added

	status, body := postFile(t, n.client, "/api/v1/documents/"+id+"/archived", "archived",
		forgedFirst(t, true), nil, "owner-1", "")

	assertRefused(t, status, body, fasthttp.StatusUnprocessableEntity, "err:document:notTheSameDocument")
	qt.Check(t, qt.DeepEquals(readContent(t, n.client, "owner-1", id), before))
	qt.Check(t, qt.Equals(*n.added, added))
	qt.Check(t, qt.Equals(n.alarms(), 1))
}

// An OpenDocument text is an ordinary file to sign, not a signed container.
func TestUploadOfAnOpenDocumentIsASource(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	resp := postUpload(t, app, "owner-1", "contract.odt", zipByHand(t,
		handEntry{"mimetype", []byte("application/vnd.oasis.opendocument.text")},
		handEntry{"content.xml", []byte("<x/>")},
		handEntry{"META-INF/manifest.xml", []byte(`<?xml version="1.0"?>` +
			`<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">` +
			`<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>`)}))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var out response.Ingested
	decode(t, resp, &out)

	meta := getMeta(t, app, "owner-1", out.ID)
	qt.Check(t, qt.Equals(meta.Kind, "source"))
	qt.Check(t, qt.Equals(meta.Status, "received"))
	qt.Check(t, qt.HasLen(meta.InnerFiles, 0))
}

// A container has an entry "mimetype" of its own, so a document cannot be called
// that inside one.
func TestBundleOfADocumentWithAReservedNameIsRefused(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	resp := postUpload(t, app, "owner-1", "mimetype", []byte("plain text"))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var out response.Ingested
	decode(t, resp, &out)
	fasthttp.ReleaseResponse(resp)

	tc := app.TestClient()
	resp, err := tc.PostJSON("/api/v1/documents/bundle", map[string]any{"sourceIds": []string{out.ID}},
		tc.WithHeader("X-Test-Scopes", scopeWrite), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusUnprocessableEntity))
	qt.Check(t, qt.StringContains(string(resp.Body()), "err:document:notBundleable"))
	qt.Check(t, qt.Equals(getMeta(t, app, "owner-1", out.ID).Status, "received"))
}
