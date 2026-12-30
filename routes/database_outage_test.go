package routes

import (
	"context"
	"fmt"
	"strconv"
	"testing"

	"azugo.io/azugo"
	asice "github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/kms"
	"github.com/signbyte/document-store/s3"
	"github.com/signbyte/document-store/store"
)

const everyScope = "documents:read,documents:write,documents:grant,documents:durable"

// While the database does not answer, every route says the service is
// unavailable and when to ask again, and leaves nothing stored.
func TestEveryRouteWhileTheDatabaseIsDown(t *testing.T) {
	n := newNamesApp(t)
	source := uploadFile(t, n.client, signedFile)
	container := assembleContainer(t, n.client, "owner-1", []asice.File{signedFile}, "GOOD")
	before := *n.added

	// A real store over an address nothing listens on.
	down, err := store.NewPostgres(context.Background(), "postgres://u:p@127.0.0.1:1/d?connect_timeout=2")
	qt.Assert(t, qt.IsNil(err))
	t.Cleanup(down.Close)
	n.app.SetDocumentsForTest(func(_ store.Store, blob s3.Store, keys kms.KMS) (store.Store, s3.Store, kms.KMS) {
		return down, blob, keys
	})

	doc := func(id, rest string) string { return "/api/v1/documents/" + id + rest }
	file := func(field string, data []byte) (body []byte, contentType string) {
		return buildMultipart(t, nil, []fileEntry{{field, "upload.txt", data}})
	}
	upload, uploadType := file("file", []byte("new"))
	completed, completedType := file("container", containerOf(t, nil, makeXAdES(t, "NEW", []asice.File{signedFile})))
	signature, signatureType := file("signature", makeXAdES(t, "NEW", []asice.File{signedFile}))
	signed, signedType := file("signed", fakeSignedPDF)
	archived, archivedType := file("archived", fakeArchived)
	assembled, assembledType := buildMultipart(t, nil, []fileEntry{
		{"documents", "a.txt", signedFile.Data},
		{"signatures", "sig.xml", makeXAdES(t, "NEW", []asice.File{signedFile})},
	})
	const jsonType = "application/json"

	routes := []struct {
		method, path, contentType string
		body                      []byte
	}{
		{"POST", "/api/v1/documents", uploadType, upload},
		{"GET", "/api/v1/documents", "", nil},
		{"GET", "/api/v1/documents?view=chains", "", nil},
		{"GET", doc(source, ""), "", nil},
		{"GET", doc(source, "/content"), "", nil},
		{"GET", doc(source, "/digest"), "", nil},
		{"GET", doc(container, "/data-objects"), "", nil},
		{"GET", doc(container, "/data-objects/a.txt"), "", nil},
		{"GET", doc(source, "/head"), "", nil},
		{"GET", doc(source, "/chain"), "", nil},
		{"GET", doc(source, "/retention"), "", nil},
		{"DELETE", doc(source, ""), "", nil},
		{"POST", doc(source, "/acl"), jsonType, []byte(`{"serial":"PNOLV-000000-00000"}`)},
		{"POST", doc(source, "/result-freeze"), jsonType, []byte(`{"frozen":true}`)},
		{"POST", doc(source, "/signing-hold"), jsonType, []byte(`{"holder":"one","freeze":true}`)},
		{"POST", doc(source, "/signing-release"), jsonType, []byte(`{"holder":"one"}`)},
		{"POST", doc(source, "/complete"), completedType, completed},
		{"POST", "/api/v1/documents/assemble", assembledType, assembled},
		{"POST", doc(container, "/add-signature"), signatureType, signature},
		{"POST", "/api/v1/documents/bundle", jsonType, []byte(`{"sourceIds":["` + source + `"]}`)},
		{"POST", doc(container, "/rebundle"), jsonType, []byte(`{"entries":[{"name":"a.txt"}]}`)},
		{"POST", doc(source, "/signed"), signedType, signed},
		{"POST", doc(container, "/archived"), archivedType, archived},
		{"GET", "/api/v1/history", "", nil},
		{"DELETE", "/api/v1/history/" + source, "", nil},
	}

	for _, route := range routes {
		status, body, retryAfter := send(t, n, route.method, route.path, route.contentType, route.body)
		name := qt.Commentf("%s %s: %s", route.method, route.path, body)

		qt.Check(t, qt.Equals(status, fasthttp.StatusServiceUnavailable), name)
		qt.Check(t, qt.StringContains(body, "err:document:unavailable"), name)
		qt.Check(t, qt.Equals(retryAfter, strconv.Itoa(fileBusyRetryAfter)), name)
	}

	qt.Check(t, qt.Equals(*n.added, before))
	qt.Check(t, qt.Equals(n.alarms(), 0))
}

// A fault in the code or the SQL is not an outage.
func TestFaultInTheSQLStaysInternal(t *testing.T) {
	set := storedDocuments(t)
	set.breakStorage(t, failure{store: brokenStore{getErr: fmt.Errorf("store: document.get: %w",
		&pgconn.PgError{Code: "42883", Message: "function does not exist"})}})

	for _, path := range []string{"", "/content", "/digest", "/data-objects"} {
		status, body, retryAfter := getAs(t, set.client, "/api/v1/documents/"+set.source+path, "owner-1")
		assertRefused(t, status, body, fasthttp.StatusInternalServerError, "err:document:internal")
		qt.Check(t, qt.Equals(retryAfter, ""))
	}
	qt.Check(t, qt.Equals(set.alarms(), 0))
}

func send(t *testing.T, n *namesApp, method, path, contentType string, body []byte) (int, string, string) {
	t.Helper()
	tc := n.client.TestClient()
	opts := []azugo.TestClientOption{tc.WithHeader("X-Test-Scopes", everyScope), tc.WithHeader("X-Test-Sub", "owner-1")}
	if contentType != "" {
		opts = append(opts, tc.WithHeader("Content-Type", contentType))
	}

	var resp *fasthttp.Response
	var err error
	switch method {
	case "GET":
		resp, err = tc.Get(path, opts...)
	case "DELETE":
		resp, err = tc.Delete(path, opts...)
	default:
		resp, err = tc.Post(path, body, opts...)
	}
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	return resp.StatusCode(), string(bodyOf(t, resp)), string(resp.Header.Peek("Retry-After"))
}
