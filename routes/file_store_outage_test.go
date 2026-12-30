package routes

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	asice "github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/kms"
	"github.com/signbyte/document-store/routes/response"
	"github.com/signbyte/document-store/s3"
	"github.com/signbyte/document-store/store"
)

// deafBlob is a file store that reads and does not take a write.
type deafBlob struct {
	s3.Store

	writes *int
}

func (b deafBlob) Put(context.Context, string, []byte) error {
	*b.writes++

	return errors.New("dial tcp: connection refused")
}

// While the file store does not take a write, every route that writes a file says
// the service is unavailable and when to ask again, and records nothing.
func TestEveryWriteWhileTheFileStoreIsDown(t *testing.T) {
	n := newNamesApp(t)
	source := uploadFile(t, n.client, signedFile)
	other := uploadFile(t, n.client, signedFile)
	container := assembleContainer(t, n.client, "owner-1", []asice.File{signedFile}, "GOOD")
	_, signedPdf := signSamplePdf(t, n.client)

	file := func(field string, data []byte) ([]byte, string) {
		return buildMultipart(t, nil, []fileEntry{{field, "upload.txt", data}})
	}
	const jsonType = "application/json"

	// A source that has its container, to sign a second time, and a bundle
	// nobody has signed, to edit.
	completed, completedType := file("container", containerOf(t, nil, makeXAdES(t, "FIRST", []asice.File{signedFile})))
	status, body, _ := send(t, n, "POST", "/api/v1/documents/"+other+"/complete", completedType, completed)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated), qt.Commentf("%s", body))
	staged := uploadFile(t, n.client, signedFile)
	status, body, _ = send(t, n, "POST", "/api/v1/documents/bundle", jsonType,
		[]byte(`{"sourceIds":["`+staged+`"]}`))
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated), qt.Commentf("%s", body))
	var bundle response.Document
	qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(body), &bundle)))

	upload, uploadType := file("file", []byte("new"))
	second, secondType := file("container", containerOf(t, nil, makeXAdES(t, "SECOND", []asice.File{signedFile})))
	signature, signatureType := file("signature", makeXAdES(t, "NEW", []asice.File{signedFile}))
	signed, signedType := file("signed", append(append([]byte{}, fakeSignedPDF...), " again\n%%EOF"...))
	archived, archivedType := file("archived", fakeArchived)
	assembled, assembledType := buildMultipart(t, nil, []fileEntry{
		{"documents", "a.txt", signedFile.Data},
		{"signatures", "sig.xml", makeXAdES(t, "NEW", []asice.File{signedFile})},
	})

	writes := 0
	n.app.SetDocumentsForTest(func(_ store.Store, blob s3.Store, keys kms.KMS) (store.Store, s3.Store, kms.KMS) {
		return n.st, deafBlob{Store: n.blob, writes: &writes}, keys
	})

	doc := func(id, rest string) string { return "/api/v1/documents/" + id + rest }
	listed := func() string {
		status, body, _ := send(t, n, "GET", "/api/v1/documents", "", nil)
		qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))

		return body
	}
	before := listed()

	routes := []struct {
		name, path, contentType string
		body                    []byte
	}{
		{"upload", "/api/v1/documents", uploadType, upload},
		{"first signature", doc(source, "/complete"), completedType, completed},
		{"second signature", doc(other, "/complete"), secondType, second},
		{"assemble", "/api/v1/documents/assemble", assembledType, assembled},
		{"add signature", doc(container, "/add-signature"), signatureType, signature},
		{"bundle", "/api/v1/documents/bundle", jsonType, []byte(`{"sourceIds":["` + source + `"]}`)},
		{"rebundle", doc(bundle.ID, "/rebundle"), jsonType, []byte(`{"entries":[{"name":"a.txt"}]}`)},
		{"signed PDF again", doc(signedPdf.SignedDocumentID, "/signed"), signedType, signed},
		{"archived", doc(signedPdf.SignedDocumentID, "/archived"), archivedType, archived},
	}

	for i, route := range routes {
		status, body, retryAfter := send(t, n, "POST", route.path, route.contentType, route.body)
		name := qt.Commentf("%s: %s", route.name, body)

		qt.Check(t, qt.Equals(status, fasthttp.StatusServiceUnavailable), name)
		qt.Check(t, qt.StringContains(body, "err:document:unavailable"), name)
		qt.Check(t, qt.Equals(retryAfter, strconv.Itoa(fileBusyRetryAfter)), name)
		qt.Check(t, qt.Equals(writes, i+1), name)
	}

	qt.Check(t, qt.Equals(listed(), before))
	qt.Check(t, qt.Equals(n.alarms(), 0))
}
