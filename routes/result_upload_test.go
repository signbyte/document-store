package routes

import (
	"bytes"
	"testing"

	asice "github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/routes/response"
)

// pdfOfSize is stand-in PDF content of exactly n bytes.
func pdfOfSize(n int) []byte {
	return append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte{'a'}, n-9)...)
}

// The signed and the timestamped form of an upload at the person's limit are
// larger than the limit, and a service storing them back is held to its own.
func TestStoredResultMayBeLargerThanAnUpload(t *testing.T) {
	t.Setenv("MAX_FILE_BYTES", "5242880")
	t.Setenv("MAX_RESULT_BYTES", "8388608")

	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	id := ingestDoc(t, app, "owner-1", "big.pdf", samplePDF()).ID

	signed := postStoreBack(t, app, "/api/v1/documents/"+id+"/signed", "signed", pdfOfSize(uploadCap+multipartOverhead+1024), "owner-1", "")
	defer fasthttp.ReleaseResponse(signed)
	qt.Assert(t, qt.Equals(signed.StatusCode(), fasthttp.StatusCreated), qt.Commentf("%s", bodyOf(t, signed)))
	var out response.SignedDocument
	decode(t, signed, &out)

	archived := postStoreBack(t, app, "/api/v1/documents/"+out.SignedDocumentID+"/archived", "archived",
		pdfOfSize(uploadCap+2*multipartOverhead), "owner-1", "")
	defer fasthttp.ReleaseResponse(archived)
	qt.Check(t, qt.Equals(archived.StatusCode(), fasthttp.StatusOK), qt.Commentf("%s", bodyOf(t, archived)))

	// Just over the result limit is still refused, naming that limit.
	over := postStoreBack(t, app, "/api/v1/documents/"+id+"/signed", "signed", pdfOfSize(8*1024*1024+1024), "owner-1", "")
	defer fasthttp.ReleaseResponse(over)
	qt.Check(t, qt.Equals(over.StatusCode(), fasthttp.StatusRequestEntityTooLarge))
	qt.Check(t, qt.IsTrue(bytes.Contains(bodyOf(t, over), []byte("MAX_RESULT_BYTES"))), qt.Commentf("%s", bodyOf(t, over)))
}

// completeAs posts a fileless container to /complete and returns the answer.
func completeAs(t *testing.T, post func() *fasthttp.Response) response.Container {
	t.Helper()
	resp := post()
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated), qt.Commentf("%s", bodyOf(t, resp)))
	var out response.Container
	decode(t, resp, &out)

	return out
}

// A finished container that is sent again, because the first answer was lost, is
// answered as stored: the signature is not merged a second time.
func TestCompleteSentAgainMergesNothing(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	docs := []asice.File{{Name: "deal.txt", Data: []byte("to be signed")}}
	id := ingestDoc(t, app, "owner-1", "deal.txt", docs[0].Data).ID

	for _, step := range []struct{ name, target, signature string }{
		{"the first signature of a source", id, "SIG1"},
		{"a co-signature, sent to the source", id, "SIG2"},
	} {
		t.Run(step.name, func(t *testing.T) {
			fileless := makeFileless(t, buildContainer(t, docs, step.signature))
			post := func() *fasthttp.Response {
				return postStoreBack(t, app, "/api/v1/documents/"+step.target+"/complete", "container", fileless, "owner-1", "")
			}
			first := completeAs(t, post)
			again := completeAs(t, post)
			qt.Check(t, qt.Equals(again.ContainerID, first.ContainerID))
			qt.Check(t, qt.Equals(again.ContentHash, first.ContentHash))
		})
	}
}

// The repeat of a co-signature sent to the container itself, naming the hash it was
// made on, is answered as stored as well, not as a moved head.
func TestCompleteSentAgainWithExpectedHashMergesNothing(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	docs := sampleDocs()
	id := assembleContainer(t, app, "owner-1", docs, "SIG1")
	hash := sha256b64(contentOf(t, app, id, "owner-1"))
	fileless := makeFileless(t, buildContainer(t, docs, "SIG2"))

	post := func() *fasthttp.Response {
		tc := app.TestClient()
		body, ct := buildMultipart(t, map[string]string{expectedHashField: hash},
			[]fileEntry{{"container", "fileless.asice", fileless}})
		resp, err := tc.Post("/api/v1/documents/"+id+"/complete", body,
			tc.WithHeader("Content-Type", ct),
			tc.WithHeader("X-Test-Scopes", scopeWrite),
			tc.WithHeader("X-Test-Sub", "owner-1"))
		qt.Assert(t, qt.IsNil(err))

		return resp
	}
	first := completeAs(t, post)
	again := completeAs(t, post)
	qt.Check(t, qt.Equals(again.ContentHash, first.ContentHash))
}
