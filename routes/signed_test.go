package routes

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"azugo.io/azugo"
	asice "github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/routes/response"
)

// The route does not parse a signed PDF (integrity is the embedded signature), so
// these bytes stand in for one. A later form of it has to be a PDF no shorter than
// this one.
var fakeSignedPDF = []byte("%PDF-1.7\nfake signed pdf bytes\n%%EOF")

// storeSigned persists a finished signed document (e.g. a PDF signed in place) as
// kind "pdf" against its chain, retrievable byte-for-byte.
func TestStoreSignedStoresPdf(t *testing.T) {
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

	var out response.SignedDocument
	decode(t, resp, &out)
	fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.IsTrue(out.SignedDocumentID != ""))
	qt.Check(t, qt.Equals(out.Mime, "application/pdf"))
	qt.Check(t, qt.Equals(out.Size, int64(len(fakeSignedPDF))))

	// Stored as kind "pdf" (the signed artifact form).
	resp, err = tc.Get("/api/v1/documents/"+out.SignedDocumentID,
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
	var meta response.Document
	decode(t, resp, &meta)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(meta.Kind, "pdf"))

	// Retrievable byte-for-byte.
	resp, err = tc.Get("/api/v1/documents/"+out.SignedDocumentID+"/content",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
	got := bodyOf(t, resp)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(string(got), string(fakeSignedPDF)))
}

// A second signed PDF for the same chain is a PAdES CO-SIGNATURE: it keep-latest
// SUPERSEDES the current signed PDF in place (one live signed PDF per chain), rather
// than creating a second head or 409-ing. The caller signs on top of the current head
// (server-resolved via /head), so the co-signed bytes descend from it and win in place
// — the head keeps its id, its bytes become the co-signed ones (keep-latest, in place).
func TestStoreSignedSecondSignSupersedesHead(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	srcID := ingestDoc(t, app, "owner-1", "contract.pdf", samplePDF()).ID

	firstBody, ct := buildMultipart(t, map[string]string{"mime": "application/pdf"},
		[]fileEntry{{"signed", "contract.pdf", fakeSignedPDF}})
	first, err := tc.Post("/api/v1/documents/"+srcID+"/signed", firstBody,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(first.StatusCode(), fasthttp.StatusCreated))
	var firstOut response.SignedDocument
	decode(t, first, &firstOut)
	fasthttp.ReleaseResponse(first)

	// The co-signature: distinct bytes carrying both signatures. Posted against the
	// chain — the store re-resolves the head to supersede it in place.
	coSigned := []byte("%PDF-1.7\nfake co-signed pdf (two signatures)\n%%EOF")
	secondBody, ct := buildMultipart(t, map[string]string{"mime": "application/pdf"},
		[]fileEntry{{"signed", "contract.pdf", coSigned}})
	second, err := tc.Post("/api/v1/documents/"+srcID+"/signed", secondBody,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(second.StatusCode(), fasthttp.StatusCreated))
	var secondOut response.SignedDocument
	decode(t, second, &secondOut)
	fasthttp.ReleaseResponse(second)

	// Keep-latest, in place: the head keeps its id, bytes are now the co-signed ones.
	qt.Check(t, qt.Equals(secondOut.SignedDocumentID, firstOut.SignedDocumentID))

	// The chain resolves to exactly one live head, carrying the superseding bytes.
	headResp, err := tc.Get("/api/v1/documents/"+srcID+"/head",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(headResp.StatusCode(), fasthttp.StatusOK))
	var head response.ChainHead
	decode(t, headResp, &head)
	fasthttp.ReleaseResponse(headResp)
	qt.Check(t, qt.Equals(head.Kind, "pdf"))
	qt.Check(t, qt.Equals(head.ID, firstOut.SignedDocumentID))

	content, err := tc.Get("/api/v1/documents/"+head.ID+"/content",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(content.StatusCode(), fasthttp.StatusOK))
	got := bodyOf(t, content)
	fasthttp.ReleaseResponse(content)
	qt.Check(t, qt.Equals(string(got), string(coSigned)))
}

// The chain-head route resolves a chain's current live signed head by root id: an
// empty id before any signature (the caller then signs the source), the signed PDF
// head after a PAdES sign. This is the server-authoritative head a co-signer signs.
func TestChainHeadResolvesCurrentSignedPdf(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	srcID := ingestDoc(t, app, "owner-1", "contract.pdf", samplePDF()).ID

	// No signed head yet → empty id (200): the chain is still just its source.
	resp, err := tc.Get("/api/v1/documents/"+srcID+"/head",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
	var none response.ChainHead
	decode(t, resp, &none)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(none.ID, ""))

	// Sign it → the head is the signed PDF.
	body, ct := buildMultipart(t, map[string]string{"mime": "application/pdf"},
		[]fileEntry{{"signed", "contract.pdf", fakeSignedPDF}})
	signed, err := tc.Post("/api/v1/documents/"+srcID+"/signed", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(signed.StatusCode(), fasthttp.StatusCreated))
	var out response.SignedDocument
	decode(t, signed, &out)
	fasthttp.ReleaseResponse(signed)

	resp, err = tc.Get("/api/v1/documents/"+srcID+"/head",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
	var head response.ChainHead
	decode(t, resp, &head)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(head.Kind, "pdf"))
	qt.Check(t, qt.Equals(head.ID, out.SignedDocumentID))
}

// An UPLOADED already-signed PDF is its own chain root AND its own head: signing
// it supersedes that root in place (keep-latest) — the chain keeps exactly one
// live signed row, never a signed child piling up next to a live signed root.
func TestStoreSignedOnPresignedUploadSupersedesRootInPlace(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	// Upload a PDF that already carries a signature — ingested as a signed root.
	up := postUpload(t, app, "owner-1", "signed.pdf", signedSamplePDF())
	qt.Assert(t, qt.Equals(up.StatusCode(), fasthttp.StatusCreated))
	var uploaded response.Ingested
	decode(t, up, &uploaded)
	fasthttp.ReleaseResponse(up)

	// The pre-signed root resolves as the chain's current head (itself).
	headResp, err := tc.Get("/api/v1/documents/"+uploaded.ID+"/head",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(headResp.StatusCode(), fasthttp.StatusOK))
	var head response.ChainHead
	decode(t, headResp, &head)
	fasthttp.ReleaseResponse(headResp)
	qt.Check(t, qt.Equals(head.ID, uploaded.ID))
	qt.Check(t, qt.Equals(head.Kind, "pdf"))

	// Sign it: the result carries the prior signature embedded and supersedes the
	// root in place — same id, new bytes; no second live signed row for the chain.
	coSigned := append(signedSamplePDF(), "\nfake re-signed pdf (upload's signature + a new one)\n%%EOF"...)
	body, ct := buildMultipart(t, map[string]string{"mime": "application/pdf"},
		[]fileEntry{{"signed", "signed.pdf", coSigned}})
	resp, err := tc.Post("/api/v1/documents/"+uploaded.ID+"/signed", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var out response.SignedDocument
	decode(t, resp, &out)
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(out.SignedDocumentID, uploaded.ID))

	// Still one head — the same row — now carrying the superseding bytes.
	meta := getMeta(t, app, "owner-1", uploaded.ID)
	qt.Check(t, qt.Equals(meta.Kind, "pdf"))
	qt.Check(t, qt.Equals(meta.Status, "signed"))

	content, err := tc.Get("/api/v1/documents/"+uploaded.ID+"/content",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(content.StatusCode(), fasthttp.StatusOK))
	got := bodyOf(t, content)
	fasthttp.ReleaseResponse(content)
	qt.Check(t, qt.Equals(string(got), string(coSigned)))

	headResp, err = tc.Get("/api/v1/documents/"+uploaded.ID+"/head",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(headResp.StatusCode(), fasthttp.StatusOK))
	decode(t, headResp, &head)
	fasthttp.ReleaseResponse(headResp)
	qt.Check(t, qt.Equals(head.ID, uploaded.ID))
}

// A missing `signed` file part is a 400.
func TestStoreSignedRejectsMissingFile(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	srcID := ingestDoc(t, app, "owner-1", "contract.pdf", samplePDF()).ID

	body, ct := buildMultipart(t, map[string]string{"mime": "application/pdf"}, nil)
	resp, err := tc.Post("/api/v1/documents/"+srcID+"/signed", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusBadRequest))
	fasthttp.ReleaseResponse(resp)
}

// ---- the head of a chain whose first document is a container ----------------

// postFile posts one file, with any extra form fields, as sub (and serial, when
// given), and answers the status and body.
func postFile(t *testing.T, app *azugo.TestApp, path, field string, data []byte, fields map[string]string, sub, serial string) (int, []byte) {
	t.Helper()
	tc := app.TestClient()

	body, ct := buildMultipart(t, fields, []fileEntry{{field, "upload.bin", data}})
	opts := []azugo.TestClientOption{
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", sub),
	}
	if serial != "" {
		opts = append(opts, tc.WithHeader("X-Test-Serial", serial))
	}
	resp, err := tc.Post(path, body, opts...)
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	return resp.StatusCode(), bytes.Clone(bodyOf(t, resp))
}

func readHead(t *testing.T, app *azugo.TestApp, sub, id string) response.ChainHead {
	t.Helper()
	tc := app.TestClient()

	resp, err := tc.Get("/api/v1/documents/"+id+"/head",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", sub))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
	var head response.ChainHead
	decode(t, resp, &head)

	return head
}

func readContent(t *testing.T, app *azugo.TestApp, sub, id string) []byte {
	t.Helper()
	tc := app.TestClient()

	resp, err := tc.Get("/api/v1/documents/"+id+"/content",
		tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", sub))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))

	return bytes.Clone(bodyOf(t, resp))
}

// bundleDocs uploads the files as sub and packages them into an unsigned bundle,
// answering its id.
func bundleDocs(t *testing.T, app *azugo.TestApp, sub string, docs []asice.File) string {
	t.Helper()
	tc := app.TestClient()

	ids := make([]string, 0, len(docs))
	for _, d := range docs {
		ids = append(ids, `"`+ingestDoc(t, app, sub, d.Name, d.Data).ID+`"`)
	}
	resp, err := tc.Post("/api/v1/documents/bundle", []byte(`{"sourceIds":[`+strings.Join(ids, ",")+`]}`),
		tc.WithHeader("Content-Type", "application/json"),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", sub))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var out response.Document
	decode(t, resp, &out)

	return out.ID
}

// filelessSignature is what the signing service returns for a hash-only
// signature over docs.
func filelessSignature(t *testing.T, sigID string, docs []asice.File) []byte {
	t.Helper()

	full, err := asice.BuildContainer(docs,
		[]asice.File{{Name: sigID + ".xml", Data: makeXAdES(t, sigID, docs)}}, nil)
	qt.Assert(t, qt.IsNil(err))

	return makeFileless(t, full)
}

// completeSignature stores a signature over docs against the document id.
func completeSignature(t *testing.T, app *azugo.TestApp, sub, serial, id, sigID string, docs []asice.File) response.Container {
	t.Helper()

	status, body := postFile(t, app, "/api/v1/documents/"+id+"/complete", "container",
		filelessSignature(t, sigID, docs), nil, sub, serial)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated))
	var out response.Container
	qt.Assert(t, qt.IsNil(json.Unmarshal(body, &out)))

	return out
}

// timestamped is a stored container as a timestamping round returns it: every
// entry as it was, and one more under META-INF.
func timestamped(t *testing.T, container []byte) []byte {
	t.Helper()

	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	qt.Assert(t, qt.IsNil(err))
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		qt.Assert(t, qt.IsNil(zw.Copy(f)))
	}
	w, err := zw.Create("META-INF/timestamp.txt")
	qt.Assert(t, qt.IsNil(err))
	_, err = w.Write([]byte("stands for an archive timestamp"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(zw.Close()))

	return buf.Bytes()
}

func oneDoc() []asice.File {
	return []asice.File{{Name: "a.txt", Data: []byte("alpha")}}
}

// A bundle is signed in its own row, so the chain has no child: the bundle is
// the head.
func TestChainHeadSignedBundle(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	id := bundleDocs(t, app, "owner-1", oneDoc())
	signed := completeSignature(t, app, "owner-1", "", id, "FIRST", oneDoc())
	qt.Assert(t, qt.Equals(signed.ContainerID, id))

	head := readHead(t, app, "owner-1", id)
	qt.Check(t, qt.Equals(head.ID, id))
	qt.Check(t, qt.Equals(head.Kind, "container"))
	qt.Check(t, qt.Equals(head.ContentHash, signed.ContentHash))
}

// An unsigned bundle is no signed head, before or after it is edited.
func TestChainHeadUnsignedBundleIsEmpty(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	docs := []asice.File{{Name: "a.txt", Data: []byte("alpha")}, {Name: "b.txt", Data: []byte("beta")}}
	id := bundleDocs(t, app, "owner-1", docs)
	qt.Check(t, qt.Equals(readHead(t, app, "owner-1", id).ID, ""))

	resp, err := tc.Post("/api/v1/documents/"+id+"/rebundle", []byte(`{"entries":[{"name":"a.txt"}]}`),
		tc.WithHeader("Content-Type", "application/json"),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
	fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.Equals(readHead(t, app, "owner-1", id).ID, ""))
}

// The second of two signers signs the head the first one made: the same row.
func TestChainHeadHalfSigned(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	coSerial := testSerial(654321, 99)
	id := bundleDocs(t, app, "owner-1", oneDoc())
	gr, err := tc.Post("/api/v1/documents/"+id+"/acl", []byte(`{"serial":"`+coSerial+`"}`),
		tc.WithHeader("Content-Type", "application/json"),
		tc.WithHeader("X-Test-Scopes", scopeGrant),
		tc.WithHeader("X-Test-Sub", "svc:envelope"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(gr.StatusCode(), fasthttp.StatusNoContent))
	fasthttp.ReleaseResponse(gr)

	completeSignature(t, app, "owner-1", "", id, "FIRST", oneDoc())
	head := readHead(t, app, "owner-1", id)
	qt.Assert(t, qt.Equals(head.ID, id))

	second := completeSignature(t, app, "cosigner", coSerial, head.ID, "SECOND", oneDoc())
	qt.Check(t, qt.Equals(second.ContainerID, id))
	qt.Check(t, qt.Equals(readHead(t, app, "owner-1", id).ContentHash, second.ContentHash))
}

func TestChainHeadAfterArchive(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	id := bundleDocs(t, app, "owner-1", oneDoc())
	completeSignature(t, app, "owner-1", "", id, "FIRST", oneDoc())
	before := readHead(t, app, "owner-1", id)
	qt.Assert(t, qt.Equals(before.ID, id))

	status, _ := postFile(t, app, "/api/v1/documents/"+id+"/archived", "archived",
		timestamped(t, readContent(t, app, "owner-1", id)), nil, "owner-1", "")
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))

	after := readHead(t, app, "owner-1", id)
	qt.Check(t, qt.Equals(after.ID, id))
	qt.Check(t, qt.Not(qt.Equals(after.ContentHash, before.ContentHash)))
}

// A container that arrived signed, never signed here, is its own head.
func TestChainHeadUploadedContainer(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	container, err := asice.BuildContainer(oneDoc(),
		[]asice.File{{Name: "s.xml", Data: makeXAdES(t, "THEIRS", oneDoc())}}, nil)
	qt.Assert(t, qt.IsNil(err))
	up := postUpload(t, app, "owner-1", "deal.asice", container)
	qt.Assert(t, qt.Equals(up.StatusCode(), fasthttp.StatusCreated))
	var uploaded response.Ingested
	decode(t, up, &uploaded)
	fasthttp.ReleaseResponse(up)

	head := readHead(t, app, "owner-1", uploaded.ID)
	qt.Check(t, qt.Equals(head.ID, uploaded.ID))
	qt.Check(t, qt.Equals(head.Kind, "container"))
}

func TestChainHeadStrangerSeesNothing(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	id := bundleDocs(t, app, "owner-1", oneDoc())
	completeSignature(t, app, "owner-1", "", id, "FIRST", oneDoc())

	// The same answer as for a document that does not exist.
	qt.Check(t, qt.DeepEquals(readHead(t, app, "mallory", id), readHead(t, app, "mallory", "no-such-id")))
}

// A chain holding a signed PDF and a container answers the PDF.
func TestChainHeadPrefersPdf(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	docs := []asice.File{{Name: "contract.pdf", Data: samplePDF()}}
	id := ingestDoc(t, app, "owner-1", docs[0].Name, docs[0].Data).ID
	status, _ := postFile(t, app, "/api/v1/documents/"+id+"/signed", "signed", fakeSignedPDF, nil, "owner-1", "")
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated))
	completeSignature(t, app, "owner-1", "", id, "FIRST", docs)

	qt.Check(t, qt.Equals(readHead(t, app, "owner-1", id).Kind, "pdf"))
}
