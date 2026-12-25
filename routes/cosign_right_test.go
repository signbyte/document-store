package routes

import (
	"context"
	"strings"
	"testing"

	"azugo.io/azugo"
	asice "github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	api "github.com/signbyte/document-store"
	"github.com/signbyte/document-store/routes/response"
	"github.com/signbyte/document-store/store"
)

// postStoreBack posts one file to a store-back route as the given person.
func postStoreBack(t *testing.T, app *azugo.TestApp, path, field string, data []byte, sub, serial string) *fasthttp.Response {
	t.Helper()
	tc := app.TestClient()
	body, ct := buildMultipart(t, nil, []fileEntry{{field, "signed.bin", data}})
	resp, err := tc.Post(path, body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", sub),
		tc.WithHeader("X-Test-Serial", serial))
	qt.Assert(t, qt.IsNil(err))

	return resp
}

// grantReadOnly gives the identity code the right to read a chain and no more.
func grantReadOnly(t *testing.T, app *azugo.TestApp, id, serial string) {
	t.Helper()
	tc := app.TestClient()
	resp, err := tc.Post("/api/v1/documents/"+id+"/acl",
		[]byte(`{"serial":"`+serial+`","rights":["read"]}`),
		tc.WithHeader("Content-Type", "application/json"),
		tc.WithHeader("X-Test-Scopes", scopeGrant),
		tc.WithHeader("X-Test-Sub", "svc:envelope"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusNoContent))
}

func checkNotCosigner(t *testing.T, resp *fasthttp.Response) {
	t.Helper()
	defer fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusForbidden))
	qt.Check(t, qt.IsTrue(strings.Contains(string(bodyOf(t, resp)), "err:document:forbidden")),
		qt.Commentf("%s", bodyOf(t, resp)))
}

// A person who may only read a source cannot store its first signed form.
func TestReaderCannotStoreTheFirstSignature(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	docs := []asice.File{{Name: "deal.txt", Data: []byte("to be signed")}}
	id := ingestDoc(t, app, "owner-1", "deal.txt", docs[0].Data).ID
	grantReadOnly(t, app, id, invitedSerial)

	fileless := makeFileless(t, buildContainer(t, docs, "SIG1"))
	checkNotCosigner(t, postStoreBack(t, app, "/api/v1/documents/"+id+"/complete", "container", fileless, "reader", invitedSerial))
	checkNotCosigner(t, postStoreBack(t, app, "/api/v1/documents/"+id+"/signed", "signed", fakeSignedPDF, "reader", invitedSerial))

	// Nothing was stored: the owner still finds no signed form.
	owner := postStoreBack(t, app, "/api/v1/documents/"+id+"/complete", "container", fileless, "owner-1", "")
	defer fasthttp.ReleaseResponse(owner)
	qt.Check(t, qt.Equals(owner.StatusCode(), fasthttp.StatusCreated))
}

// A person who may only read a signed document cannot replace it: not with a
// co-signature, an added signature or an archive-timestamped form.
func TestReaderCannotReplaceASignedDocument(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	docs := sampleDocs()
	id := assembleContainer(t, app, "owner-1", docs, "SIG1")
	grantReadOnly(t, app, id, invitedSerial)
	before := contentOf(t, app, id, "owner-1")

	second := makeFileless(t, buildContainer(t, docs, "SIG2"))
	checkNotCosigner(t, postStoreBack(t, app, "/api/v1/documents/"+id+"/complete", "container", second, "reader", invitedSerial))
	checkNotCosigner(t, postStoreBack(t, app, "/api/v1/documents/"+id+"/add-signature", "signature",
		makeXAdES(t, "SIG3", docs), "reader", invitedSerial))
	checkNotCosigner(t, postStoreBack(t, app, "/api/v1/documents/"+id+"/archived", "archived", before, "reader", invitedSerial))

	qt.Check(t, qt.Equals(string(contentOf(t, app, id, "owner-1")), string(before)))
}

// A product holds its documents to read and release them; signing is a person's
// act. It is refused before anything is written, not told afterwards that the file
// it has just stored does not exist.
func TestProductCannotStoreASignedFileOnItsDocument(t *testing.T) {
	a := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(a)))
	app := azugo.NewTestApp(a.App)
	app.Start(t)
	defer app.Stop()

	resp := upload(t, app, scopeAll, productClient, testOrg, map[string]string{"retention_class": "durable"})
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var ing response.Ingested
	decode(t, resp, &ing)
	fasthttp.ReleaseResponse(resp)

	tc := app.TestClient()
	body, ct := buildMultipart(t, nil, []fileEntry{{"signed", "signed.pdf", fakeSignedPDF}})
	got, err := tc.Post("/api/v1/documents/"+ing.ID+"/signed", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", productClient),
		tc.WithHeader("X-Test-Tenant", testOrg))
	qt.Assert(t, qt.IsNil(err))
	checkNotCosigner(t, got)

	_, err = a.Store().GetLatestSignedPdfByChain(context.Background(), ing.ID,
		store.Caller{Product: productOwner + testOrg, Tenant: testOrg})
	qt.Check(t, qt.ErrorIs(err, store.ErrNotFound))
}
