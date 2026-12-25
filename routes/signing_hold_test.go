package routes

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/routes/response"
)

const (
	holderFirst  = "signing-first-7Q2"
	holderSecond = "signing-second-9K4"
)

// postAs posts a JSON body and answers the status and the raw body.
func postAs(t *testing.T, app *azugo.TestApp, scope, path, body string) (int, string) {
	t.Helper()
	tc := app.TestClient()
	resp, err := tc.Post(path, []byte(body),
		tc.WithHeader("Content-Type", "application/json"),
		tc.WithHeader("X-Test-Scopes", scope),
		tc.WithHeader("X-Test-Sub", "svc:envelope"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	return resp.StatusCode(), strings.TrimSpace(string(bodyOf(t, resp)))
}

// readAsOwner reads a path as the document's owner and answers the status and
// the raw body.
func readAsOwner(t *testing.T, app *azugo.TestApp, path string) (int, string) {
	t.Helper()
	tc := app.TestClient()
	resp, err := tc.Get(path,
		tc.WithHeader("X-Test-Scopes", scopeRead),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	return resp.StatusCode(), string(bodyOf(t, resp))
}

// signedChain is a source document with a signed head stored on it.
func signedChain(t *testing.T, app *azugo.TestApp) (srcID, signedID string) {
	t.Helper()
	tc := app.TestClient()
	srcID = ingestDoc(t, app, "owner-1", "contract.pdf", samplePDF()).ID
	body, ct := buildMultipart(t, map[string]string{"mime": "application/pdf"},
		[]fileEntry{{"signed", "contract.pdf", fakeSignedPDF}})
	resp, err := tc.Post("/api/v1/documents/"+srcID+"/signed", body,
		tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite),
		tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var signed response.SignedDocument
	decode(t, resp, &signed)

	return srcID, signed.SignedDocumentID
}

// holdRefusal is what the refusal of a hold says beyond its status.
type holdRefusal struct {
	Code   string  `json:"code"`
	Holder *string `json:"holder"`
	HeldAt *string `json:"heldAt"`
}

// A chain is out in one signing at a time: another is refused and told which
// holds it and since when, cannot open the document by releasing, and only the
// holder's release lets the chain go. The holder-less unfreeze opens the result
// and leaves the holder standing. No other answer names the holder.
func TestSigningHoldBelongsToItsHolder(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	srcID, signedID := signedChain(t, app)
	base := "/api/v1/documents/" + srcID
	content := "/api/v1/documents/" + signedID + "/content"

	hold := func(holder string) (int, string) {
		return postAs(t, app, scopeGrant, base+"/signing-hold", `{"holder":"`+holder+`","freeze":true}`)
	}
	release := func(holder string) (int, string) {
		return postAs(t, app, scopeGrant, base+"/signing-release", `{"holder":"`+holder+`"}`)
	}
	contentStatus := func() int {
		status, _ := readAsOwner(t, app, content)

		return status
	}

	status, body := hold(holderFirst)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Assert(t, qt.Equals(body, `{"held":true}`))
	qt.Check(t, qt.Equals(contentStatus(), fasthttp.StatusConflict))

	// The same holder again.
	status, body = hold(holderFirst)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.Equals(body, `{"held":true}`))

	// Another signing, naming the signed head of the same chain.
	status, body = postAs(t, app, scopeGrant, "/api/v1/documents/"+signedID+"/signing-hold",
		`{"holder":"`+holderSecond+`","freeze":true}`)
	qt.Check(t, qt.Equals(status, fasthttp.StatusConflict))
	var refusal holdRefusal
	qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(body), &refusal)))
	qt.Check(t, qt.Equals(refusal.Code, "err:document:inAnotherSigning"))
	qt.Assert(t, qt.IsNotNil(refusal.Holder))
	qt.Check(t, qt.Equals(*refusal.Holder, holderFirst))
	qt.Assert(t, qt.IsNotNil(refusal.HeldAt))
	heldAt, err := time.Parse(time.RFC3339, *refusal.HeldAt)
	qt.Assert(t, qt.IsNil(err))

	// A release that names another instant means an earlier hold and changes nothing;
	// the instant the refusal gave ends the hold, which is then taken again.
	releaseOf := func(at string) string {
		status, body := postAs(t, app, scopeGrant, base+"/signing-release", `{"holder":"`+holderFirst+`","heldAt":"`+at+`"}`)
		qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))

		return body
	}
	qt.Check(t, qt.Equals(releaseOf(heldAt.Add(-time.Microsecond).Format(time.RFC3339Nano)), `{"released":false}`))
	qt.Check(t, qt.Equals(contentStatus(), fasthttp.StatusConflict))
	qt.Check(t, qt.Equals(releaseOf(*refusal.HeldAt), `{"released":true}`))
	status, _ = hold(holderFirst)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.IsTrue(time.Since(heldAt) < time.Minute))

	for _, request := range []string{
		`{"holder":"` + holderSecond + `"}`,
		`{"holder":"` + holderSecond + `","unnamed":true}`,
	} {
		status, body = postAs(t, app, scopeGrant, base+"/signing-release", request)
		qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
		qt.Check(t, qt.Equals(body, `{"released":false}`))
		qt.Check(t, qt.Equals(contentStatus(), fasthttp.StatusConflict))
	}

	// The holder-less unfreeze opens the result; the chain is still held.
	status, _ = postAs(t, app, scopeGrant, base+"/result-freeze", `{"frozen":false}`)
	qt.Check(t, qt.Equals(status, fasthttp.StatusNoContent))
	qt.Check(t, qt.Equals(contentStatus(), fasthttp.StatusOK))
	status, body = hold(holderSecond)
	qt.Check(t, qt.Equals(status, fasthttp.StatusConflict))
	qt.Check(t, qt.StringContains(body, `"holder":"`+holderFirst+`"`))

	// No read of the document says who holds it.
	for _, path := range []string{
		base,
		base + "/chain",
		"/api/v1/documents/" + signedID,
		"/api/v1/documents",
		"/api/v1/documents?view=chains",
	} {
		status, body = readAsOwner(t, app, path)
		qt.Check(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%s", path))
		qt.Check(t, qt.Not(qt.StringContains(body, holderFirst)), qt.Commentf("%s", path))
	}

	status, body = release(holderFirst)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.Equals(body, `{"released":true}`))
	qt.Check(t, qt.Equals(contentStatus(), fasthttp.StatusOK))

	// Free again: the other signing gets it.
	status, _ = hold(holderSecond)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
}

// A further round takes the chain without locking the earlier result.
func TestSigningHoldWithoutFreezeLeavesTheResultReadable(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	srcID, signedID := signedChain(t, app)
	base := "/api/v1/documents/" + srcID

	status, _ := postAs(t, app, scopeGrant, base+"/signing-hold", `{"holder":"`+holderFirst+`","freeze":false}`)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))

	status, _ = readAsOwner(t, app, "/api/v1/documents/"+signedID+"/content")
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))

	status, _ = postAs(t, app, scopeGrant, base+"/signing-hold", `{"holder":"`+holderSecond+`","freeze":false}`)
	qt.Check(t, qt.Equals(status, fasthttp.StatusConflict))
}

// A result that is frozen with nobody named cannot be told apart from another
// signing's, so a hold is refused, with no holder to tell, until an unfreeze or a
// release that says unnamed opens it.
func TestSigningHoldRefusesAFreezeNobodyIsNamedFor(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	srcID, signedID := signedChain(t, app)
	base := "/api/v1/documents/" + srcID

	status, _ := postAs(t, app, scopeGrant, base+"/result-freeze", `{"frozen":true}`)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusNoContent))

	status, body := postAs(t, app, scopeGrant, base+"/signing-hold", `{"holder":"`+holderFirst+`","freeze":false}`)
	qt.Check(t, qt.Equals(status, fasthttp.StatusConflict))
	qt.Check(t, qt.StringContains(body, `"err:document:inAnotherSigning"`))
	qt.Check(t, qt.Not(qt.StringContains(body, `"holder"`)))
	qt.Check(t, qt.Not(qt.StringContains(body, `"heldAt"`)))

	status, body = postAs(t, app, scopeGrant, base+"/signing-release", `{"holder":"`+holderFirst+`"}`)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.Equals(body, `{"released":false}`))
	status, _ = readAsOwner(t, app, "/api/v1/documents/"+signedID+"/content")
	qt.Check(t, qt.Equals(status, fasthttp.StatusConflict))

	status, body = postAs(t, app, scopeGrant, base+"/signing-release",
		`{"holder":"`+holderFirst+`","unnamed":true}`)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.Equals(body, `{"released":true}`))

	status, _ = readAsOwner(t, app, "/api/v1/documents/"+signedID+"/content")
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
}

// A document that is out for signing is neither edited nor absorbed into a
// bundle; once it is let go, both work.
func TestHeldDocumentCannotBeChanged(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	write := func(path, body string) (int, string) {
		tc := app.TestClient()
		resp, err := tc.Post(path, []byte(body),
			tc.WithHeader("Content-Type", "application/json"),
			tc.WithHeader("X-Test-Scopes", scopeWrite),
			tc.WithHeader("X-Test-Sub", "owner-1"))
		qt.Assert(t, qt.IsNil(err))
		defer fasthttp.ReleaseResponse(resp)

		return resp.StatusCode(), string(bodyOf(t, resp))
	}

	first := ingestDoc(t, app, "owner-1", "a.txt", []byte("alpha")).ID
	status, body := write("/api/v1/documents/bundle", `{"sourceIds":["`+first+`"],"filename":"set.asice"}`)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated), qt.Commentf("%s", body))
	var bundle response.Document
	qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(body), &bundle)))
	loose := ingestDoc(t, app, "owner-1", "b.txt", []byte("beta")).ID

	rebundlePath := "/api/v1/documents/" + bundle.ID + "/rebundle"
	rebundle := `{"entries":[{"name":"a.txt"},{"sourceId":"` + loose + `"}]}`
	refused := func(path, request string) {
		status, body := write(path, request)
		qt.Check(t, qt.Equals(status, fasthttp.StatusConflict), qt.Commentf("%s", path))
		qt.Check(t, qt.StringContains(body, `"err:document:outForSigning"`))
		qt.Check(t, qt.StringContains(body, `"Document is out for signing"`))
		qt.Check(t, qt.Not(qt.StringContains(body, holderFirst)))
	}
	signing := func(id, action, request string) {
		status, _ := postAs(t, app, scopeGrant, "/api/v1/documents/"+id+"/signing-"+action, request)
		qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))
	}
	hold := `{"holder":"` + holderFirst + `","freeze":true}`
	release := `{"holder":"` + holderFirst + `"}`

	// The bundle is out: no edit.
	signing(bundle.ID, "hold", hold)
	refused(rebundlePath, rebundle)
	signing(bundle.ID, "release", release)

	// A loose source is out: it is absorbed neither way.
	signing(loose, "hold", hold)
	refused(rebundlePath, rebundle)
	refused("/api/v1/documents/bundle", `{"sourceIds":["`+loose+`"],"filename":"other.asice"}`)
	status, _ = readAsOwner(t, app, "/api/v1/documents/"+loose)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
	signing(loose, "release", release)

	status, body = write(rebundlePath, rebundle)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%s", body))
}

// A freeze request that says nothing about frozen is refused as invalid.
func TestResultFreezeWithoutFrozenIsInvalid(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	id := ingestDoc(t, app, "owner-1", "contract.pdf", samplePDF()).ID
	status, _ := postAs(t, app, scopeGrant, "/api/v1/documents/"+id+"/result-freeze", `{}`)
	qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity))
}

// Both routes ask the grant scope, a holder of 1 to 64 characters and a document
// that exists; the hold also asks to be told whether to freeze.
func TestSigningHoldRoutesRefusals(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()

	id := ingestDoc(t, app, "owner-1", "contract.pdf", samplePDF()).ID
	holdPath := "/api/v1/documents/" + id + "/signing-hold"
	releasePath := "/api/v1/documents/" + id + "/signing-release"
	long := strings.Repeat("h", 65)

	for _, scope := range []string{scopeRead, scopeWrite} {
		status, _ := postAs(t, app, scope, holdPath, `{"holder":"`+holderFirst+`","freeze":true}`)
		qt.Check(t, qt.Equals(status, fasthttp.StatusForbidden), qt.Commentf("%s", scope))
		status, _ = postAs(t, app, scope, releasePath, `{"holder":"`+holderFirst+`"}`)
		qt.Check(t, qt.Equals(status, fasthttp.StatusForbidden), qt.Commentf("%s", scope))
	}

	for _, c := range []struct{ path, body string }{
		{holdPath, `{"holder":"","freeze":true}`},
		{holdPath, `{"holder":"` + long + `","freeze":true}`},
		{holdPath, `{"freeze":true}`},
		{holdPath, `{"holder":"` + holderFirst + `"}`},
		{releasePath, `{"holder":""}`},
		{releasePath, `{"holder":"` + long + `"}`},
		{releasePath, `{}`},
	} {
		status, _ := postAs(t, app, scopeGrant, c.path, c.body)
		qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity), qt.Commentf("%s %s", c.path, c.body))
	}

	// Nothing above took the chain; 64 characters is a holder.
	status, _ := postAs(t, app, scopeGrant, holdPath, `{"holder":"`+long[:64]+`","freeze":true}`)
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))

	status, _ = postAs(t, app, scopeGrant, "/api/v1/documents/no-such-id/signing-hold", `{"holder":"a","freeze":true}`)
	qt.Check(t, qt.Equals(status, fasthttp.StatusNotFound))
	status, _ = postAs(t, app, scopeGrant, "/api/v1/documents/no-such-id/signing-release", `{"holder":"a"}`)
	qt.Check(t, qt.Equals(status, fasthttp.StatusNotFound))
}
