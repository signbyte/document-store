package routes

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // the digest that has to be refused
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	asice "github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/audit"
)

// overBoundXAdES is a signature file with more XML elements than are read,
// small once packed.
func overBoundXAdES(t *testing.T, docs []asice.File) []byte {
	t.Helper()
	const end = "</asic:XAdESSignatures>"
	sig := string(makeXAdES(t, "MANY", docs))

	return []byte(strings.Replace(sig, end, strings.Repeat("<a/>", 110_000)+end, 1))
}

// sha1XAdES is a signature file that names its files by SHA-1.
func sha1XAdES(t *testing.T, id string, docs []asice.File) []byte {
	t.Helper()
	sig := string(makeXAdES(t, id, docs))
	for _, d := range docs {
		sum := sha1.Sum(d.Data) //nolint:gosec // the digest that has to be refused
		old := `http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>` + sha256b64(d.Data)
		qt.Assert(t, qt.StringContains(sig, old))
		sig = strings.Replace(sig, old, `http://www.w3.org/2000/09/xmldsig#sha1"/><ds:DigestValue>`+
			base64.StdEncoding.EncodeToString(sum[:]), 1)
	}

	return []byte(sig)
}

func (n *namesApp) eventsOf(kind string) int {
	count := 0
	for _, ev := range n.sink.events {
		if ev.EventType == kind {
			count++
		}
	}

	return count
}

// blankSigningForm is a one-page PDF form with a place to sign that nobody has
// signed.
func blankSigningForm() []byte {
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
		"<< /FT /Sig /T (s) /Type /Annot /Subtype /Widget /Rect [10 10 200 60] /F 4 /P 3 0 R >>",
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	offsets := make([]int, 0, len(objs))
	for i, o := range objs {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)

	return b.Bytes()
}

func TestUploadOfABlankSigningFormIsNotSigned(t *testing.T) {
	n := newNamesApp(t)
	form := blankSigningForm()

	resp := postUpload(t, n.client, "owner-1", "form.pdf", form)
	defer fasthttp.ReleaseResponse(resp)

	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	body := string(bodyOf(t, resp))
	qt.Check(t, qt.StringContains(body, `"hasSignatures":false`))
}

func TestUploadOfAContainerWithTooMuchXMLIsRefused(t *testing.T) {
	n := newNamesApp(t)
	data := containerOf(t, []asice.File{signedFile}, overBoundXAdES(t, []asice.File{signedFile}))
	qt.Assert(t, qt.IsTrue(len(data) < 64<<10))

	started := time.Now()
	resp := postUpload(t, n.client, "owner-1", "x.asice", data)
	defer fasthttp.ReleaseResponse(resp)

	assertRefused(t, resp.StatusCode(), bodyOf(t, resp), fasthttp.StatusRequestEntityTooLarge, "err:document:fileTooLarge")
	qt.Check(t, qt.IsTrue(time.Since(started) < 10*time.Second))
	qt.Check(t, qt.Equals(*n.added, 0))
}

// A container stored before the bound is told as too large by the roads that
// read its signatures, and it is not an integrity fault.
func TestStoredContainerWithTooMuchXMLIsToldAsTooLarge(t *testing.T) {
	n := newNamesApp(t)
	docs := []asice.File{signedFile}
	id := n.storeBehind(t, containerOf(t, docs, overBoundXAdES(t, docs)), "signed")
	before := *n.added

	status, body, _ := getAs(t, n.client, "/api/v1/documents/"+id+"/data-objects", "owner-1")
	assertRefused(t, status, body, fasthttp.StatusRequestEntityTooLarge, "err:document:fileTooLarge")

	status, body = postFile(t, n.client, "/api/v1/documents/"+id+"/add-signature", "signature",
		makeXAdES(t, "NEW", docs), nil, "owner-1", "")
	assertRefused(t, status, body, fasthttp.StatusRequestEntityTooLarge, "err:document:fileTooLarge")

	status, body = postFile(t, n.client, "/api/v1/documents/"+id+"/complete", "container",
		containerOf(t, nil, makeXAdES(t, "NEW", docs)), nil, "owner-1", "")
	assertRefused(t, status, body, fasthttp.StatusRequestEntityTooLarge, "err:document:fileTooLarge")

	// An original is handed out by name without its signatures being read.
	status, _, _ = getAs(t, n.client, "/api/v1/documents/"+id+"/data-objects/a.txt", "owner-1")
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))

	qt.Check(t, qt.Equals(n.alarms(), 0))
	qt.Check(t, qt.Equals(*n.added, before))
}

// A signature made with SHA-1, or with too much XML, is refused on every road
// that adds one: nothing is stored, and it is not an integrity fault.
func TestNewSignatureThatIsNotTakenIsRefused(t *testing.T) {
	docs := []asice.File{signedFile}
	signatures := []struct {
		name   string
		sig    func(*testing.T) []byte
		status int
		code   string
		says   string
	}{
		{"SHA-1", func(t *testing.T) []byte { return sha1XAdES(t, "OLD", docs) },
			fasthttp.StatusUnprocessableEntity, "err:document:packagingFailed", "SHA-1"},
		{"too much XML", func(t *testing.T) []byte { return overBoundXAdES(t, docs) },
			fasthttp.StatusRequestEntityTooLarge, "err:document:fileTooLarge", "File too large"},
	}

	for _, s := range signatures {
		t.Run(s.name, func(t *testing.T) {
			n := newNamesApp(t)
			source := uploadFile(t, n.client, signedFile)
			container := assembleContainer(t, n.client, "owner-1", docs, "GOOD")
			held := contentOf(t, n.client, container, "owner-1")
			before := *n.added

			roads := []struct {
				name, path, field string
				data              []byte
			}{
				{"first signature", source + "/complete", "container", containerOf(t, nil, s.sig(t))},
				{"co-signature", container + "/complete", "container", containerOf(t, nil, s.sig(t))},
				{"added signature", container + "/add-signature", "signature", s.sig(t)},
			}
			for _, road := range roads {
				status, body := postFile(t, n.client, "/api/v1/documents/"+road.path, road.field, road.data,
					nil, "owner-1", "")
				qt.Check(t, qt.Equals(status, s.status), qt.Commentf("%s: %s", road.name, body))
				qt.Check(t, qt.StringContains(string(body), s.code), qt.Commentf("%s", road.name))
				qt.Check(t, qt.StringContains(string(body), s.says), qt.Commentf("%s", road.name))
			}

			status, body := assembleOf(t, n, docs, s.sig(t))
			qt.Check(t, qt.Equals(status, s.status), qt.Commentf("assemble: %s", body))
			qt.Check(t, qt.StringContains(string(body), s.code))

			qt.Check(t, qt.Equals(*n.added, before))
			qt.Check(t, qt.Equals(n.eventsOf(audit.EventIntegrityFailure), 0))
			qt.Check(t, qt.DeepEquals(contentOf(t, n.client, container, "owner-1"), held))

			status, answer, _ := getAs(t, n.client, "/api/v1/documents/"+source+"/head", "owner-1")
			qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
			qt.Check(t, qt.Not(qt.StringContains(string(answer), "container")))
		})
	}
}

func assembleOf(t *testing.T, n *namesApp, docs []asice.File, signature []byte) (int, []byte) {
	t.Helper()
	files := make([]fileEntry, 0, len(docs)+1)
	for _, d := range docs {
		files = append(files, fileEntry{"documents", d.Name, d.Data})
	}
	files = append(files, fileEntry{"signatures", "sig.xml", signature})
	body, ct := buildMultipart(t, nil, files)

	tc := n.client.TestClient()
	resp, err := tc.Post("/api/v1/documents/assemble", body, tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	return resp.StatusCode(), append([]byte(nil), bodyOf(t, resp)...)
}
