package routes

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/routes/response"
)

var (
	signedFile = asice.File{Name: "a.txt", Data: []byte("the signed file")}
	addedFile  = asice.File{Name: "b.txt", Data: []byte("a file added later")}
)

// containerOf is a container of files with one signature file for every set of
// files a signature was made over, as one that comes from outside.
func containerOf(t *testing.T, files []asice.File, signatures ...[]byte) []byte {
	t.Helper()
	entries := []handEntry{{"mimetype", []byte(asice.MimeType)}}
	for _, f := range files {
		entries = append(entries, handEntry{f.Name, f.Data})
	}
	entries = append(entries, handEntry{"META-INF/manifest.xml", []byte("<manifest/>")})
	for i, s := range signatures {
		entries = append(entries, handEntry{"META-INF/signatures" + string(rune('0'+i)) + ".xml", s})
	}

	return zipByHand(t, entries...)
}

func readAs[T any](t *testing.T, client *azugo.TestApp, path string) T {
	t.Helper()
	status, body, _ := getAs(t, client, path, "owner-1")
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))
	var out T
	qt.Assert(t, qt.IsNil(json.Unmarshal(body, &out)))

	return out
}

func uploadContainer(t *testing.T, client *azugo.TestApp, data []byte) string {
	t.Helper()
	resp := postUpload(t, client, "owner-1", "x.asice", data)
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var out response.Ingested
	decode(t, resp, &out)

	return out.ID
}

// marks is the names of the marked files in each of the answers that list them.
func marks(t *testing.T, client *azugo.TestApp, id string) (document, chain, dataObjects []string) {
	t.Helper()
	base := "/api/v1/documents/" + id
	for _, f := range readAs[response.Document](t, client, base).InnerFiles {
		if f.NotSignedByAll {
			document = append(document, f.Name)
		}
	}
	for _, f := range readAs[response.Chain](t, client, base+"/chain").InnerFiles {
		if f.NotSignedByAll {
			chain = append(chain, f.Name)
		}
	}
	for _, o := range readAs[response.DataObjects](t, client, base+"/data-objects").DataObjects {
		if o.NotSignedByAll {
			dataObjects = append(dataObjects, o.Name)
		}
	}

	return document, chain, dataObjects
}

func TestUploadedContainerMarksTheFilesNotEverySignatureCovers(t *testing.T) {
	both := []asice.File{signedFile, addedFile}
	first := makeXAdES(t, "FIRST", []asice.File{signedFile})
	second := makeXAdES(t, "SECOND", both)
	// withUnknown names the file with a digest that cannot be computed.
	withUnknown := func(f asice.File) []byte {
		return []byte(strings.Replace(string(makeXAdES(t, "THIRD", []asice.File{f})),
			"http://www.w3.org/2001/04/xmlenc#sha256", "urn:example:unknown", 1))
	}

	for _, tt := range []struct {
		name      string
		container []byte
		want      []string
	}{
		{"every file covered", containerOf(t, both, second), nil},
		{"a file no signature covers", containerOf(t, both, first), []string{"b.txt"}},
		{"a file one of two covers", containerOf(t, both, first, second), []string{"b.txt"}},
		{"one names it with a digest that cannot be computed, one not at all", containerOf(t, both, first, withUnknown(addedFile)), []string{"a.txt", "b.txt"}},
		{"both name it, one with a digest that cannot be computed", containerOf(t, both, first, withUnknown(signedFile)), []string{"b.txt"}},
		{"only a digest that cannot be computed", containerOf(t, []asice.File{signedFile}, withUnknown(signedFile)), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newNamesApp(t)

			id := uploadContainer(t, n.client, tt.container)

			document, chain, dataObjects := marks(t, n.client, id)
			qt.Check(t, qt.DeepEquals(document, tt.want))
			qt.Check(t, qt.DeepEquals(chain, tt.want))
			qt.Check(t, qt.DeepEquals(dataObjects, tt.want))
			qt.Check(t, qt.IsTrue(readAs[response.Chain](t, n.client, "/api/v1/documents/"+id+"/chain").HasSignatures))
			qt.Check(t, qt.Equals(n.alarms(), 0))
		})
	}
}

func TestContainerChangedAfterSigningIsRefused(t *testing.T) {
	signature := makeXAdES(t, "FIRST", []asice.File{signedFile, addedFile})
	edited := asice.File{Name: signedFile.Name, Data: []byte("the signed file, edited")}

	for _, tt := range []struct {
		name      string
		container []byte
	}{
		{"a signed file edited", containerOf(t, []asice.File{edited, addedFile}, signature)},
		{"a signed file taken out", containerOf(t, []asice.File{addedFile}, signature)},
	} {
		t.Run(tt.name+", at the upload", func(t *testing.T) {
			n := newNamesApp(t)

			resp := postUpload(t, n.client, "owner-1", "x.asice", tt.container)
			defer fasthttp.ReleaseResponse(resp)

			assertRefused(t, resp.StatusCode(), bodyOf(t, resp),
				fasthttp.StatusUnprocessableEntity, "err:document:malformedUpload")
			qt.Check(t, qt.Equals(*n.added, 0))
			qt.Check(t, qt.Equals(n.alarms(), 1))
			qt.Check(t, qt.Equals(readAs[response.DocumentList](t, n.client, "/api/v1/documents").Count, 0))
		})
		t.Run(tt.name+", already stored", func(t *testing.T) {
			n := newNamesApp(t)
			id := n.storeBehind(t, tt.container, "signed")

			status, body, _ := getAs(t, n.client, "/api/v1/documents/"+id+"/data-objects", "owner-1")

			assertRefused(t, status, body, fasthttp.StatusUnprocessableEntity, "err:document:changedAfterSigning")
			qt.Check(t, qt.Equals(n.alarms(), 1))
		})
	}
}

// An archive names each file twice, in front of its bytes and in the list at its end.
// Where the two differ, one program shows one file and another program another: refused,
// with a security event.
func TestContainerThatReadsTwoWaysIsRefused(t *testing.T) {
	container := containerOf(t, []asice.File{signedFile}, makeXAdES(t, "FIRST", []asice.File{signedFile}))
	at := bytes.Index(container, []byte(signedFile.Name))
	qt.Assert(t, qt.IsTrue(at > 0))
	container[at] ^= 1

	n := newNamesApp(t)
	resp := postUpload(t, n.client, "owner-1", "x.asice", container)
	defer fasthttp.ReleaseResponse(resp)

	assertRefused(t, resp.StatusCode(), bodyOf(t, resp),
		fasthttp.StatusUnprocessableEntity, "err:document:malformedUpload")
	qt.Check(t, qt.Equals(*n.added, 0))
	qt.Check(t, qt.Equals(n.alarms(), 1))
}

// cadesEntries is a container as a program that signs in the CAdES form writes
// it: the signature beside a list of what it covers.
func cadesEntries(manifest string) []handEntry {
	entries := []handEntry{
		{"mimetype", []byte(asice.MimeType)},
		{signedFile.Name, signedFile.Data},
		{"META-INF/signature001.p7s", []byte{0x30, 0x80}},
		{"META-INF/ASiCManifest001.xml", []byte("<ASiCManifest/>")},
	}
	if manifest != "" {
		entries = append(entries, handEntry{"META-INF/manifest.xml", []byte(manifest)})
	}

	return entries
}

var cadesManifests = []struct{ name, manifest string }{
	{"without a manifest.xml", ""},
	{"with a manifest.xml that names the file", `<manifest><file-entry full-path="a.txt" media-type="text/plain"/></manifest>`},
}

// A container signed only in a form this service does not read is kept as an
// ordinary file, so that a signature made here covers it whole and leaves the
// ones inside it as they are.
func TestUploadedContainerSignedInAFormNotReadIsAnOrdinaryFile(t *testing.T) {
	for _, tt := range cadesManifests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNamesApp(t)
			tc := n.client.TestClient()
			uploaded := zipByHand(t, cadesEntries(tt.manifest)...)

			resp := postUpload(t, n.client, "owner-1", "x.asice", uploaded)
			defer fasthttp.ReleaseResponse(resp)
			qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
			var ingested response.Ingested
			decode(t, resp, &ingested)
			qt.Check(t, qt.IsFalse(ingested.HasSignatures))
			base := "/api/v1/documents/" + ingested.ID

			chain := readAs[response.Chain](t, n.client, base+"/chain")
			qt.Check(t, qt.Equals(chain.Kind, "source"))
			qt.Check(t, qt.IsFalse(chain.HasSignatures))
			qt.Check(t, qt.HasLen(chain.InnerFiles, 0))
			status, body, _ := getAs(t, n.client, base+"/data-objects", "owner-1")
			assertRefused(t, status, body, fasthttp.StatusUnprocessableEntity, "err:document:notAContainer")

			whole := []asice.File{{Name: "x.asice", Data: uploaded}}
			fileless := makeFileless(t, buildContainer(t, whole, "FIRST"))
			form, ct := buildMultipart(t, nil, []fileEntry{{"container", "fileless.asice", fileless}})
			signed, err := tc.Post(base+"/complete", form, tc.WithHeader("Content-Type", ct),
				tc.WithHeader("X-Test-Scopes", scopeWrite), tc.WithHeader("X-Test-Sub", "owner-1"))
			qt.Assert(t, qt.IsNil(err))
			defer fasthttp.ReleaseResponse(signed)
			qt.Assert(t, qt.Equals(signed.StatusCode(), fasthttp.StatusCreated))
			var out response.Container
			decode(t, signed, &out)

			objects := readAs[response.DataObjects](t, n.client, "/api/v1/documents/"+out.ContainerID+"/data-objects").DataObjects
			qt.Assert(t, qt.HasLen(objects, 1))
			qt.Check(t, qt.Equals(objects[0].Name, "x.asice"))
			qt.Check(t, qt.Equals(objects[0].ContentHash, ingested.ContentHash))
			qt.Check(t, qt.Equals(n.alarms(), 0))
		})
	}
}

// Signatures of both forms in one container: what the unread ones cover cannot
// be told, so it is not taken.
func TestContainerWithSignaturesOfBothFormsIsRefused(t *testing.T) {
	for _, tt := range cadesManifests {
		mixed := append(cadesEntries(tt.manifest),
			handEntry{"META-INF/signatures0.xml", makeXAdES(t, "FIRST", []asice.File{signedFile})})

		t.Run(tt.name+", at the upload", func(t *testing.T) {
			n := newNamesApp(t)

			resp := postUpload(t, n.client, "owner-1", "x.asice", zipByHand(t, mixed...))
			defer fasthttp.ReleaseResponse(resp)

			assertRefused(t, resp.StatusCode(), bodyOf(t, resp),
				fasthttp.StatusUnprocessableEntity, "err:document:malformedUpload")
			qt.Check(t, qt.Equals(*n.added, 0))
			qt.Check(t, qt.Equals(n.alarms(), 1))
			qt.Check(t, qt.Equals(readAs[response.DocumentList](t, n.client, "/api/v1/documents").Count, 0))
		})
		t.Run(tt.name+", already stored", func(t *testing.T) {
			n := newNamesApp(t)
			id := n.storeBehind(t, zipByHand(t, mixed...), "signed")

			status, body, _ := getAs(t, n.client, "/api/v1/documents/"+id+"/data-objects", "owner-1")

			assertRefused(t, status, body, fasthttp.StatusUnprocessableEntity, "err:document:changedAfterSigning")
			qt.Check(t, qt.Equals(n.alarms(), 1))
		})
	}
}

// A container that arrives without a signature is not shown as signed, stays as
// it is, and takes its first signature here.
func TestUploadedContainerWithoutASignatureIsSignedHere(t *testing.T) {
	n := newNamesApp(t)
	tc := n.client.TestClient()
	files := []asice.File{signedFile, addedFile}
	unsigned, err := asice.BuildUnsigned(files)
	qt.Assert(t, qt.IsNil(err))
	id := uploadContainer(t, n.client, unsigned)
	base := "/api/v1/documents/" + id

	document, chain, dataObjects := marks(t, n.client, id)
	qt.Check(t, qt.HasLen(document, 0))
	qt.Check(t, qt.HasLen(chain, 0))
	qt.Check(t, qt.HasLen(dataObjects, 0))
	before := readAs[response.Chain](t, n.client, base+"/chain")
	qt.Check(t, qt.IsFalse(before.HasSignatures))
	qt.Check(t, qt.IsFalse(before.PlatformSigned))
	qt.Check(t, qt.Equals(before.Status, "signed"))
	listed := readAs[response.ChainList](t, n.client, "/api/v1/documents?view=chains")
	qt.Assert(t, qt.HasLen(listed.Chains, 1))
	qt.Check(t, qt.IsFalse(listed.Chains[0].HasSignatures))
	// No signed head: whoever signs takes the root.
	qt.Check(t, qt.Equals(readAs[response.ChainHead](t, n.client, base+"/head").ID, ""))

	resp, err := tc.Post(base+"/rebundle", []byte(`{"entries":[{"name":"a.txt"}]}`),
		tc.WithHeader("Content-Type", "application/json"),
		tc.WithHeader("X-Test-Scopes", scopeWrite), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	assertRefused(t, resp.StatusCode(), bodyOf(t, resp), fasthttp.StatusUnprocessableEntity, "err:document:notBundleable")
	fasthttp.ReleaseResponse(resp)

	fileless := makeFileless(t, buildContainer(t, files, "FIRST"))
	body, ct := buildMultipart(t, nil, []fileEntry{{"container", "fileless.asice", fileless}})
	resp, err = tc.Post(base+"/complete", body, tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var out response.Container
	decode(t, resp, &out)
	qt.Check(t, qt.Equals(out.ContainerID, id))

	after := readAs[response.Chain](t, n.client, base+"/chain")
	qt.Check(t, qt.IsTrue(after.HasSignatures))
	qt.Check(t, qt.IsTrue(after.PlatformSigned))
	qt.Check(t, qt.Equals(readAs[response.ChainHead](t, n.client, base+"/head").ID, id))
	document, chain, dataObjects = marks(t, n.client, id)
	qt.Check(t, qt.HasLen(document, 0))
	qt.Check(t, qt.HasLen(chain, 0))
	qt.Check(t, qt.HasLen(dataObjects, 0))
}
