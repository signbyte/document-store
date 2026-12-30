package routes

import (
	"bytes"
	"encoding/json"
	"testing"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/routes/response"
)

// holding is a signed container with a file that its signature does not cover,
// whole one whose signature covers every file.
func holding(t *testing.T) []byte {
	t.Helper()

	return containerOf(t, []asice.File{signedFile, addedFile}, makeXAdES(t, "INNER", []asice.File{signedFile}))
}

func whole(t *testing.T) []byte {
	t.Helper()
	both := []asice.File{signedFile, addedFile}

	return containerOf(t, both, makeXAdES(t, "INNER", both))
}

func uploadFile(t *testing.T, client *azugo.TestApp, f asice.File) string {
	t.Helper()
	resp := postUpload(t, client, "owner-1", f.Name, f.Data)
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var out response.Ingested
	decode(t, resp, &out)

	return out.ID
}

// bundled puts the files together as a person does who gathers them here.
func bundled(t *testing.T, client *azugo.TestApp, files ...asice.File) string {
	t.Helper()
	ids := make([]string, len(files))
	for i, f := range files {
		ids[i] = uploadFile(t, client, f)
	}
	body, err := json.Marshal(map[string]any{"sourceIds": ids})
	qt.Assert(t, qt.IsNil(err))
	status, answer := postJSON(t, client, "/api/v1/documents/bundle", string(body))
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated))
	var doc response.Document
	qt.Assert(t, qt.IsNil(json.Unmarshal(answer, &doc)))

	return doc.ID
}

func rebundled(t *testing.T, client *azugo.TestApp, id string, entries ...map[string]string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"entries": entries})
	qt.Assert(t, qt.IsNil(err))
	status, _ := postJSON(t, client, "/api/v1/documents/"+id+"/rebundle", string(body))
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))
}

// assertMarks compares the marked files in every answer that lists files, and
// which of them are marked for what is inside.
func assertMarks(t *testing.T, client *azugo.TestApp, id string, marked, inside []string) {
	t.Helper()
	document, chain, dataObjects := marks(t, client, id)
	qt.Check(t, qt.DeepEquals(document, marked))
	qt.Check(t, qt.DeepEquals(chain, marked))
	qt.Check(t, qt.DeepEquals(dataObjects, marked))

	names := func(files []response.InnerFile) []string {
		var held []string
		for _, f := range files {
			if f.HoldsUnsignedFile {
				held = append(held, f.Name)
			}
		}

		return held
	}
	base := "/api/v1/documents/" + id
	qt.Check(t, qt.DeepEquals(names(readAs[response.Document](t, client, base).InnerFiles), inside))
	qt.Check(t, qt.DeepEquals(names(readAs[response.Chain](t, client, base+"/chain").InnerFiles), inside))
}

func loose(name string) asice.File {
	return asice.File{Name: name, Data: []byte("the text of " + name)}
}

// Files gathered here have no signature yet and are not marked, whenever they were
// added. A signed container among them is, when a file in it is not covered by
// everybody who signed it.
func TestGatheredFilesMarkAContainerThatHoldsAnUnsignedFile(t *testing.T) {
	unsigned, err := asice.BuildUnsigned([]asice.File{signedFile, addedFile})
	qt.Assert(t, qt.IsNil(err))
	both := []asice.File{signedFile, addedFile}
	oneOfTwo := containerOf(t, both, makeXAdES(t, "FIRST", both), makeXAdES(t, "SECOND", []asice.File{signedFile}))
	annex := loose("annex.txt")

	for _, tt := range []struct {
		name  string
		files []asice.File
		want  []string
	}{
		{"files nobody has signed", []asice.File{loose("1.txt"), loose("2.txt"), loose("3.txt"), loose("4.txt")}, nil},
		{"a container with a file no signature covers", []asice.File{{Name: "c.asice", Data: holding(t)}, annex}, []string{"c.asice"}},
		{"a container with a file one of two covers", []asice.File{annex, {Name: "c.edoc", Data: oneOfTwo}}, []string{"c.edoc"}},
		{"told by what it is, not by its name", []asice.File{{Name: "c.zip", Data: holding(t)}, annex}, []string{"c.zip"}},
		{"a container signed whole", []asice.File{{Name: "d.asice", Data: whole(t)}, annex}, nil},
		{"a container nobody signed", []asice.File{{Name: "u.asice", Data: unsigned}, annex}, nil},
		{"one of each", []asice.File{{Name: "d.asice", Data: whole(t)}, {Name: "c.asice", Data: holding(t)}}, []string{"c.asice"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newNamesApp(t)

			id := bundled(t, n.client, tt.files...)

			assertMarks(t, n.client, id, tt.want, tt.want)
			qt.Check(t, qt.Equals(n.alarms(), 0))
		})
	}
}

// The marks follow the set while it is changed.
func TestMarksFollowTheGatheredFiles(t *testing.T) {
	n := newNamesApp(t)
	id := bundled(t, n.client, loose("1.txt"), loose("2.txt"))

	later := uploadFile(t, n.client, loose("3.txt"))
	rebundled(t, n.client, id, map[string]string{"name": "1.txt"}, map[string]string{"name": "2.txt"}, map[string]string{"sourceId": later})
	assertMarks(t, n.client, id, nil, nil)

	c := uploadFile(t, n.client, asice.File{Name: "c.asice", Data: holding(t)})
	rebundled(t, n.client, id, map[string]string{"name": "1.txt"}, map[string]string{"sourceId": c})
	assertMarks(t, n.client, id, []string{"c.asice"}, []string{"c.asice"})

	rebundled(t, n.client, id, map[string]string{"name": "c.asice"}, map[string]string{"name": "1.txt"})
	assertMarks(t, n.client, id, []string{"c.asice"}, []string{"c.asice"})

	rebundled(t, n.client, id, map[string]string{"name": "1.txt"})
	assertMarks(t, n.client, id, nil, nil)
}

// A signature made here covers the inner container whole. The file in it that
// not everybody signed stays what it is, and the next signer is told as well.
func TestMarkOfAnInnerContainerStaysAfterASignature(t *testing.T) {
	n := newNamesApp(t)
	tc := n.client.TestClient()
	files := []asice.File{{Name: "c.asice", Data: holding(t)}, loose("annex.txt")}
	id := bundled(t, n.client, files...)

	form, ct := buildMultipart(t, nil, []fileEntry{{"container", "fileless.asice", makeFileless(t, buildContainer(t, files, "OURS"))}})
	resp, err := tc.Post("/api/v1/documents/"+id+"/complete", form, tc.WithHeader("Content-Type", ct),
		tc.WithHeader("X-Test-Scopes", scopeWrite), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
	var out response.Container
	decode(t, resp, &out)

	qt.Check(t, qt.IsTrue(readAs[response.Chain](t, n.client, "/api/v1/documents/"+out.ContainerID+"/chain").HasSignatures))
	assertMarks(t, n.client, out.ContainerID, []string{"c.asice"}, []string{"c.asice"})
}

// What an uploaded container holds comes from elsewhere, and any of it may be a
// container too.
func TestUploadedContainerIsLookedIntoOneLevelDeep(t *testing.T) {
	c := asice.File{Name: "c.asice", Data: holding(t)}
	d := asice.File{Name: "d.asice", Data: whole(t)}
	text := loose("text.txt")
	of := func(data []byte) []asice.File { return []asice.File{{Name: "c.asice", Data: data}, text} }

	edited := asice.File{Name: signedFile.Name, Data: []byte("the signed file, edited")}
	twoWays := containerOf(t, []asice.File{signedFile}, makeXAdES(t, "FIRST", []asice.File{signedFile}))
	twoWays[bytes.Index(twoWays, []byte(signedFile.Name))] ^= 1
	signedText := zipByHand(t, handEntry{"mimetype", []byte("application/vnd.oasis.opendocument.text")},
		handEntry{"content.xml", []byte("<text/>")}, handEntry{"META-INF/documentsignatures.xml", []byte("<signature/>")})

	for _, tt := range []struct {
		name           string
		files          []asice.File
		signed         []asice.File // what the outer signature covers; nil is no signature
		marked, inside []string
	}{
		{"nobody signed the outer one", []asice.File{c, text}, nil, []string{"c.asice"}, []string{"c.asice"}},
		{"the outer signature covers the inner one", []asice.File{c, text}, []asice.File{c, text}, []string{"c.asice"}, []string{"c.asice"}},
		{"the outer signature does not cover it", []asice.File{c, text}, []asice.File{text}, []string{"c.asice"}, nil},
		{"nor one signed whole", []asice.File{d, text}, []asice.File{text}, []string{"d.asice"}, nil},
		{"one signed whole, covered", []asice.File{d, text}, []asice.File{d, text}, nil, nil},
		{"two levels down", of(containerOf(t, []asice.File{c}, makeXAdES(t, "MIDDLE", []asice.File{c}))), nil, nil, nil},
		{"text that is only called a container", of([]byte("META-INF/ signature")), nil, nil, nil},
		{"an ordinary ZIP that is called a container", of(zipByHand(t, handEntry{"a.txt", []byte("META-INF/ signature")})), nil, nil, nil},
		{"an ordinary ZIP with a container in it", of(zipByHand(t, handEntry{"c.asice", c.Data})), nil, nil, nil},
		{"a signed office document", of(signedText), nil, nil, nil},
		{"signed in the form that is not read", of(zipByHand(t, cadesEntries("")...)), nil, nil, nil},
		{"changed after it was signed", of(containerOf(t, []asice.File{edited}, makeXAdES(t, "FIRST", []asice.File{signedFile}))), nil, []string{"c.asice"}, []string{"c.asice"}},
		{"a signed file taken out", of(containerOf(t, []asice.File{addedFile}, makeXAdES(t, "FIRST", []asice.File{signedFile, addedFile}))), nil, []string{"c.asice"}, []string{"c.asice"}},
		{"read in two ways", of(twoWays), nil, []string{"c.asice"}, []string{"c.asice"}},
		{"cut off", of(c.Data[:len(c.Data)-30]), nil, []string{"c.asice"}, []string{"c.asice"}},
		{"signed in both forms", of(zipByHand(t, append(cadesEntries(""), handEntry{"META-INF/signatures0.xml", makeXAdES(t, "FIRST", []asice.File{signedFile})})...)), nil, []string{"c.asice"}, []string{"c.asice"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var outer []byte
			if tt.signed != nil {
				outer = containerOf(t, tt.files, makeXAdES(t, "OUTER", tt.signed))
			} else {
				var err error
				outer, err = asice.BuildUnsigned(tt.files)
				qt.Assert(t, qt.IsNil(err))
			}
			n := newNamesApp(t)

			id := uploadContainer(t, n.client, outer)

			assertMarks(t, n.client, id, tt.marked, tt.inside)
			qt.Check(t, qt.Equals(n.alarms(), 0))
		})
	}
}

// A set put together before the store looked inside has no mark in what is kept.
// The list a signature is made over says it all the same.
func TestDataObjectsMarkAnInnerContainerKeptWithoutAMark(t *testing.T) {
	n := newNamesApp(t)
	bundle, err := asice.BuildUnsigned([]asice.File{{Name: "c.asice", Data: holding(t)}, loose("annex.txt")})
	qt.Assert(t, qt.IsNil(err))

	document, _, dataObjects := marks(t, n.client, n.storeBehind(t, bundle, "received"))

	qt.Check(t, qt.HasLen(document, 0))
	qt.Check(t, qt.DeepEquals(dataObjects, []string{"c.asice"}))
}
