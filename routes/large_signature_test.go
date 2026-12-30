package routes

import (
	"strings"
	"testing"

	"github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// A container that is taken at the upload can be signed: here one with a
// signature file of 34 MiB.
func TestAContainerWithALargeSignatureCanBeSigned(t *testing.T) {
	docs := []asice.File{signedFile}
	const end = "</ds:Signature>"
	large := []byte(strings.Replace(string(makeXAdES(t, "ONE", docs)), end,
		"<ds:Object>"+strings.Repeat("A", 34<<20)+"</ds:Object>"+end, 1))

	n := newNamesApp(t)
	id := uploadContainer(t, n.client, containerOf(t, docs, large))

	status, answer, _ := send(t, n, "GET", "/api/v1/documents/"+id+"/data-objects", "", nil)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("%s", answer))

	body, contentType := buildMultipart(t, nil, []fileEntry{
		{"container", "r.asice", containerOf(t, nil, makeXAdES(t, "TWO", docs))},
	})
	status, answer, _ = send(t, n, "POST", "/api/v1/documents/"+id+"/complete", contentType, body)

	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated), qt.Commentf("%s", answer))
	qt.Check(t, qt.Equals(n.alarms(), 0))
}
