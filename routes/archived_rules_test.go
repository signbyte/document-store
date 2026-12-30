package routes

import (
	"testing"

	"github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// The route that stores a timestamped form holds what it adds to a container to
// the rules of the other roads, and judges no signature that stood before.
func TestTheTimestampedFormIsHeldToTheRules(t *testing.T) {
	docs := []asice.File{signedFile}
	first := makeXAdES(t, "ONE", docs)

	cases := []struct {
		name          string
		stored, newer []byte
		status        int
		code          string
	}{
		{"over the bounds", containerOf(t, docs, first),
			containerOf(t, docs, first, overBoundXAdES(t, docs)),
			fasthttp.StatusRequestEntityTooLarge, "err:document:fileTooLarge"},
		{"a new signature by SHA-1", containerOf(t, docs, first),
			containerOf(t, docs, first, sha1XAdES(t, "TWO", docs)),
			fasthttp.StatusUnprocessableEntity, "err:document:packagingFailed"},
		{"a new signature that cannot be read beside one by SHA-1", containerOf(t, docs, first),
			containerOf(t, docs, first, sha1XAdES(t, "TWO", docs), []byte("<broken")),
			fasthttp.StatusUnprocessableEntity, "err:document:notTheSameDocument"},
		{"SHA-1 that stood before", containerOf(t, docs, sha1XAdES(t, "OLD", docs)),
			timestamped(t, containerOf(t, docs, sha1XAdES(t, "OLD", docs))),
			fasthttp.StatusOK, ""},
		{"stored over the bounds before", containerOf(t, docs, overBoundXAdES(t, docs)),
			timestamped(t, containerOf(t, docs, overBoundXAdES(t, docs))),
			fasthttp.StatusOK, ""},
		{"a new signature by SHA-1 into one stored over the bounds", containerOf(t, docs, overBoundXAdES(t, docs)),
			containerOf(t, docs, overBoundXAdES(t, docs), sha1XAdES(t, "TWO", docs)),
			fasthttp.StatusUnprocessableEntity, "err:document:packagingFailed"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := newNamesApp(t)
			id := n.storeBehind(t, c.stored, "signed")
			before := *n.added

			body, contentType := buildMultipart(t, nil, []fileEntry{{"archived", "a.asice", c.newer}})
			status, answer, _ := send(t, n, "POST", "/api/v1/documents/"+id+"/archived", contentType, body)

			qt.Assert(t, qt.Equals(status, c.status), qt.Commentf("%s", answer))
			if c.code == "" {
				return
			}
			qt.Check(t, qt.StringContains(answer, c.code))
			qt.Check(t, qt.Equals(*n.added, before))
		})
	}
}
