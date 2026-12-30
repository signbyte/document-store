package routes

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// A file's name may hold a person's name and number, so no refusal writes it
// into a security event or a log line, and none answers with it: the answer's
// detail is logged.
func TestNoRefusalRecordsAFileName(t *testing.T) {
	const marker = "zzberzina-010203-45678"
	name := marker + ".txt"
	doc := asice.File{Name: name, Data: []byte("the text")}
	changed := asice.File{Name: name, Data: []byte("another text")}

	n := newNamesApp(t)
	core, logs := observer.New(zap.DebugLevel)
	qt.Assert(t, qt.IsNil(n.app.ReplaceLogger(zap.New(core))))

	source := uploadNamed(t, n, name, doc.Data)
	signedOnce := containerOf(t, []asice.File{doc}, makeXAdES(t, "ONE", []asice.File{doc}))
	stored := uploadNamed(t, n, "a.asice", signedOnce)
	twice := n.storeBehind(t, zipByHand(t, handEntry{"mimetype", []byte(asice.MimeType)},
		handEntry{name, doc.Data}, handEntry{"./" + name, doc.Data},
		handEntry{"META-INF/signatures0.xml", makeXAdES(t, "ONE", []asice.File{doc})}), "signed")
	altered := n.storeBehind(t, containerOf(t, []asice.File{changed},
		makeXAdES(t, "ONE", []asice.File{doc})), "received")

	file := func(field, filename string, data []byte) ([]byte, string) {
		return buildMultipart(t, nil, []fileEntry{{field, filename, data}})
	}
	upload := func(filename string, data []byte) (string, string, []byte) {
		body, contentType := file("file", filename, data)

		return "/api/v1/documents", contentType, body
	}
	assemble := func(signature []byte, documents ...asice.File) (string, string, []byte) {
		entries := []fileEntry{{"signatures", "sig.xml", signature}}
		for _, d := range documents {
			entries = append(entries, fileEntry{"documents", d.Name, d.Data})
		}
		body, contentType := buildMultipart(t, nil, entries)

		return "/api/v1/documents/assemble", contentType, body
	}
	stores := func(id, route, field string, data []byte) (string, string, []byte) {
		body, contentType := file(field, "r.bin", data)

		return "/api/v1/documents/" + id + route, contentType, body
	}
	get := func(id string) (string, string, []byte) { return "/api/v1/documents/" + id + "/data-objects", "", nil }

	type refusal struct {
		what, method, path, contentType string
		body                            []byte
	}
	post := func(what string) func(string, string, []byte) refusal {
		return func(path, contentType string, body []byte) refusal {
			return refusal{what, "POST", path, contentType, body}
		}
	}
	read := func(what string) func(string, string, []byte) refusal {
		return func(path, _ string, _ []byte) refusal { return refusal{what: what, method: "GET", path: path} }
	}
	other := asice.File{Name: marker + "-other.txt", Data: []byte("other")}

	refusals := []refusal{
		post("turning name")(upload("a.asice", containerOf(t,
			[]asice.File{{Name: marker + "\u202efdp.txt", Data: doc.Data}},
			makeXAdES(t, "ONE", []asice.File{doc})))),
		post("repeated name")(upload("a.asice", zipByHand(t, handEntry{"mimetype", []byte(asice.MimeType)},
			handEntry{name, doc.Data}, handEntry{"./" + name, doc.Data}))),
		post("changed after signing")(upload("a.asice", containerOf(t, []asice.File{changed},
			makeXAdES(t, "ONE", []asice.File{doc})))),
		post("a PDF that is none")(upload(marker+".pdf", doc.Data)),
		post("a container that is none")(upload(marker+".asice", doc.Data)),
		post("a turning upload name")(upload(marker+"\u202efdp.txt", doc.Data)),
		post("SHA-1 complete")(stores(source, "/complete", "container",
			containerOf(t, nil, sha1XAdES(t, "NEW", []asice.File{doc})))),
		post("wrong digest complete")(stores(source, "/complete", "container",
			containerOf(t, nil, makeXAdES(t, "NEW", []asice.File{changed})))),
		post("SHA-1 assemble")(assemble(sha1XAdES(t, "NEW", []asice.File{doc}), doc)),
		post("wrong digest assemble")(assemble(makeXAdES(t, "NEW", []asice.File{changed}), doc)),
		post("unsigned document assemble")(assemble(makeXAdES(t, "NEW", []asice.File{doc}), doc, other)),
		post("repeated document assemble")(assemble(makeXAdES(t, "NEW", []asice.File{doc}), doc, doc)),
		post("SHA-1 add")(stores(stored, "/add-signature", "signature", sha1XAdES(t, "NEW", []asice.File{doc}))),
		post("wrong digest add")(stores(stored, "/add-signature", "signature",
			makeXAdES(t, "NEW", []asice.File{changed}))),
		post("other document archived")(stores(stored, "/archived", "archived", containerOf(t,
			[]asice.File{changed}, makeXAdES(t, "ONE", []asice.File{doc})))),
		post("repeated name archived")(stores(stored, "/archived", "archived", zipByHand(t,
			handEntry{"mimetype", []byte(asice.MimeType)}, handEntry{name, doc.Data}, handEntry{"./" + name, doc.Data}))),
		read("repeated name listed")(get(twice)),
		read("changed file listed")(get(altered)),
	}

	logs.TakeAll()
	for _, r := range refusals {
		events := len(n.sink.events)
		status, answer, _ := send(t, n, r.method, r.path, r.contentType, r.body)
		qt.Check(t, qt.IsTrue(status >= fasthttp.StatusBadRequest && status < fasthttp.StatusInternalServerError),
			qt.Commentf("%s: %d %s", r.what, status, answer))
		qt.Check(t, qt.Not(qt.StringContains(answer, marker)), qt.Commentf("%s: answer", r.what))

		for _, ev := range n.sink.events[events:] {
			qt.Check(t, qt.Not(qt.StringContains(fmt.Sprint(ev.EventType, ev.Attributes), marker)),
				qt.Commentf("%s: event", r.what))
		}
		lines := logs.TakeAll()
		qt.Check(t, qt.IsTrue(len(lines) > 0), qt.Commentf("%s: no log line seen", r.what))
		for _, line := range lines {
			text := fmt.Sprint(line.Message, line.ContextMap())
			qt.Check(t, qt.IsFalse(strings.Contains(text, marker)), qt.Commentf("%s: log: %s", r.what, text))
		}
	}
}

func uploadNamed(t *testing.T, n *namesApp, filename string, data []byte) string {
	t.Helper()
	body, contentType := buildMultipart(t, nil, []fileEntry{{"file", filename, data}})
	status, answer, _ := send(t, n, "POST", "/api/v1/documents", contentType, body)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated), qt.Commentf("%s", answer))
	_, rest, ok := strings.Cut(answer, `"id":"`)
	qt.Assert(t, qt.IsTrue(ok))
	id, _, _ := strings.Cut(rest, `"`)

	return id
}
