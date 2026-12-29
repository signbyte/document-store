package packaging

import (
	"errors"
	"strings"
	"testing"
)

const (
	forgedText  = "a false contract"
	genuineText = "the signed contract"
)

// Every call that reads a container, or puts documents into one, refuses two
// entries of one name, whichever stands first. The containers are written by
// hand: the builders are not asked to make them.
func TestRepeatedNamesAreRefused(t *testing.T) {
	docs := []File{{Name: "contract.pdf", Data: []byte(genuineText)}}
	signature := string(makeXAdES(docs))
	genuine := entry{"contract.pdf", genuineText}
	mime := entry{"mimetype", MimeType}
	manifest := entry{"META-INF/manifest.xml", "<manifest/>"}
	signed := entry{"META-INF/signatures0.xml", signature}

	good := zipOf(t, mime, genuine, manifest, signed)
	fileless := zipOf(t, mime, manifest, signed)

	containers := []struct {
		name string
		data []byte
	}{
		{"false file first", zipOf(t, mime, entry{"contract.pdf", forgedText}, genuine, manifest, signed)},
		{"false file last", zipOf(t, mime, genuine, entry{"contract.pdf", forgedText}, manifest, signed)},
		{"spelled with ./", zipOf(t, mime, entry{"./contract.pdf", forgedText}, genuine, manifest, signed)},
		{"spelled with a backslash", zipOf(t, mime, entry{`.\contract.pdf`, forgedText}, genuine, manifest, signed)},
		{"two signature files", zipOf(t, mime, genuine, manifest, signed, signed)},
		{"two manifests", zipOf(t, mime, genuine, manifest, manifest, signed)},
	}

	calls := []struct {
		name string
		call func([]byte) error
	}{
		{"DataObjects", func(c []byte) error { _, err := DataObjects(c); return err }},
		{"AddSignature", func(c []byte) error { _, err := AddSignature(c, []byte(signature)); return err }},
		{"CoSign container", func(c []byte) error { _, err := CoSign(c, fileless); return err }},
		{"CoSign fileless", func(c []byte) error { _, err := CoSign(good, c); return err }},
		{"Complete", func(c []byte) error { _, err := Complete(c, nil); return err }},
		{"SameDocuments current", func(c []byte) error { return SameDocuments(c, good) }},
		{"SameDocuments next", func(c []byte) error { return SameDocuments(good, c) }},
		{"CheckUpload", CheckUpload},
	}

	for _, c := range containers {
		t.Run(c.name, func(t *testing.T) {
			for _, call := range calls {
				if err := call.call(c.data); !errors.Is(err, ErrDuplicateNames) {
					t.Errorf("%s: want ErrDuplicateNames, got %v", call.name, err)
				}
			}
		})
	}
}

// Each mark on its own makes a container of a ZIP for the upload check; without
// one, repeated names are not its business.
func TestCheckUploadLooksAtContainersOnly(t *testing.T) {
	a := entry{"a.txt", "one"}
	b := entry{"a.txt", "two"}

	for name, data := range map[string][]byte{
		"manifest":            zipOf(t, a, b, entry{"META-INF/manifest.xml", "<manifest/>"}),
		"signature file":      zipOf(t, a, b, entry{"META-INF/edoc-signatures-S1.xml", "<x/>"}),
		"mimetype entry":      zipOf(t, entry{"mimetype", MimeType}, a, b),
		"signature file only": zipOf(t, entry{"META-INF/signature.p7s", "x"}, a, b),
	} {
		if err := CheckUpload(data); !errors.Is(err, ErrDuplicateNames) {
			t.Errorf("%s: want ErrDuplicateNames, got %v", name, err)
		}
	}

	for name, data := range map[string][]byte{
		"an ordinary ZIP":    zipOf(t, a, b),
		"another mimetype":   zipOf(t, entry{"mimetype", "application/vnd.oasis.opendocument.text"}, a, b),
		"mimetype not first": zipOf(t, a, b, entry{"mimetype", MimeType}),
		"not a ZIP":          []byte("an error page"),
		"nothing":            nil,
	} {
		if err := CheckUpload(data); err != nil {
			t.Errorf("%s: want no refusal, got %v", name, err)
		}
	}
}

func TestNamesThatAreNotRepeated(t *testing.T) {
	data := zipOf(t,
		entry{"mimetype", MimeType},
		entry{"A.txt", "upper"}, entry{"a.txt", "lower"},
		entry{"sub/", ""}, entry{"sub/", ""},
		entry{"META-INF/manifest.xml", "<manifest/>"})

	if err := CheckUpload(data); err != nil {
		t.Fatalf("CheckUpload: %v", err)
	}
	objects, err := DataObjects(data)
	if err != nil || len(objects) != 2 {
		t.Fatalf("DataObjects: %d objects, %v", len(objects), err)
	}
}

// Bytes that are not a ZIP are left to the call that reads them.
func TestNotAZipIsReportedByTheReader(t *testing.T) {
	_, err := DataObjects([]byte("an error page"))
	if err == nil || errors.Is(err, ErrDuplicateNames) {
		t.Fatalf("want the reader's own refusal, got %v", err)
	}
}

func TestAssembleRefusesTwoDocumentsOfOneName(t *testing.T) {
	genuine := File{Name: "contract.pdf", Data: []byte(genuineText)}
	signatures := []File{{Name: "sig.xml", Data: makeXAdES([]File{genuine})}}

	for _, name := range []string{"contract.pdf", "./contract.pdf"} {
		forged := File{Name: name, Data: []byte(forgedText)}
		for _, docs := range [][]File{{forged, genuine}, {genuine, forged}} {
			_, err := Assemble(docs, signatures)
			if !errors.Is(err, ErrDuplicateNames) || !strings.Contains(err.Error(), "contract.pdf") {
				t.Errorf("%s: want ErrDuplicateNames naming the file, got %v", name, err)
			}
		}
	}
}

// A ZIP says what it is with a first entry "mimetype". An OpenDocument file has
// a manifest as a container does and is not one.
func TestInspectBelievesTheTypeAFileNames(t *testing.T) {
	doc := entry{"content.xml", "<x/>"}
	manifest := entry{"META-INF/manifest.xml", `<?xml version="1.0"?>` +
		`<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">` +
		`<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>`}

	for _, tt := range []struct {
		name        string
		data        []byte
		isContainer bool
	}{
		{"an OpenDocument text", zipOf(t, entry{"mimetype", "application/vnd.oasis.opendocument.text"}, doc, manifest), false},
		{"an OpenDocument sheet", zipOf(t, entry{"mimetype", "application/vnd.oasis.opendocument.spreadsheet"}, doc, manifest), false},
		{"a container", zipOf(t, entry{"mimetype", MimeType}, doc, manifest), true},
		{"a container, a line end after its type", zipOf(t, entry{"mimetype", MimeType + "\n"}, doc, manifest), true},
		{"a container, a byte-order mark before its type", zipOf(t, entry{"mimetype", "\uFEFF" + MimeType}, doc, manifest), true},
		{"a BDOC container", zipOf(t, entry{"mimetype", "application/vnd.bdoc-1.0"}, doc, manifest), true},
		{"a container for one file", zipOf(t, entry{"mimetype", "application/vnd.etsi.asic-s+zip"}, doc, manifest), true},
		{"a container that names no type", zipOf(t, doc, manifest), true},
	} {
		if _, got := Inspect(tt.data); got != tt.isContainer {
			t.Errorf("%s: isContainer = %v, want %v", tt.name, got, tt.isContainer)
		}
	}
}
