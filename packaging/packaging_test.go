package packaging

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/gmb-lib/go-asice"
)

func sha256b64(b []byte) string {
	sum := sha256.Sum256(b)

	return base64.StdEncoding.EncodeToString(sum[:])
}

// makeXAdES builds a minimal detached XAdES signature file referencing the docs —
// enough for go-asice to assemble + Inspect a real container (no real crypto value).
func makeXAdES(docs []asice.File) []byte {
	var refs strings.Builder
	for i, d := range docs {
		fmt.Fprintf(&refs, `<ds:Reference Id="r%d" URI="%s">`+
			`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`+
			`<ds:DigestValue>%s</ds:DigestValue></ds:Reference>`, i, d.Name, sha256b64(d.Data))
	}

	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>`+
		`<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#">`+
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="S"><ds:SignedInfo>`+
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>`+
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>%s`+
		`<ds:Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#sp">`+
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`+
		`<ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`+
		`<ds:SignatureValue>Zm9v</ds:SignatureValue></ds:Signature></asic:XAdESSignatures>`,
		refs.String(), sha256b64([]byte("props"))))
}

func plainZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("readme.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("hi"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

// TestInspect proves the ingest-time detector: a real ASiC-E is detected AND its
// inner data objects are returned in one pass, while a plain ZIP / arbitrary bytes
// are NOT mistaken for a container (a false positive would make signing them try to
// co-sign a container with nothing to merge into).
func TestInspect(t *testing.T) {
	docs := []asice.File{
		{Name: "contract.txt", Data: []byte("hello world")},
		{Name: "annex.pdf", Data: []byte("%PDF-1.4 fake")},
	}
	container, err := asice.BuildContainer(docs, []asice.File{{Name: "sig.xml", Data: makeXAdES(docs)}}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	files, isContainer := Inspect(container)
	if !isContainer {
		t.Fatal("a real ASiC-E container must be detected")
	}
	if len(files) != 2 {
		t.Fatalf("inner files = %d, want 2", len(files))
	}
	names := map[string]bool{}
	for _, f := range files {
		names[f.Name] = true
	}
	if !names["contract.txt"] || !names["annex.pdf"] {
		t.Fatalf("inner file names = %v, want contract.txt + annex.pdf", names)
	}

	if _, ok := Inspect([]byte("this is not a zip at all")); ok {
		t.Fatal("arbitrary bytes must NOT be detected as a container")
	}
	if _, ok := Inspect(nil); ok {
		t.Fatal("nil must NOT be detected as a container")
	}
	if _, ok := Inspect(plainZip(t)); ok {
		t.Fatal("a plain ZIP (no ASiC-E manifest/signatures) must NOT be detected as a container")
	}
}

// entry is one file of a hand-made container.
type entry struct{ name, data string }

func zipOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

// signedWith is a signature file with the given value and unsigned properties.
func signedWith(value, unsigned string) string {
	return `<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#">` +
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignatureValue Id="v">` + value +
		`</ds:SignatureValue><ds:Object>` + unsigned + `</ds:Object></ds:Signature></asic:XAdESSignatures>`
}

// A signature is found by its value under every name the container form allows, so
// one that is gone or exchanged is noticed, and one that was only added to is not.
func TestSameDocumentsKeepsEverySignature(t *testing.T) {
	mime, doc := entry{"mimetype", MimeType}, entry{"a.txt", "alpha"}
	s1 := entry{"META-INF/edoc-signatures-S1.xml", signedWith("b25l", "")}
	s2 := entry{"META-INF/edoc-signatures-S2.xml", signedWith("dHdv", "")}
	stored := zipOf(t, mime, doc, s1, s2)

	for _, tt := range []struct {
		name    string
		current []byte
		next    []byte
		refused bool
	}{
		{"one signature gone", stored, zipOf(t, mime, doc, s1), true},
		{"both gone", stored, zipOf(t, mime, doc), true},
		{"one exchanged for another", stored, zipOf(t, mime, doc, s1, entry{s2.name, signedWith("dGhyZWU=", "")}), true},
		{"one twice, the other gone", stored, zipOf(t, mime, doc, s1, entry{s2.name, s1.data}), true},
		{"a timestamp added inside a signature", stored,
			zipOf(t, mime, doc, s1, entry{s2.name, signedWith("\n dHdv\n", "<ArchiveTimeStamp>AAAA</ArchiveTimeStamp>")}), false},
		{"the same signatures under other names", stored,
			zipOf(t, mime, doc, entry{"META-INF/signatures0.xml", s1.data}, entry{"META-INF/signatures1.xml", s2.data}), false},
		{"both in one file", zipOf(t, mime, doc, entry{"META-INF/signatures.xml", s1.data + ""}),
			zipOf(t, mime, doc, entry{"META-INF/signatures.xml", strings.Replace(s1.data, "</asic:XAdESSignatures>", "", 1) +
				`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignatureValue>dHdv</ds:SignatureValue></ds:Signature></asic:XAdESSignatures>`}), false},
		{"a CAdES signature gone", zipOf(t, mime, doc, entry{"META-INF/signature001.p7s", "x"}, entry{"META-INF/signature002.p7s", "y"}),
			zipOf(t, mime, doc, entry{"META-INF/signature001.p7s", "x"}), true},
		{"a file of another name under META-INF", stored, zipOf(t, mime, doc, s1, s2, entry{"META-INF/manifest.xml", "<m/>"}), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := SameDocuments(tt.current, tt.next); (err != nil) != tt.refused {
				t.Fatalf("err = %v, want refused = %v", err, tt.refused)
			}
		})
	}
}

// What counts as a signature file is what the signature library says, for the
// comparison of two containers as for reading one.
func TestSignatureFilesAreTheLibrarys(t *testing.T) {
	mime, doc := entry{"mimetype", MimeType}, entry{"a.txt", "alpha"}
	stored := zipOf(t, mime, doc, entry{"META-INF/signature1.xml", signedWith("b25l", "")})

	if err := SameDocuments(stored, zipOf(t, mime, doc)); err == nil {
		t.Error("a container that lost its signature file is accepted")
	}
	if !HoldsSignatures(stored, stored) {
		t.Error("the signature in the file is not found")
	}
}

// A file that is large once unpacked is compared like any other.
func TestSameDocumentsComparesLargeFiles(t *testing.T) {
	big := strings.Repeat("0123456789abcdef", 65<<16) // 65 MiB
	mime, s1 := entry{"mimetype", MimeType}, entry{"META-INF/signatures0.xml", signedWith("b25l", "")}
	stored := zipOf(t, mime, entry{"big.csv", big}, s1)

	if err := SameDocuments(stored, stored); err != nil {
		t.Fatalf("the same large container is refused: %v", err)
	}
	if err := SameDocuments(stored, zipOf(t, mime, entry{"big.csv", big[1:] + "0"}, s1)); err == nil {
		t.Fatal("another large file of the same length is accepted")
	}
}

// What a comparison unpacks is bounded.
func TestUnpackStopsAtItsLimit(t *testing.T) {
	zr, err := zip.NewReader(bytes.NewReader(zipOf(t, entry{"a.txt", "0123456789"})), int64(len(zipOf(t, entry{"a.txt", "0123456789"}))))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := unpack(zr.File[0], &out, 10); err != nil {
		t.Fatalf("a file of just the limit is refused: %v", err)
	}
	if _, err := unpack(zr.File[0], &out, 9); err == nil {
		t.Fatal("a file over the limit is accepted")
	}
}
