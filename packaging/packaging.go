// Package packaging embeds the gmb-lib/go-asice library and exposes thin
// in-process wrappers for ASiC-E assembly. No extra service, no byte hop: the
// Document Service is the sole byte owner.
//
// This path is XAdES / ASiC-E ONLY. For PAdES the signer returns a complete signed
// PDF (no fileless container) which the Document Service stores directly — it never
// reaches this package.
package packaging

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/gmb-lib/go-asice"
)

// File is a named blob (re-exported so callers don't import asice directly).
type File = asice.File

// MimeType is the ASiC-E container content type.
const MimeType = asice.MimeType

// InnerFile is one data object inside an ASiC-E container — its in-container name,
// media type, and size — captured as cheap "what's inside" metadata without holding
// the bytes (those stay in encrypted storage, fetched only on demand).
type InnerFile struct {
	Name      string `json:"name"`
	MediaType string `json:"mediaType,omitempty"`
	Size      int64  `json:"size,omitempty"`
}

// Inspect detects whether data is an ASiC-E container and, if so, returns its inner
// data objects (name/type/size) in one pass — both the answer the ingest detection
// needs and the manifest the portal lists. Detection is authoritative: it keys on
// the parsed ASiC-E structure (a manifest or signatures, which a plain ZIP has
// neither of) via go-asice's own Inspect, so a non-container — or arbitrary bytes —
// yields isContainer=false. The bytes are never trusted by filename/MIME.
func Inspect(data []byte) (files []InnerFile, isContainer bool) {
	manifest, signatures, objects, err := asice.Inspect(data)
	if err != nil || (len(manifest.Entries) == 0 && len(signatures) == 0) {
		return nil, false
	}

	files = make([]InnerFile, 0, len(objects))
	for _, o := range objects {
		files = append(files, InnerFile{Name: o.Name, MediaType: o.MediaType, Size: o.Size})
	}

	return files, true
}

// BuildUnsigned assembles a signature-less ASiC-E holding the documents in the
// given order (mimetype + data objects + manifest, no signatures) — the
// multi-document bundle's at-rest form. The first signature is later merged in
// exactly like a parallel co-signature (CoSign), so the bundle signs over the
// same path as any existing container.
func BuildUnsigned(docs []File) ([]byte, error) {
	return asice.BuildUnsigned(docs)
}

// CheckReferences enforces the B1 digest invariant before assembly: the
// signatures must reference exactly the supplied documents (count + filename +
// SHA-256). An error here means an integrity mismatch — fail closed.
func CheckReferences(docs, signatures []File) error {
	return asice.CheckReferences(docs, signatures)
}

// Assemble builds a new ASiC-E from document(s) + detached XAdES signature(s)
// after checking references (file-mode path, /documents/assemble).
func Assemble(docs, signatures []File) ([]byte, error) {
	if err := asice.CheckReferences(docs, signatures); err != nil {
		return nil, err
	}

	return asice.BuildContainer(docs, signatures, nil)
}

// Complete fills LVRTC's FILELESS ASiC-E with the source bytes
// (asice.AddDocuments) — the primary MVP hash-only path
// (/documents/{id}/complete).
func Complete(filelessContainer []byte, docs []File) ([]byte, error) {
	return asice.AddDocuments(filelessContainer, docs)
}

// AddSignature adds a parallel (co-sign) signature to an existing container
// (/documents/{id}/add-signature, the Envelope multi-signer seam D1).
func AddSignature(container, signature []byte) ([]byte, error) {
	return asice.AddSignature(container, signature)
}

// CoSign merges the signature(s) from the signer's FILELESS hash-only result into
// an existing container as parallel co-signature(s) — the path taken when the
// document being signed is itself an ASiC-E container. It adds the new signature
// alongside the existing ones over the same data objects (a merge), rather than
// wrapping the whole container as a new data object (which would nest a container
// inside a container).
func CoSign(container, fileless []byte) ([]byte, error) {
	return asice.CoSign(container, fileless)
}

// DataObjects returns a container's inner data objects (the signed files) with
// their bytes, so the caller can compute the per-file digests a parallel
// co-signature must reference — a co-signature signs the container's inner files,
// not the container blob as a whole.
func DataObjects(container []byte) ([]File, error) {
	return asice.DataObjects(container)
}

// maxCompared bounds what a comparison unpacks of one container. The files are hashed
// as they are unpacked and never held, so this bounds time, not memory.
const maxCompared = 1 << 30

// maxSignatureFile bounds one signature file, which is held to be read.
const maxSignatureFile = 32 << 20

// SameDocuments checks that next holds the documents current holds — the same
// data objects, by name and SHA-256 — and every signature current holds, by its
// signature value. Only the contents are compared: the order of the ZIP entries,
// their compression, and whatever was added to a signature or stands beside it
// under META-INF may differ.
func SameDocuments(current, next []byte) error {
	before, signed, err := contents(current)
	if err != nil {
		return fmt.Errorf("the stored container cannot be read: %w", err)
	}
	after, nowSigned, err := contents(next)
	if err != nil {
		return fmt.Errorf("the new file is not a readable container: %w", err)
	}
	if !slices.Equal(before, after) {
		return errors.New("the new container does not hold the same data objects")
	}
	if nowSigned.files < signed.files {
		return errors.New("the new container holds fewer signature files")
	}
	for value, n := range signed.values {
		if nowSigned.values[value] < n {
			return errors.New("a signature of the stored container is not in the new one")
		}
	}

	return nil
}

// HoldsSignatures reports whether container already has every signature that
// result, a signer's container without the data objects, carries: each is told by
// its signature value, which no two signings share. A result with no readable
// signature value is held by no container.
func HoldsSignatures(container, result []byte) bool {
	want := valuesOf(result)
	if len(want) == 0 {
		return false
	}
	have := valuesOf(container)
	for v := range want {
		if !have[v] {
			return false
		}
	}

	return true
}

// valuesOf is the values of the signatures in a container's signature files. What
// cannot be read adds nothing.
func valuesOf(container []byte) map[string]bool {
	values := map[string]bool{}

	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if err != nil {
		return values
	}
	for _, f := range zr.File {
		if !isSignatureFile(f.Name) {
			continue
		}
		var held bytes.Buffer
		if _, err := unpack(f, &held, maxSignatureFile); err != nil {
			continue
		}
		for _, v := range signatureValues(held.Bytes()) {
			if v != "" {
				values[v] = true
			}
		}
	}

	return values
}

// signatures is what a container is signed with: its signature files, and how
// often each signature value stands in them.
type signatures struct {
	files  int
	values map[string]int
}

// isSignatureFile reports whether an entry is a signature file by the names the
// ASiC-E form gives them: *signatures*.xml, or *signature*.p7s for CAdES. Signing
// applications number them in ways of their own, such as edoc-signatures-S1.xml.
func isSignatureFile(name string) bool {
	base, inMeta := strings.CutPrefix(strings.ToLower(name), "meta-inf/")

	return inMeta && (strings.Contains(base, "signatures") && strings.HasSuffix(base, ".xml") ||
		strings.Contains(base, "signature") && strings.HasSuffix(base, ".p7s"))
}

// contents lists a container's data objects as name and digest, sorted, and its
// signatures.
func contents(container []byte) (objects []string, signed signatures, err error) {
	signed.values = map[string]int{}

	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if err != nil {
		return nil, signed, err
	}

	left := int64(maxCompared)
	for _, f := range zr.File {
		signature := isSignatureFile(f.Name)
		if f.Name == "mimetype" || strings.HasSuffix(f.Name, "/") ||
			strings.HasPrefix(f.Name, "META-INF/") && !signature {
			continue
		}

		sum := sha256.New()
		var held bytes.Buffer
		to, most := io.Writer(sum), left
		if signature {
			to, most = &held, min(left, maxSignatureFile)
		}
		n, err := unpack(f, to, most)
		if err != nil {
			return nil, signed, fmt.Errorf("%q: %w", f.Name, err)
		}
		left -= n

		if signature {
			signed.files++
			for _, v := range signatureValues(held.Bytes()) {
				signed.values[v]++
			}

			continue
		}
		objects = append(objects, fmt.Sprintf("%q %x", f.Name, sum.Sum(nil)))
	}
	if len(objects) == 0 {
		return nil, signed, errors.New("it holds no files")
	}
	slices.Sort(objects)

	return objects, signed, nil
}

// unpack writes an entry's content to w and refuses one longer than most.
func unpack(f *zip.File, w io.Writer, most int64) (int64, error) {
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer func() { _ = rc.Close() }()

	n, err := io.Copy(w, io.LimitReader(rc, most+1))
	if err == nil && n > most {
		err = errors.New("too large to compare")
	}

	return n, err
}

// signatureValues reads the value of every signature in a XAdES file. A timestamp
// or revocation data added to a signature leaves its value as it is. A file that is
// not readable XML gives the values up to that point; it still counts as a file.
func signatureValues(file []byte) []string {
	var values []string

	dec := xml.NewDecoder(bytes.NewReader(file))
	for {
		tok, err := dec.Token()
		if err != nil {
			return values
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "SignatureValue" {
			continue
		}
		var v string
		if err := dec.DecodeElement(&v, &start); err != nil {
			return values
		}
		values = append(values, strings.Join(strings.Fields(v), ""))
	}
}
