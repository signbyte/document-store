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
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/gmb-lib/go-asice"
)

// File is a named blob (re-exported so callers don't import asice directly).
type File = asice.File

// ErrBadDocumentName is returned when a document's name cannot stand in a
// container, such as "mimetype", which the container needs itself.
var ErrBadDocumentName = asice.ErrBadDocumentName

// ErrAmbiguousArchive is returned for a container in which two programs could find
// different files.
var ErrAmbiguousArchive = asice.ErrAmbiguousArchive

// ErrTooLarge is returned for a container that is over one of the bounds it is
// read under: what it unpacks to, or the XML of its signature files and manifest.
var ErrTooLarge = asice.ErrTooLarge

// ErrSHA1Digest is returned for a new signature that names a file by SHA-1.
var ErrSHA1Digest = asice.ErrSHA1Digest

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
// yields isContainer=false. The bytes are never trusted by filename/MIME. A ZIP
// that names another type of itself (an OpenDocument text, which has a manifest
// too) is not a container. Nor is one signed only in the CAdES form, which is not
// read: kept as an ordinary file, a signature made here covers it whole, while
// one put inside it would stand beside signatures that no validator counts with
// it.
func Inspect(data []byte) (files []InnerFile, isContainer bool) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || !markedAsContainer(zr) {
		return nil, false
	}

	manifest, signatures, objects, err := asice.Inspect(data)
	if err != nil || (len(signatures) == 0 && (len(manifest.Entries) == 0 || hasCAdESFile(zr))) {
		return nil, false
	}

	files = make([]InnerFile, 0, len(objects))
	for _, o := range objects {
		files = append(files, InnerFile{Name: o.Name, MediaType: o.MediaType, Size: o.Size})
	}

	return files, true
}

// ErrChangedAfterSigning is returned for a container in which a file that a
// signature names no longer fits it, or is not there.
var ErrChangedAfterSigning = errors.New("the container was changed after it was signed: a file that a signature names does not fit it or is not there")

// ErrMixedSignatures is returned for a container that holds both XAdES and CAdES
// signatures: what the CAdES ones cover is not read.
var ErrMixedSignatures = errors.New("the container holds signatures of two forms, XAdES and CAdES, and what the CAdES ones cover cannot be told")

// FileMarks says what a person is told about the files of a container before
// they sign it.
type FileMarks struct {
	// Signed: the container holds a signature.
	Signed bool
	// NotSignedByAll names the files to be confirmed: not every signature of the
	// container covers them, or HoldsUnsigned.
	NotSignedByAll map[string]bool
	// HoldsUnsigned names those of them that are marked only for what is inside:
	// signed containers themselves, with a file that not everybody signed.
	HoldsUnsigned map[string]bool
}

// Coverage tells whether a container is signed and which of its files not every
// signature covers, by go-asice's rule. A file that does not fit a signature, or
// is gone, is ErrChangedAfterSigning; signatures of two forms are
// ErrMixedSignatures.
//
// A file that is a signed container itself is looked into, one level deep, also
// when the outer container has no signature yet (see holdsUnsigned).
func Coverage(container []byte) (FileMarks, error) {
	c, err := asice.Coverage(container)
	if err != nil {
		return FileMarks{}, err
	}
	if c.Altered() {
		return FileMarks{}, ErrChangedAfterSigning
	}
	if c.Unread > 0 && c.Signatures > 0 {
		return FileMarks{}, ErrMixedSignatures
	}

	marks := FileMarks{Signed: c.Signatures > 0, NotSignedByAll: map[string]bool{}, HoldsUnsigned: map[string]bool{}}
	for _, name := range c.NotCoveredByAll() {
		marks.NotSignedByAll[name] = true
	}
	inside, err := filesHoldingUnsigned(container, c.Files)
	if err != nil {
		return FileMarks{}, err
	}
	for _, name := range inside {
		if !marks.NotSignedByAll[name] {
			marks.NotSignedByAll[name], marks.HoldsUnsigned[name] = true, true
		}
	}

	return marks, nil
}

// insideRoom bounds what is unpacked of all the containers inside one container
// together: a small file may hold many, each made to unpack to much. Nothing of it
// is held, so this bounds time, not memory.
type insideRoom struct {
	unpacked int64 // of all their files
	read     int64 // of those files that are read as XML, which takes far longer
}

func newInsideRoom() *insideRoom { return &insideRoom{unpacked: 512 << 20, read: 32 << 20} }

// take unpacks an entry for its length alone.
func (r *insideRoom) take(f *zip.File) error {
	most, isRead := r.unpacked, strings.HasPrefix(f.Name, "META-INF/")
	if isRead {
		most = min(most, r.read)
	}
	n, err := unpack(f, io.Discard, most)
	r.unpacked -= n
	if isRead {
		r.read -= n
	}

	return err
}

// maxListed bounds how many entries a ZIP inside a container may seem to list: a
// record of each is held once it is opened.
const maxListed = 1 << 16

// filesHoldingUnsigned names the files of a container that holdsUnsigned. The
// files are read under the limits that DataObjects has: a container with a larger
// one is not signed here at all, so nothing is said of it.
func filesHoldingUnsigned(container []byte, files []asice.FileCoverage) ([]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if err != nil {
		return nil, err
	}
	object := make(map[string]bool, len(files))
	for _, f := range files {
		object[f.Name] = true
	}

	var names []string
	left, inside := asice.DefaultLimits.MaxTotalBytes, newInsideRoom()
	for _, f := range zr.File {
		if !object[f.Name] {
			continue
		}
		data, err := readZIP(f, min(left, asice.DefaultLimits.MaxEntryBytes))
		if err != nil {
			return nil, err
		}
		left -= int64(len(data))
		if holdsUnsigned(data, inside) {
			names = append(names, f.Name)
		}
	}

	return names, nil
}

// readZIP returns the bytes of an entry that starts as a ZIP does. Nil for any
// other, and for one longer than most.
func readZIP(f *zip.File, most int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()

	const start = "PK\x03\x04"
	var held bytes.Buffer
	if _, err := io.CopyN(&held, rc, int64(len(start))); errors.Is(err, io.EOF) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if held.String() != start {
		return nil, nil
	}
	held.Grow(int(min(f.UncompressedSize64, uint64(most)))) //nolint:gosec // most is an entry's limit
	if _, err := io.Copy(&held, io.LimitReader(rc, most+1-int64(len(start)))); err != nil {
		return nil, err
	}
	if int64(held.Len()) > most {
		return nil, nil
	}

	return held.Bytes(), nil
}

// holdsUnsigned reports that data is a signed container with a file that not
// every one of its signatures covers. One that was changed after it was signed, or
// of which this cannot be told, counts as such: uploaded by itself it would be
// refused.
func holdsUnsigned(data []byte, room *insideRoom) bool {
	// A ZIP has its file names in plain bytes, those that its directory leaves out
	// as well: without these two it holds no signature file.
	if !bytes.Contains(data, []byte("META-INF/")) || !bytes.Contains(data, []byte("signature")) {
		return false
	}
	if bytes.Count(data, []byte("PK\x01\x02")) > maxListed {
		return true
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return true
	}
	// Whether it is signed is go-asice's to say, not the directory's: a program
	// that reads from the front may find a signature that the directory hides.
	if !markedAsContainer(zr) && !startsAsContainer(data) {
		return false
	}
	if len(zr.File) > asice.DefaultLimits.MaxEntries {
		return true
	}

	// go-asice bounds each container by itself, and unpacks a file whatever size
	// the archive says it has. So they are all measured first, against one bound.
	// The same bytes listed again and again would be read as often.
	packed := uint64(len(data))
	for _, f := range zr.File {
		if f.CompressedSize64 > packed {
			return true
		}
		packed -= f.CompressedSize64
	}
	for _, f := range zr.File {
		if err := room.take(f); err != nil {
			return true
		}
	}

	c, err := asice.Coverage(data)

	return err != nil || c.Altered() || c.Unread > 0 && c.Signatures > 0 || len(c.NotCoveredByAll()) > 0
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

// ErrDuplicateNames is returned for a container, or a set of documents to be put
// into one, in which one name stands twice: what is checked against a signature
// and what is handed out by that name could be two different files.
var ErrDuplicateNames = errors.New("the container holds more than one file of the same name, so which of them was signed cannot be told")

// refuseRepeated refuses a name that stands twice. Backslashes are read as
// slashes and the path is cleaned, so "a.pdf" and "./a.pdf" are one name; letter
// case is kept. Folder names are left out.
func refuseRepeated(names []string) error {
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if strings.HasSuffix(n, "/") {
			continue
		}
		clean := path.Clean(strings.ReplaceAll(n, `\`, "/"))
		if seen[clean] {
			return ErrDuplicateNames
		}
		seen[clean] = true
	}

	return nil
}

func entryNames(zr *zip.Reader) []string {
	names := make([]string, len(zr.File))
	for i, f := range zr.File {
		names[i] = f.Name
	}

	return names
}

// checkNames refuses a container with two entries of one name. Bytes that are
// not a readable ZIP pass: the call that reads them reports that.
func checkNames(container []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if err != nil {
		return nil
	}

	return refuseRepeated(entryNames(zr))
}

// CheckUpload refuses bytes that are a container by their marks and hold two
// entries of one name, or a name that turns the direction of writing
// (ErrTurningName). Any other ZIP passes: nothing opens it.
func CheckUpload(data []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || !markedAsContainer(zr) {
		return nil
	}

	if err := refuseRepeated(entryNames(zr)); err != nil {
		return err
	}

	return refuseTurning(entryNames(zr))
}

// maxTypeName bounds a "mimetype" entry that is read; a media type is far shorter.
const maxTypeName = 256

// markedAsContainer tells a signed container from another ZIP. A first entry
// "mimetype" says what the file is: an ASiC form or its forerunner BDOC, or
// something else, such as an OpenDocument text. Without one, a manifest or a
// signature file marks it.
func markedAsContainer(zr *zip.Reader) bool {
	if len(zr.File) > 0 && zr.File[0].Name == "mimetype" {
		var held bytes.Buffer
		if _, err := unpack(zr.File[0], &held, maxTypeName); err == nil {
			return namesContainer(held.String())
		}
	}

	return hasSignatureFile(zr) || slices.ContainsFunc(zr.File, func(f *zip.File) bool {
		return f.Name == "META-INF/manifest.xml"
	})
}

// namesContainer tells whether the content of a "mimetype" entry is a container's.
func namesContainer(mimetype string) bool {
	kind := strings.TrimSpace(strings.TrimPrefix(mimetype, "\uFEFF"))

	return strings.HasPrefix(kind, "application/vnd.etsi.asic-") || strings.HasPrefix(kind, "application/vnd.bdoc")
}

// startsAsContainer tells whether the first file in an archive, as a program that
// reads from the front finds it, says that this is a container.
func startsAsContainer(data []byte) bool {
	const fixed = 30 // the part of a record in front of the name
	if len(data) < fixed {
		return false
	}
	method := binary.LittleEndian.Uint16(data[8:])
	name := fixed + int(binary.LittleEndian.Uint16(data[26:]))
	from := name + int(binary.LittleEndian.Uint16(data[28:]))
	if from > len(data) || string(data[fixed:name]) != "mimetype" {
		return false
	}

	var content io.Reader = bytes.NewReader(data[from:min(len(data), from+4*maxTypeName)])
	if method == zip.Deflate {
		content = flate.NewReader(content)
	}
	kind, _ := io.ReadAll(io.LimitReader(content, maxTypeName))

	return namesContainer(string(kind))
}

func hasSignatureFile(zr *zip.Reader) bool {
	return slices.ContainsFunc(zr.File, func(f *zip.File) bool { return asice.IsSignatureFile(f.Name) })
}

func hasCAdESFile(zr *zip.Reader) bool {
	return slices.ContainsFunc(zr.File, func(f *zip.File) bool {
		return asice.IsSignatureFile(f.Name) && strings.HasSuffix(f.Name, ".p7s")
	})
}

// Assemble builds a new ASiC-E from document(s) + detached XAdES signature(s)
// after checking references (file-mode path, /documents/assemble).
func Assemble(docs, signatures []File) ([]byte, error) {
	names := make([]string, len(docs))
	for i, d := range docs {
		names[i] = d.Name
	}
	if err := refuseRepeated(names); err != nil {
		return nil, err
	}
	if err := asice.CheckReferences(docs, signatures); err != nil {
		return nil, err
	}

	return asice.BuildContainer(docs, signatures, nil)
}

// Complete fills LVRTC's FILELESS ASiC-E with the source bytes
// (asice.AddDocuments) — the primary MVP hash-only path
// (/documents/{id}/complete). The signature is a new one here, so one that names
// a file by SHA-1 is refused (ErrSHA1Digest): AddDocuments, which also fills
// containers signed long ago, takes it.
func Complete(filelessContainer []byte, docs []File) ([]byte, error) {
	if err := checkNames(filelessContainer); err != nil {
		return nil, err
	}
	if err := refuseSHA1(filelessContainer); err != nil {
		return nil, err
	}

	return asice.AddDocuments(filelessContainer, docs)
}

// sha1Method is the ds:DigestMethod of a SHA-1 digest.
const sha1Method = "http://www.w3.org/2000/09/xmldsig#sha1"

// refuseSHA1 refuses a container with a signature that names a file by SHA-1.
func refuseSHA1(container []byte) error {
	_, signatures, _, err := asice.Inspect(container)
	if err != nil {
		return err
	}
	for _, s := range signatures {
		for _, ref := range s.References {
			if ref.Algorithm == sha1Method {
				return ErrSHA1Digest
			}
		}
	}

	return nil
}

// AddSignature adds a parallel (co-sign) signature to an existing container
// (/documents/{id}/add-signature, the Envelope multi-signer seam D1).
func AddSignature(container, signature []byte) ([]byte, error) {
	if err := checkNames(container); err != nil {
		return nil, err
	}

	return asice.AddSignature(container, signature)
}

// CoSign merges the signature(s) from the signer's FILELESS hash-only result into
// an existing container as parallel co-signature(s) — the path taken when the
// document being signed is itself an ASiC-E container. It adds the new signature
// alongside the existing ones over the same data objects (a merge), rather than
// wrapping the whole container as a new data object (which would nest a container
// inside a container).
func CoSign(container, fileless []byte) ([]byte, error) {
	for _, c := range [][]byte{container, fileless} {
		if err := checkNames(c); err != nil {
			return nil, err
		}
	}

	return asice.CoSign(container, fileless)
}

// DataObjects returns a container's inner data objects (the signed files) with
// their bytes, so the caller can compute the per-file digests a parallel
// co-signature must reference — a co-signature signs the container's inner files,
// not the container blob as a whole.
func DataObjects(container []byte) ([]File, error) {
	if err := checkNames(container); err != nil {
		return nil, err
	}

	return asice.DataObjects(container)
}

// maxCompared bounds what a comparison unpacks of one container. The files are hashed
// as they are unpacked and never held, so this bounds time, not memory.
const maxCompared = 1 << 30

// maxSignatureFile bounds one signature file, which is held to be read: what the
// container library reads, so that a container taken at the upload can be signed.
var maxSignatureFile = asice.DefaultLimits.MaxXMLBytes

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
		if !asice.IsSignatureFile(f.Name) {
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

// contents lists a container's data objects as name and digest, sorted, and its
// signatures.
func contents(container []byte) (objects []string, signed signatures, err error) {
	signed.values = map[string]int{}

	if err := checkNames(container); err != nil {
		return nil, signed, err
	}
	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if err != nil {
		return nil, signed, err
	}

	left := int64(maxCompared)
	for _, f := range zr.File {
		signature := asice.IsSignatureFile(f.Name)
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
			return nil, signed, err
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
