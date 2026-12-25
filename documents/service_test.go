package documents

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/signbyte/document-store/kms"
	"github.com/signbyte/document-store/packaging"
	"github.com/signbyte/document-store/s3"
	"github.com/signbyte/document-store/store"
)

// Signed/unsigned upload detection lives at the user-facing upload route (the
// document gate) — see the routes package tests; this package's Ingest treats
// bytes opaquely apart from the container-manifest capture.

func newTestService(t *testing.T, ttl time.Duration) *Service {
	t.Helper()
	k, _, err := kms.NewLocal(nil)
	if err != nil {
		t.Fatalf("kms: %v", err)
	}

	return New(store.NewMemory(), s3.NewMemory(), k, ttl)
}

func TestIngestCanonicalHashAndRoundTrip(t *testing.T) {
	svc := newTestService(t, time.Hour)
	ctx := context.Background()
	data := []byte("hello eIDAS world")

	doc, err := svc.Ingest(ctx, IngestInput{Owner: "owner-1", Filename: "a.txt", Mime: "text/plain", Data: data})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// B1 invariant: the stored content_hash is exactly base64(SHA-256(bytes)),
	// computed once and never recomputed downstream.
	sum := sha256.Sum256(data)
	want := base64.StdEncoding.EncodeToString(sum[:])
	if doc.ContentHash != want {
		t.Fatalf("content_hash = %q, want %q", doc.ContentHash, want)
	}
	if doc.Kind != "source" || doc.Status != "received" || doc.PreservationClass != "none" {
		t.Fatalf("unexpected defaults: kind=%s status=%s presv=%s", doc.Kind, doc.Status, doc.PreservationClass)
	}
	if doc.Size != int64(len(data)) {
		t.Fatalf("size = %d, want %d", doc.Size, len(data))
	}

	// Content round-trips through envelope encryption.
	_, got, err := svc.Content(ctx, doc.ID, store.Caller{Sub: "owner-1"})
	if err != nil {
		t.Fatalf("Content: %v", err)
	}
	if string(got) != string(data) {
		t.Fatalf("decrypted bytes != original")
	}
}

func TestNoIDOR(t *testing.T) {
	svc := newTestService(t, time.Hour)
	ctx := context.Background()

	doc, err := svc.Ingest(ctx, IngestInput{Owner: "owner-1", Data: []byte("secret")})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	// A different owner cannot read the metadata or the content.
	if _, err := svc.Get(ctx, doc.ID, store.Caller{Sub: "owner-2"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Get cross-owner: err = %v, want ErrNotFound", err)
	}
	if _, _, err := svc.Content(ctx, doc.ID, store.Caller{Sub: "owner-2"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Content cross-owner: err = %v, want ErrNotFound", err)
	}
}

func TestDeleteDestroysBytes(t *testing.T) {
	svc := newTestService(t, time.Hour)
	ctx := context.Background()

	doc, err := svc.Ingest(ctx, IngestInput{Owner: "owner-1", Data: []byte("bytes")})
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if _, err := svc.Delete(ctx, doc.ID, store.Caller{Sub: "owner-1"}); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	// The sole holder removing access leaves the document's ACL empty, so it
	// leaves their view entirely (ErrNotFound) and its bytes are purged.
	if _, _, err := svc.Content(ctx, doc.ID, store.Caller{Sub: "owner-1"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Content after delete: err = %v, want ErrNotFound", err)
	}
}

// buildContainer makes an unsigned container over the given files.
func buildContainer(t *testing.T, files ...packaging.File) []byte {
	t.Helper()

	c, err := packaging.BuildUnsigned(files)
	if err != nil {
		t.Fatalf("build container: %v", err)
	}

	return c
}

// withSignature adds one signature over the container's data objects: the right
// references and digests, no real signature value.
func withSignature(t *testing.T, container []byte) []byte {
	t.Helper()

	objs, err := packaging.DataObjects(container)
	if err != nil {
		t.Fatalf("data objects: %v", err)
	}
	var refs strings.Builder
	for i, o := range objs {
		fmt.Fprintf(&refs, `<ds:Reference Id="r%d" URI="%s">`+
			`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`+
			`<ds:DigestValue>%s</ds:DigestValue></ds:Reference>`, i, o.Name, CanonicalHash(o.Data))
	}
	signed, err := packaging.AddSignature(container, []byte(`<?xml version="1.0" encoding="UTF-8"?>`+
		`<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#">`+
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="S"><ds:SignedInfo>`+
		refs.String()+`</ds:SignedInfo><ds:SignatureValue>Zm9v</ds:SignatureValue>`+
		`</ds:Signature></asic:XAdESSignatures>`))
	if err != nil {
		t.Fatalf("add signature: %v", err)
	}

	return signed
}

// rezip writes the same entries again, last first and uncompressed: what another
// writer of the same container may produce.
func rezip(t *testing.T, container []byte) []byte {
	t.Helper()

	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range slices.Backward(zr.File) {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: f.Name, Method: zip.Store})
		if err != nil {
			t.Fatalf("create %s: %v", f.Name, err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatalf("write %s: %v", f.Name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	return buf.Bytes()
}

func TestReplaceContainerKeepLatest(t *testing.T) {
	svc := newTestService(t, time.Hour)
	ctx := context.Background()

	v1 := buildContainer(t, packaging.File{Name: "a.txt", Data: []byte("orig")})
	v2 := withSignature(t, v1)

	src, err := svc.Ingest(ctx, IngestInput{Owner: "alice", Data: []byte("orig")})
	if err != nil {
		t.Fatalf("ingest source: %v", err)
	}
	cont, err := svc.Ingest(ctx, IngestInput{Owner: "alice", Kind: "container", ParentID: src.ID, Data: v1})
	if err != nil {
		t.Fatalf("ingest container: %v", err)
	}

	updated, err := svc.ReplaceContainer(ctx, store.Caller{Sub: "alice"}, cont, cont.ContentHash, v1, v2)
	if err != nil {
		t.Fatalf("replace: %v", err)
	}
	if updated.ID != cont.ID {
		t.Fatalf("replace changed the container id")
	}

	// The bytes round-trip the NEW version through envelope encryption.
	_, got, err := svc.Content(ctx, cont.ID, store.Caller{Sub: "alice"})
	if err != nil {
		t.Fatalf("content: %v", err)
	}
	if !bytes.Equal(got, v2) {
		t.Fatalf("content is not the new version")
	}

	// keep-latest: still exactly one container (+ the source) — no version pile.
	docs, err := svc.List(ctx, store.Caller{Sub: "alice"}, 0, "")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(docs) != 2 {
		t.Fatalf("alice has %d docs, want 2 (source + one container)", len(docs))
	}

	// The stale base hash (the v1 hash) is rejected by the CAS.
	if _, err := svc.ReplaceContainer(ctx, store.Caller{Sub: "alice"}, cont, cont.ContentHash, v1, withSignature(t, v2)); !errors.Is(err, store.ErrChainAdvanced) {
		t.Fatalf("stale CAS: err=%v want ErrChainAdvanced", err)
	}

	// Bytes that are not the ones the expected hash names are refused too.
	if _, err := svc.ReplaceContainer(ctx, store.Caller{Sub: "alice"}, updated, updated.ContentHash, v1, withSignature(t, v2)); !errors.Is(err, store.ErrChainAdvanced) {
		t.Fatalf("wrong current bytes: err=%v want ErrChainAdvanced", err)
	}
}

// A signed head is only ever replaced by the same document: a container keeps its
// data objects and signatures, a PDF stays a PDF and never gets shorter. A refused
// file leaves the stored bytes as they were.
func TestReplaceContainerHoldsTheSameDocument(t *testing.T) {
	a := packaging.File{Name: "a.txt", Data: []byte("alpha")}
	b := packaging.File{Name: "b.txt", Data: []byte("beta")}
	signed := withSignature(t, buildContainer(t, a, b))
	pdf := []byte("%PDF-1.7\nthe signed pdf\n%%EOF")
	// A signature that covers the file but for its own value, <00>.
	covered := []byte("%PDF-1.7\nthe text\n/ByteRange [0 44 048 007] <00>\n%%EOF\nmore")

	cases := []struct {
		name    string
		kind    string
		current []byte
		next    []byte
		refused bool
	}{
		{"one more signature", "container", signed, withSignature(t, signed), false},
		{"written again in another order and compression", "container", signed, rezip(t, signed), false},
		{"a signature fewer", "container", signed, buildContainer(t, a, b), true},
		{"a data object fewer", "container", signed, withSignature(t, buildContainer(t, a)), true},
		{"a data object changed", "container", signed, withSignature(t, buildContainer(t, a, packaging.File{Name: "b.txt", Data: []byte("other")})), true},
		{"a data object renamed", "container", signed, withSignature(t, buildContainer(t, a, packaging.File{Name: "c.txt", Data: b.Data})), true},
		{"not a container", "container", signed, []byte("error page"), true},
		{"a longer PDF", "pdf", pdf, append(bytes.Clone(pdf), "\nmore\n%%EOF"...), false},
		{"a shorter PDF", "pdf", pdf, []byte("%PDF-1.7\n%%EOF"), true},
		{"not a PDF", "pdf", pdf, []byte("a long enough answer that is not a PDF at all"), true},
		{"a container that holds the PDF", "pdf", pdf, withSignature(t, buildContainer(t, packaging.File{Name: "a.pdf", Data: pdf})), true},
		{"a PDF added to, its signed bytes kept", "pdf", covered, append(bytes.Clone(covered), "\nadded"...), false},
		{"a longer PDF with other text under the signature", "pdf", covered, append(bytes.Replace(bytes.Clone(covered), []byte("text"), []byte("TEXT"), 1), "\nadded"...), true},
		{"a longer PDF with other bytes after the signature", "pdf", covered, append(bytes.Replace(bytes.Clone(covered), []byte("%%EOF"), []byte("%%eof"), 1), "\nadded"...), true},
		{"what no signature covers may change", "pdf", covered, bytes.Replace(bytes.Clone(covered), []byte("more"), []byte("less"), 1), false},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t, time.Hour)
			ctx := context.Background()

			src, err := svc.Ingest(ctx, IngestInput{Owner: "alice", Data: []byte("orig")})
			if err != nil {
				t.Fatalf("ingest source: %v", err)
			}
			head, err := svc.Ingest(ctx, IngestInput{Owner: "alice", Kind: tt.kind, ParentID: src.ID, Data: tt.current})
			if err != nil {
				t.Fatalf("ingest head: %v", err)
			}

			want := tt.next
			_, err = svc.ReplaceContainerArchived(ctx, store.Caller{Sub: "alice"}, head, head.ContentHash, tt.current, tt.next)
			switch {
			case tt.refused:
				if !errors.Is(err, ErrNotTheSameDocument) {
					t.Fatalf("err = %v, want ErrNotTheSameDocument", err)
				}
				want = tt.current
			case err != nil:
				t.Fatalf("replace: %v", err)
			}

			doc, got, err := svc.Content(ctx, head.ID, store.Caller{Sub: "alice"})
			if err != nil {
				t.Fatalf("content: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("stored bytes are not the expected ones")
			}
			if tt.refused && doc.PreservationClass != "none" {
				t.Fatalf("preservation class = %q after a refusal", doc.PreservationClass)
			}
		})
	}
}

func TestSweepExpiresAndPurges(t *testing.T) {
	// ttl = -1s → every ingest is immediately expired.
	svc := newTestService(t, -time.Second)
	ctx := context.Background()

	d1, _ := svc.Ingest(ctx, IngestInput{Owner: "o", Data: []byte("a")})
	d2, _ := svc.Ingest(ctx, IngestInput{Owner: "o", Data: []byte("b")})

	n, err := svc.Sweep(ctx, time.Now(), 100)
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if n != 2 {
		t.Fatalf("swept %d, want 2", n)
	}
	for _, id := range []string{d1.ID, d2.ID} {
		if _, _, err := svc.Content(ctx, id, store.Caller{Sub: "o"}); !errors.Is(err, ErrGone) {
			t.Fatalf("Content after sweep for %s: err = %v, want ErrGone", id, err)
		}
	}
}
