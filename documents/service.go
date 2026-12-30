// Package documents is the Document Service's domain core: it composes the
// metadata store, the encrypted S3 blob store, and the KMS to own the document
// bytes + the canonical hash (B1/B2/S4). It performs NO audit emission and reads
// NO request context — the routes layer owns authZ + the three audit regimes and
// passes a plain context here. The 24h TTL clock lives here (distinct from the
// SignAPI session TTL).
package documents

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
	"go.uber.org/zap"

	"github.com/signbyte/document-store/kms"
	"github.com/signbyte/document-store/packaging"
	"github.com/signbyte/document-store/s3"
	"github.com/signbyte/document-store/store"
)

// ErrGone is returned when a document's bytes are no longer available (purged on
// TTL/manual-delete) even though the metadata row may still exist.
var ErrGone = errors.New("documents: bytes no longer available")

// ErrNotTheSameDocument is returned when the bytes offered to replace a signed
// document do not hold what it holds. Nothing is stored.
var ErrNotTheSameDocument = errors.New("documents: the new file is not the same document")

// ErrUnavailable is returned when the database did not answer
// (store.ErrUnavailable), and by Content also when the file store cannot be
// read. It says nothing about the stored document, and a later call may succeed.
var ErrUnavailable = store.ErrUnavailable

// ErrIntegrity is returned by Content when the stored content cannot be opened
// or verified: the key reference, the key or the stored bytes are not what was
// written.
var ErrIntegrity = errors.New("documents: stored content failed verification")

// Service owns document bytes + the canonical hash.
type Service struct {
	store store.Store
	blob  s3.Store
	kms   kms.KMS
	ttl   time.Duration
	log   *zap.Logger

	// putBase is the part of the time a write to the file store may take that
	// does not depend on its size.
	putBase time.Duration
	// stopping ends when the service is told to stop.
	stopping context.Context
	stop     context.CancelFunc
}

// WithLogger sets where the service reports an object it had to leave in the file
// store. Without it nothing is reported.
func (s *Service) WithLogger(log *zap.Logger) *Service {
	s.log = log

	return s
}

// New builds the service. ttl is the 24h retention window applied at ingest.
func New(st store.Store, blob s3.Store, k kms.KMS, ttl time.Duration) *Service {
	stopping, stop := context.WithCancel(context.Background())

	return &Service{
		store: st, blob: blob, kms: k, ttl: ttl, log: zap.NewNop(),
		putBase: putBase, stopping: stopping, stop: stop,
	}
}

// CanonicalHash is the B1 digest: base64(SHA-256(bytes)). It is computed ONCE at
// ingest and stored on the row; the Orchestrator fetches it, never recomputes.
func CanonicalHash(data []byte) string {
	sum := sha256.Sum256(data)

	return base64.StdEncoding.EncodeToString(sum[:])
}

// IngestInput is one new blob to store (a `source` upload or an assembled
// `container`). Mime defaults to application/octet-stream; Kind to "source".
type IngestInput struct {
	Owner string
	// Serial is the caller's eIDAS identity code, used only to read the row back after
	// insert. A co-signer creating the first container is on the chain ACL by serial (not
	// by sub), so the read-back must present it — otherwise the co-signer's own first sign
	// fails the ACL check. Empty for a plain upload (the creator's sub ACL covers it).
	Serial            string
	TenantID          string
	Kind              string // "" → source
	ParentID          string
	Filename          string
	Mime              string
	PreservationClass string
	Status            string // "" → received (source) ; callers set "signed" for containers
	// OwnerKind is "sub" (a person, the default) or "product". A product owner
	// needs TenantID — the organisation is half of who owns the document.
	OwnerKind string
	// RetentionClass is "ttl" (the default) or "durable". Under "ttl" this
	// service dates the document itself, as it always has. Under "durable" the
	// date is the owner's: RetentionUntil as given, nil included, and nil means
	// nothing removes the document until the owner does.
	RetentionClass string
	RetentionUntil *time.Time
	Data           []byte
}

// Ingest computes the canonical hash, envelope-encrypts the bytes (fresh per-object
// data key, KMS-wrapped), stores the ciphertext in S3, and persists the metadata
// row. A document stored under the default class is dated here, as it always has
// been (retention_until = now + ttl); a durable one carries whatever date its owner
// gave, including none at all. On a metadata failure the orphan blob is cleaned up.
//
// Detection of an uploaded ALREADY-SIGNED file (kind override) is the caller's
// concern: the user-facing upload route runs the document gate on the raw
// upload and sets Kind/Status accordingly; internal callers set their Kind
// explicitly. Container detection stays here (every stored container needs its
// inner-file manifest captured, whatever the caller).
//
// A container in which one name stands twice is refused
// (packaging.ErrDuplicateNames), and so is an uploaded one that was changed
// after it was signed (packaging.ErrChangedAfterSigning) or holds signatures of
// two forms (packaging.ErrMixedSignatures); nothing is stored.
//
// For an uploaded container (no Kind given) the row records whether it holds a
// signature. For every container it records which of its files not every signature
// covers, and which hold such a file themselves. A signature made here covers every
// file, so those marks hold for the life of the document.
func (s *Service) Ingest(ctx context.Context, in IngestInput) (*store.Document, error) {
	if err := packaging.CheckUpload(in.Data); err != nil {
		return nil, err
	}

	mime := in.Mime
	if mime == "" {
		mime = "application/octet-stream"
	}

	// Detect an ASiC-E container and capture its inner-file manifest in one pass.
	// A raw upload that is already a container is recorded as a signed container, so
	// signing it co-signs a parallel signature INTO it rather than wrapping it as a
	// nested data object; the manifest lets the portal list its contents without
	// unzipping. Assembled/co-signed containers set Kind explicitly — their inner
	// files are still captured here. A plain source yields nothing.
	var innerFiles []store.ManifestFile
	var hasSignatures *bool
	if files, isContainer := packaging.Inspect(in.Data); isContainer {
		marks, err := packaging.Coverage(in.Data)
		if in.Kind == "" {
			if err != nil {
				return nil, err
			}
			hasSignatures = &marks.Signed

			in.Kind = "container"
			if in.Status == "" {
				in.Status = "signed"
			}
		}
		innerFiles = manifestFiles(files, marks)
	}

	hash := CanonicalHash(in.Data)

	plainKey, wrapped, err := s.kms.GenerateDataKey()
	if err != nil {
		return nil, err
	}
	sealed, err := kms.Seal(plainKey, in.Data)
	if err != nil {
		return nil, err
	}

	objKey := ulid.Make().String()
	if err := s.put(ctx, objKey, sealed); err != nil {
		return nil, err
	}

	id, err := s.store.Insert(ctx, store.InsertInput{
		Owner:             in.Owner,
		TenantID:          in.TenantID,
		Kind:              in.Kind,
		ParentID:          in.ParentID,
		CallerSerial:      in.Serial,
		Filename:          in.Filename,
		StorageRef:        objKey,
		ContentHash:       hash,
		Mime:              mime,
		Size:              int64(len(in.Data)),
		Status:            in.Status,
		EncryptionKeyRef:  base64.StdEncoding.EncodeToString(wrapped),
		PreservationClass: in.PreservationClass,
		OwnerKind:         in.OwnerKind,
		RetentionClass:    in.RetentionClass,
		RetentionUntil:    s.retentionFor(in),
		InnerFiles:        innerFiles,
		HasSignatures:     hasSignatures,
	})
	if err != nil {
		s.discardUnwritten(ctx, objKey, err)

		return nil, err
	}

	// Read the row back under the caller's full identity (sub + serial). A new source
	// carries its creator's seeded sub ACL; a first container inherits the chain root's
	// ACL, where a co-signer signing first is granted by serial, not by sub — so without
	// the serial the co-signer could not read back the container they just created.
	//
	// A product-owned row is seeded onto the PRODUCT, so the read-back has to present
	// the same principal: handing the product's own id over as a subject matches
	// nothing, and the upload would answer "not found" for a document it just stored.
	caller := store.Caller{Sub: in.Owner, Serial: in.Serial}
	if in.OwnerKind == store.PrincipalProduct {
		caller = store.Caller{Product: in.Owner, Tenant: in.TenantID}
	}

	return s.store.Get(ctx, id, caller)
}

// retentionFor decides the date a new row carries. The service owns the clock for
// the default class and always has; under the durable class the date belongs to the
// owner, so whatever it gave is used verbatim — nil included, which is what makes a
// document nothing sweeps.
func (s *Service) retentionFor(in IngestInput) *time.Time {
	if in.RetentionClass == store.RetentionDurable {
		return in.RetentionUntil
	}

	until := time.Now().Add(s.ttl)

	return &until
}

// BundleEntry names one member of a rebundled set, in final order: either an
// inner file already inside the bundle (Name) or a newly staged loose source to
// absorb (SourceID). Exactly one is set.
type BundleEntry struct {
	Name     string
	SourceID string
}

// uniqueObjectName makes a container-root data-object name unique within the
// set, suffixing " (2)", " (3)", … before the extension on a collision (two
// uploads may legitimately share a filename, but a container's entries cannot).
func uniqueObjectName(seen map[string]bool, name string, index int) string {
	if name == "" {
		name = fmt.Sprintf("document-%d", index+1)
	}
	candidate := name
	for n := 2; seen[candidate]; n++ {
		if i := strings.LastIndexByte(name, '.'); i > 0 {
			candidate = fmt.Sprintf("%s (%d)%s", name[:i], n, name[i:])
		} else {
			candidate = fmt.Sprintf("%s (%d)", name, n)
		}
	}
	seen[candidate] = true

	return candidate
}

// bundleFilename derives the bundle's default filename from its first inner
// file: the basename with the extension swapped for .asice.
func bundleFilename(first string) string {
	if first == "" {
		return "container.asice"
	}
	if i := strings.LastIndexByte(first, '.'); i > 0 {
		return first[:i] + ".asice"
	}

	return first + ".asice"
}

// manifestFiles is a container's inner-file manifest for the metadata row.
func manifestFiles(inner []packaging.InnerFile, marks packaging.FileMarks) []store.ManifestFile {
	files := make([]store.ManifestFile, len(inner))
	for i, f := range inner {
		files[i] = store.ManifestFile{
			Name: f.Name, MediaType: f.MediaType, Size: f.Size,
			NotSignedByAll: marks.NotSignedByAll[f.Name], HoldsUnsignedFile: marks.HoldsUnsigned[f.Name],
		}
	}

	return files
}

// bundleFiles is the manifest of a bundle made here. Nobody has signed the bundle
// itself, so a file is marked only for what it holds. One that cannot be read is
// kept without marks: the list a signature is made over is refused for it.
func bundleFiles(bundle []byte) []store.ManifestFile {
	inner, _ := packaging.Inspect(bundle)
	marks, _ := packaging.Coverage(bundle)

	return manifestFiles(inner, marks)
}

// sealAndStore envelope-encrypts bytes with a fresh data key and stores the
// ciphertext, returning the object key and the wrapped key (base64).
func (s *Service) sealAndStore(ctx context.Context, data []byte) (objKey, keyRef string, err error) {
	plainKey, wrapped, err := s.kms.GenerateDataKey()
	if err != nil {
		return "", "", err
	}
	sealed, err := kms.Seal(plainKey, data)
	if err != nil {
		return "", "", err
	}
	objKey = ulid.Make().String()
	if err := s.put(ctx, objKey, sealed); err != nil {
		return "", "", err
	}

	return objKey, base64.StdEncoding.EncodeToString(wrapped), nil
}

// Bundle packages the owner's loose source documents into ONE unsigned ASiC-E
// bundle — the at-rest form of a signing set (one file or many) and its chain root. The bundle
// holds the files in the given (sender-set) order; the loose source rows are
// absorbed (deleted, blobs destroyed) in the same transaction, so the set has
// exactly one row from here on. The first signature later merges into the
// bundle like any parallel co-signature. Filename defaults to the first file's
// basename + ".asice".
func (s *Service) Bundle(ctx context.Context, owner, tenantID string, sourceIDs []string, filename string) (*store.Document, error) {
	if len(sourceIDs) < 1 {
		return nil, store.ErrNotBundleable
	}
	caller := store.Caller{Sub: owner}

	seen := map[string]bool{}
	files := make([]packaging.File, 0, len(sourceIDs))
	for i, id := range sourceIDs {
		doc, data, err := s.Content(ctx, id, caller)
		if err != nil {
			return nil, err
		}
		if doc.Owner != owner || !store.Bundleable(doc.Kind, doc.Status) {
			return nil, store.ErrNotBundleable
		}
		files = append(files, packaging.File{Name: uniqueObjectName(seen, doc.Filename, i), Data: data})
	}
	if filename == "" {
		filename = bundleFilename(files[0].Name)
	}

	bundle, err := packaging.BuildUnsigned(files)
	if err != nil {
		return nil, err
	}

	objKey, keyRef, err := s.sealAndStore(ctx, bundle)
	if err != nil {
		return nil, err
	}

	id, absorbed, err := s.store.Bundle(ctx, store.BundleInput{
		Owner:            owner,
		TenantID:         tenantID,
		SourceIDs:        sourceIDs,
		Filename:         filename,
		StorageRef:       objKey,
		ContentHash:      CanonicalHash(bundle),
		Mime:             packaging.MimeType,
		Size:             int64(len(bundle)),
		EncryptionKeyRef: keyRef,
		RetentionUntil:   time.Now().Add(s.ttl),
		InnerFiles:       bundleFiles(bundle),
	})
	if err != nil {
		s.discardUnwritten(ctx, objKey, err)

		return nil, err
	}

	// Ordering: the bundle row is committed; now destroy the absorbed loose
	// blobs. A failed delete leaves a harmless orphan, never data loss.
	for _, ref := range absorbed {
		if ref.StorageRef != "" {
			s.discard(ctx, ref.StorageRef)
		}
	}

	return s.store.Get(ctx, id, caller)
}

// Rebundle rebuilds an UNSIGNED bundle from the given entries — a draft edit:
// add (SourceID), remove (omit), reorder (entry order). It replaces the
// bundle's bytes in place under the keep-latest CAS, refreshes the inner-file
// manifest, and absorbs newly staged sources. A signed container never comes
// here (store.ErrNotBundleable).
func (s *Service) Rebundle(ctx context.Context, owner, id string, entries []BundleEntry) (*store.Document, error) {
	if len(entries) < 1 {
		return nil, store.ErrNotBundleable
	}
	caller := store.Caller{Sub: owner}

	cur, curBytes, err := s.Content(ctx, id, caller)
	if err != nil {
		return nil, err
	}
	if cur.Owner != owner || cur.Kind != "container" || cur.Status != "received" {
		return nil, store.ErrNotBundleable
	}
	existing, err := packaging.DataObjects(curBytes)
	if err != nil {
		return nil, err
	}
	byName := make(map[string][]byte, len(existing))
	for _, o := range existing {
		byName[o.Name] = o.Data
	}

	seen := map[string]bool{}
	files := make([]packaging.File, 0, len(entries))
	var absorb []string
	for i, e := range entries {
		switch {
		case e.Name != "" && e.SourceID == "":
			data, ok := byName[e.Name]
			if !ok {
				return nil, store.ErrNotFound
			}
			files = append(files, packaging.File{Name: uniqueObjectName(seen, e.Name, i), Data: data})
		case e.SourceID != "" && e.Name == "":
			doc, data, err := s.Content(ctx, e.SourceID, caller)
			if err != nil {
				return nil, err
			}
			if doc.Owner != owner || !store.Bundleable(doc.Kind, doc.Status) {
				return nil, store.ErrNotBundleable
			}
			absorb = append(absorb, e.SourceID)
			files = append(files, packaging.File{Name: uniqueObjectName(seen, doc.Filename, i), Data: data})
		default:
			return nil, store.ErrNotBundleable
		}
	}

	bundle, err := packaging.BuildUnsigned(files)
	if err != nil {
		return nil, err
	}

	objKey, keyRef, err := s.sealAndStore(ctx, bundle)
	if err != nil {
		return nil, err
	}

	doc, old, absorbed, err := s.store.Rebundle(ctx, store.RebundleInput{
		Owner:            owner,
		ID:               id,
		ExpectedHash:     cur.ContentHash,
		StorageRef:       objKey,
		ContentHash:      CanonicalHash(bundle),
		Size:             int64(len(bundle)),
		EncryptionKeyRef: keyRef,
		InnerFiles:       bundleFiles(bundle),
		AbsorbSourceIDs:  absorb,
	})
	if err != nil {
		s.discardUnwritten(ctx, objKey, err)

		return nil, err
	}

	if old != nil && old.StorageRef != "" {
		s.discard(ctx, old.StorageRef)
	}
	for _, ref := range absorbed {
		if ref.StorageRef != "" {
			s.discard(ctx, ref.StorageRef)
		}
	}

	return doc, nil
}

// ReplaceContainer hard-replaces a signed head's bytes in place (keep-latest): it
// encrypts + stores the new bytes, atomically swaps the row to point at them
// ONLY IF its content hash is still expectedHash (optimistic CAS — else
// store.ErrChainAdvanced), then destroys the prior blob. The chain keeps exactly
// one head. The new blob is rolled back if the swap fails. Returns the updated
// row.
//
// head is the row being replaced and current its bytes, which must be the ones
// expectedHash names. Nothing is stored unless newBytes is the same document as
// current (ErrNotTheSameDocument; see sameDocument), and caller holds the right to
// sign on the chain (store.ErrNotCosigner).
func (s *Service) ReplaceContainer(ctx context.Context, caller store.Caller, head *store.Document, expectedHash string, current, newBytes []byte) (*store.Document, error) {
	return s.replaceContainer(ctx, caller, head, expectedHash, current, newBytes, "")
}

// ReplaceContainerArchived is ReplaceContainer for the archive-timestamped form
// of a signed head (B-LT → B-LTA): the same swap, and in the same database write
// the row is upgraded to long-term preservation. The bytes and the fact commit
// together — a refused fact leaves the document untouched, and a swapped
// document is always recorded as archive-timestamped. It replaces the signed file,
// so it asks for the same right as a signature.
func (s *Service) ReplaceContainerArchived(ctx context.Context, caller store.Caller, head *store.Document, expectedHash string, current, archived []byte) (*store.Document, error) {
	return s.replaceContainer(ctx, caller, head, expectedHash, current, archived, "preservation")
}

// sameDocument says whether next may take the place of current. A signed PDF is
// added to, never rewritten: its new form is still a PDF, is not shorter, and has
// every byte that a signature in current covers. A container keeps the same data
// objects and loses no signature.
func sameDocument(kind string, current, next []byte) error {
	if kind == "pdf" {
		// At the very start, as the intake requires it: a container that holds a PDF
		// has the same mark a little further on.
		if !bytes.HasPrefix(next, []byte("%PDF-")) {
			return fmt.Errorf("%w: it is not a PDF", ErrNotTheSameDocument)
		}
		if len(next) < len(current) {
			return fmt.Errorf("%w: the PDF is shorter than the one it replaces", ErrNotTheSameDocument)
		}
		if !keepsSignedBytes(current, next) {
			return fmt.Errorf("%w: bytes that a signature covers are not the same", ErrNotTheSameDocument)
		}

		return nil
	}

	if err := packaging.SameDocuments(current, next); err != nil {
		return fmt.Errorf("%w: %w", ErrNotTheSameDocument, err)
	}

	return nil
}

// byteRange is a PDF signature's statement of what it covers: two stretches of the
// file, each as an offset and a length, with the signature itself between them.
var byteRange = regexp.MustCompile(`/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]`)

// keepsSignedBytes reports whether next has, at the same places, every byte that a
// signature in current covers. A signature whose bytes changed is no longer valid.
// Ranges that do not fit the file are passed over: they cover nothing in it.
func keepsSignedBytes(current, next []byte) bool {
	for _, m := range byteRange.FindAllSubmatch(current, -1) {
		for _, stretch := range [][2][]byte{{m[1], m[2]}, {m[3], m[4]}} {
			from, ferr := strconv.Atoi(string(stretch[0]))
			length, lerr := strconv.Atoi(string(stretch[1]))
			if ferr != nil || lerr != nil || from > len(current) || length > len(current)-from {
				continue
			}
			if from+length > len(next) || !bytes.Equal(current[from:from+length], next[from:from+length]) {
				return false
			}
		}
	}

	return true
}

// replaceContainer is the shared body: check, encrypt + store, CAS-swap the row
// (with an optional preservation class recorded in the same write), destroy the
// prior blob.
func (s *Service) replaceContainer(ctx context.Context, caller store.Caller, head *store.Document, expectedHash string, current, newBytes []byte, preservationClass string) (*store.Document, error) {
	// The check below speaks about current, so current has to be what the swap
	// replaces.
	if CanonicalHash(current) != expectedHash {
		return nil, store.ErrChainAdvanced
	}
	if head.Kind != "pdf" {
		if err := packaging.CheckNewNames(current, newBytes); err != nil {
			return nil, err
		}
		// A container stored over a bound stays over it, and still takes what
		// keeps it valid, such as its archive timestamp.
		if packaging.CheckBounds(current) == nil {
			if err := packaging.CheckBounds(newBytes); err != nil {
				return nil, err
			}
		}
	}
	if err := sameDocument(head.Kind, current, newBytes); err != nil {
		return nil, err
	}
	if head.Kind != "pdf" {
		err := packaging.CheckNewSignatures(current, newBytes)
		if errors.Is(err, packaging.ErrUnreadableSignatures) {
			return nil, fmt.Errorf("%w: %w", ErrNotTheSameDocument, err)
		}
		if err != nil {
			return nil, err
		}
	}

	hash := CanonicalHash(newBytes)

	plainKey, wrapped, err := s.kms.GenerateDataKey()
	if err != nil {
		return nil, err
	}
	sealed, err := kms.Seal(plainKey, newBytes)
	if err != nil {
		return nil, err
	}

	objKey := ulid.Make().String()
	if err := s.put(ctx, objKey, sealed); err != nil {
		return nil, err
	}

	doc, old, err := s.store.ReplaceContainerBlob(ctx, store.ReplaceInput{
		Caller:            caller,
		ID:                head.ID,
		ExpectedHash:      expectedHash,
		StorageRef:        objKey,
		ContentHash:       hash,
		Size:              int64(len(newBytes)),
		EncryptionKeyRef:  base64.StdEncoding.EncodeToString(wrapped),
		PreservationClass: preservationClass,
	})
	if err != nil {
		s.discardUnwritten(ctx, objKey, err)

		return nil, err
	}

	// Ordering: the pointer is committed; now destroy the superseded blob. A
	// failed delete leaves an object no record points at, never data loss.
	if old != nil && old.StorageRef != "" {
		s.discard(ctx, old.StorageRef)
	}

	return doc, nil
}

// GetContainerByParent returns the container that is a chain's head
// (ACL-authorized): its child container, or a signed container that is itself the
// chain root. Also used to re-resolve the existing container when a concurrent
// first co-sign lost the create race. ErrNotFound when there is none or the
// caller is off the ACL.
func (s *Service) GetContainerByParent(ctx context.Context, parentID string, caller store.Caller) (*store.Document, error) {
	return s.store.GetContainerByParent(ctx, parentID, caller)
}

// GetLatestSignedPdfByChain returns a chain's current signed PDF (ACL-authorized),
// used to re-resolve the current PDF for a PAdES co-sign (sign on top of it).
// ErrNotFound when none exists yet or the caller is off the ACL.
func (s *Service) GetLatestSignedPdfByChain(ctx context.Context, parentID string, caller store.Caller) (*store.Document, error) {
	return s.store.GetLatestSignedPdfByChain(ctx, parentID, caller)
}

// Get returns one ACL-authorized metadata row (no bytes).
func (s *Service) Get(ctx context.Context, id string, caller store.Caller) (*store.Document, error) {
	return s.store.Get(ctx, id, caller)
}

// Grant records standing ACL access (read / co-sign) on a document's chain for
// an invited participant. Idempotent.
func (s *Service) Grant(ctx context.Context, in store.GrantInput) error {
	return s.store.Grant(ctx, in)
}

// List returns the documents the caller may read (keyset by descending id).
func (s *Service) List(ctx context.Context, caller store.Caller, limit int, after string) ([]*store.Document, error) {
	return s.store.List(ctx, caller, limit, after)
}

// ListChains lists the caller's documents projected one live-head row per
// chain (the "always latest" view), keyset-paginated by chain root id.
func (s *Service) ListChains(ctx context.Context, caller store.Caller, limit int, after string, includeExpired bool) ([]*store.Chain, error) {
	return s.store.ListChains(ctx, caller, limit, after, includeExpired)
}

// GetChain reads ONE chain as its live head, addressed by any id in it. The
// screen that owns a document reads this rather than searching a listing for it:
// a listing may legitimately omit the chain, and a chain's own facts must not
// depend on that.
func (s *Service) GetChain(ctx context.Context, caller store.Caller, id string) (*store.Chain, error) {
	return s.store.GetChain(ctx, caller, id)
}

// ListHistory lists the owner's terminal chains — the history records that
// remain after storage is destroyed, for the bounded keep window.
func (s *Service) ListHistory(ctx context.Context, owner string, limit int, after string) ([]*store.HistoryChain, error) {
	return s.store.ListHistory(ctx, owner, limit, after)
}

// SweepHistory erases terminal metadata records older than the keep window.
func (s *Service) SweepHistory(ctx context.Context, before time.Time, limit int) (int, error) {
	return s.store.SweepHistory(ctx, before, limit)
}

// DeleteHistoryChain removes one of the owner's history records early.
func (s *Service) DeleteHistoryChain(ctx context.Context, owner, chainRootID string) error {
	return s.store.DeleteHistoryChain(ctx, owner, chainRootID)
}

// Content returns the metadata row and the DECRYPTED bytes. ErrGone is returned
// when the bytes were purged. (Audit of the decrypted-byte access is the routes'
// job — this method emits nothing.)
//
// A failure of the bytes is either ErrUnavailable (they could not be read) or
// ErrIntegrity (they were read and are not what was stored). A failure to read
// the row is the store's own: ErrNotFound for a document that is not there or not
// the caller's, ErrUnavailable when the database did not answer.
func (s *Service) Content(ctx context.Context, id string, caller store.Caller) (*store.Document, []byte, error) {
	doc, err := s.store.Get(ctx, id, caller)
	if err != nil {
		return nil, nil, err
	}
	if doc.StorageRef == "" || doc.EncryptionKeyRef == "" {
		return doc, nil, ErrGone
	}

	sealed, found, err := s.blob.Get(ctx, doc.StorageRef)
	if err != nil {
		return doc, nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if !found {
		return doc, nil, ErrGone
	}

	wrapped, err := base64.StdEncoding.DecodeString(doc.EncryptionKeyRef)
	if err != nil {
		return doc, nil, fmt.Errorf("%w: decode key ref: %w", ErrIntegrity, err)
	}
	// The keys are held in process, so a key that does not unwrap is a wrong or
	// damaged one. A key service reached over the network would have to report
	// being unreachable as ErrUnavailable here.
	plainKey, err := s.kms.Unwrap(wrapped)
	if err != nil {
		return doc, nil, fmt.Errorf("%w: %w", ErrIntegrity, err)
	}
	data, err := kms.Open(plainKey, sealed)
	if err != nil {
		return doc, nil, fmt.Errorf("%w: %w", ErrIntegrity, err)
	}

	return doc, data, nil
}

// ExtendRetention rolls an owned document's TTL forward to now + ttl
// (rolling-extension-on-co-sign).
func (s *Service) ExtendRetention(ctx context.Context, id, owner string) error {
	return s.store.ExtendRetention(ctx, id, owner, time.Now().Add(s.ttl))
}

// SetResultFreeze sets/clears the chain-level download freeze (resolved to the
// chain root from any of its rows). While frozen, content reads of the chain's
// non-source rows refuse — the signed result is locked during a signing
// workflow and opens at its terminal transition.
func (s *Service) SetResultFreeze(ctx context.Context, id string, frozen bool) error {
	return s.store.SetResultFreeze(ctx, id, frozen)
}

// HoldForSigning takes a document's chain for one signing, so that a document is
// out in one signing at a time; freeze also locks the signed result.
func (s *Service) HoldForSigning(ctx context.Context, id, holder string, freeze bool) error {
	return s.store.HoldForSigning(ctx, id, holder, freeze)
}

// ReleaseFromSigning ends a signing's hold on a chain and lifts the freeze. It
// reports false, changing nothing, when another signing holds the chain, or the
// chain is frozen with nobody named and unnamed is not set.
func (s *Service) ReleaseFromSigning(ctx context.Context, id, holder string, unnamed bool, heldAt time.Time) (bool, error) {
	return s.store.ReleaseFromSigning(ctx, id, holder, unnamed, heldAt)
}

// ChainRetention reports when a chain's bytes stop being downloadable — the latest
// retention instant across the rows that still hold storage. It exists for the
// service that administers the chain's sharing and keeps a record only as long as
// the download does: retention rolls forward on every signing act, so a value that
// service copied earlier is always a lower bound and it cannot compute this itself.
func (s *Service) ChainRetention(ctx context.Context, id string) (time.Time, int, error) {
	return s.store.ChainRetention(ctx, id)
}

// Delete removes the caller's standing access to a document's chain ("remove
// from my documents"). Reference-counted: only when the caller was the last
// participant are the chain's S3 objects + data keys destroyed (refused under a
// legal hold). It returns the PRE-delete row (for the domain event).
func (s *Service) Delete(ctx context.Context, id string, caller store.Caller) (*store.Document, error) {
	doc, err := s.store.Get(ctx, id, caller)
	if err != nil {
		return nil, err
	}

	purged, err := s.store.RemoveAccess(ctx, id, caller)
	if err != nil {
		return nil, err
	}
	for _, ref := range purged {
		if ref.StorageRef != "" {
			// Best effort: the metadata is authoritative; an orphaned object is an
			// ops concern, not a delete failure.
			s.discard(ctx, ref.StorageRef)
		}
	}

	return doc, nil
}

// Sweep flips expired non-hold documents to "expired" and destroys their S3
// objects + data keys (the retention core.Tasker). Returns how many were purged.
func (s *Service) Sweep(ctx context.Context, now time.Time, limit int) (int, error) {
	refs, err := s.store.SweepRetention(ctx, now, limit)
	if err != nil {
		return 0, err
	}
	for i := range refs {
		if refs[i].StorageRef != "" {
			s.discard(ctx, refs[i].StorageRef)
		}
	}

	return len(refs), nil
}
