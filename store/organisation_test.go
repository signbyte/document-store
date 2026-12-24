package store

import (
	"context"
	"testing"

	"github.com/go-quicktest/qt"
)

// An account that is also a product, and the organisation on the row: on a
// mismatch only the right as a product is switched off.

const (
	account     = "svc:example"
	productInA  = "product:example:org-a"
	productInB  = "product:example:org-b"
	otherInA    = "product:other:org-a"
	holderOfOwn = "1234567"
)

// asProduct is the account acting as a product for one organisation.
func asProduct(principal, tenant string) Caller {
	return Caller{Sub: account, Product: principal, Tenant: tenant}
}

func productDocument(t *testing.T, m *Memory) string {
	t.Helper()

	return mustInsert(t, m, InsertInput{
		Owner:          productInA,
		OwnerKind:      PrincipalProduct,
		TenantID:       "org-a",
		RetentionClass: RetentionDurable,
		StorageRef:     "obj",
	})
}

func listed(t *testing.T, m *Memory, caller Caller, id string) bool {
	t.Helper()

	docs, err := m.List(context.Background(), caller, 0, "")
	qt.Assert(t, qt.IsNil(err))
	for _, d := range docs {
		if d.ID == id {
			return true
		}
	}

	return false
}

func checkReached(t *testing.T, m *Memory, caller Caller, id string) {
	t.Helper()

	_, err := m.Get(context.Background(), id, caller)
	qt.Check(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(listed(t, m, caller, id)))
}

func checkRefused(t *testing.T, m *Memory, caller Caller, id string) {
	t.Helper()
	ctx := context.Background()

	_, err := m.Get(ctx, id, caller)
	qt.Check(t, qt.ErrorIs(err, ErrNotFound))
	qt.Check(t, qt.IsFalse(listed(t, m, caller, id)))
	_, err = m.RemoveAccess(ctx, id, caller)
	qt.Check(t, qt.ErrorIs(err, ErrNotFound))
}

// What an account uploaded in its own name carries no organisation, and stays
// its own when the same account is also a product.
func TestOwnUploadSurvivesActingAsProduct(t *testing.T) {
	m := NewMemory()
	id := mustInsert(t, m, InsertInput{Owner: account, StorageRef: "obj"})
	caller := asProduct(productInA, "org-a")

	checkReached(t, m, caller, id)

	purged, err := m.RemoveAccess(context.Background(), id, caller)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(purged, 1))
	qt.Check(t, qt.IsFalse(listed(t, m, caller, id)))
}

func TestProductDocumentStaysWithItsProductAndOrganisation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		caller Caller
	}{
		{"the same product for another organisation", asProduct(productInB, "org-b")},
		{"another product of the same organisation", asProduct(otherInA, "org-a")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewMemory()
			id := productDocument(t, m)

			checkRefused(t, m, tc.caller, id)
			checkReached(t, m, asProduct(productInA, "org-a"), id)
		})
	}
}

func TestProductReachesAndReleasesItsDocument(t *testing.T) {
	m := NewMemory()
	id := productDocument(t, m)
	caller := asProduct(productInA, "org-a")

	checkReached(t, m, caller, id)

	purged, err := m.RemoveAccess(context.Background(), id, caller)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(purged, 1))
}

// A share by identity code is the account's own, whatever organisation it is
// acting for as a product.
func TestSharedByIdentityCodeReachedFromAnotherOrganisation(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	id := productDocument(t, m)
	qt.Assert(t, qt.IsNil(m.Grant(ctx, GrantInput{DocID: id, PrincipalKind: "serial", PrincipalID: holderOfOwn})))

	caller := asProduct(productInB, "org-b")
	caller.Serial = holderOfOwn

	checkReached(t, m, caller, id)

	// Releasing drops the account's share alone; the product keeps the document.
	purged, err := m.RemoveAccess(ctx, id, caller)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(purged, 0))
	checkReached(t, m, asProduct(productInA, "org-a"), id)
}

// The row is moved to another organisation by hand, the only way the caller's own
// product entry can be on a row whose organisation it does not match.
func TestReleaseOnMismatchLeavesTheProductEntry(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	id := productDocument(t, m)
	qt.Assert(t, qt.IsNil(m.Grant(ctx, GrantInput{DocID: id, PrincipalKind: PrincipalSub, PrincipalID: account})))
	m.rows[id].TenantID = "org-b"

	purged, err := m.RemoveAccess(ctx, id, asProduct(productInA, "org-a"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(purged, 0))

	qt.Check(t, qt.IsFalse(m.allows(id, Caller{Sub: account}, "read")))
	qt.Check(t, qt.IsTrue(m.allows(id, Caller{Product: productInA}, "read")))
}

func TestCallerWithoutProductIsUnchanged(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	own := mustInsert(t, m, InsertInput{Owner: account, StorageRef: "obj"})
	shared := productDocument(t, m)
	qt.Assert(t, qt.IsNil(m.Grant(ctx, GrantInput{DocID: shared, PrincipalKind: PrincipalSub, PrincipalID: account})))

	caller := Caller{Sub: account}
	checkReached(t, m, caller, own)
	checkReached(t, m, caller, shared)
	checkRefused(t, m, Caller{Sub: "stranger"}, own)

	purged, err := m.RemoveAccess(ctx, own, caller)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(purged, 1))
}
