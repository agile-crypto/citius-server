package db

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.ibm.com/citius/citius-server/internal/errors"
)

// ---------------------------------------------------------------------------
// §9 — SwapSafeDB
// ---------------------------------------------------------------------------

// TestNewSwapSafe_WrapsDB verifies that NewSwapSafe returns a non-nil *SwapSafeDB
// that satisfies the ReadWriter interface.
func TestNewSwapSafe_WrapsDB(t *testing.T) {
	d := setupDB(t)
	s := NewSwapSafe(d)

	require.NotNil(t, s)

	// Compile-time assertion is in swap_safe_db.go; exercise it at runtime too.
	var _ ReadWriter = s
}

// TestSwapSafeDB_Swap_ReplacesConnection verifies that after Swap, operations resolve
// against the new connection. We insert a user into the second raw GORM connection
// directly, then call Swap and confirm LookupByID finds it via the SwapSafeDB.
func TestSwapSafeDB_Swap_ReplacesConnection(t *testing.T) {
	ctx := context.Background()

	// Primary SwapSafeDB (empty DB1).
	s := setupSwapSafeDB(t)

	// Second independent GORM connection (DB2) with its own SQLite file.
	g2 := openRawGORM(t, "db2")

	// Insert a user directly into DB2 via raw GORM.
	u := newUser("SwappedUser")
	require.NoError(t, g2.Create(u).Error)

	// Swap the underlying connection to DB2.
	require.NoError(t, s.Swap(ctx, g2))

	// LookupByID must now succeed using the DB2 connection.
	var got User
	err := s.LookupByID(ctx, &got, u.PublicId)
	require.NoError(t, err, "LookupByID should resolve against the new connection after Swap")
	assert.Equal(t, u.Name, got.Name)
}

// TestSwapSafeDB_Swap_NilNewDB_Error verifies that Swap(ctx, nil) returns an
// InvalidArgument error without panicking.
func TestSwapSafeDB_Swap_NilNewDB_Error(t *testing.T) {
	ctx := context.Background()

	s := setupSwapSafeDB(t)
	err := s.Swap(ctx, nil)

	require.Error(t, err)
	require.True(t, errors.IsInvalidArgument(err),
		"Swap(ctx, nil) must return CodeInvalidArgument; got: %v", err)
}

// TestSwapSafeDB_Swap_ClosesOldConnection verifies that the old *sql.DB is closed
// after a successful Swap. Pinging the old connection after Swap must return an error.
func TestSwapSafeDB_Swap_ClosesOldConnection(t *testing.T) {
	ctx := context.Background()

	s := setupSwapSafeDB(t)

	// Capture the old raw sql.DB so we can ping it after the swap.
	oldGORM := s.DB.underlying
	oldSQLDB, err := oldGORM.DB()
	require.NoError(t, err, "should be able to obtain *sql.DB from old connection")

	// Confirm the old connection is currently alive.
	require.NoError(t, oldSQLDB.Ping(), "old connection should be alive before Swap")

	// Open a second GORM connection for the swap target.
	g2 := openRawGORM(t, "newconn")
	require.NoError(t, s.Swap(ctx, g2))

	// After Swap, the old sql.DB must be closed — Ping must fail.
	err = oldSQLDB.Ping()
	require.Error(t, err, "old sql.DB should be closed after Swap")
}

// TestSwapSafeDB_Swap_BlocksUntilInFlightComplete verifies that Swap does not complete
// until an in-flight Escape call releases its read lock.
//
// This test is also exercised by `go test -race` to verify there is no data race.
func TestSwapSafeDB_Swap_BlocksUntilInFlightComplete(t *testing.T) {
	ctx := context.Background()

	s := setupSwapSafeDB(t)
	g2 := openRawGORM(t, "swap-block")

	// Channels used to control the long-running Escape fn.
	holdEscape := make(chan struct{})    // close to let Escape fn proceed
	escapeStarted := make(chan struct{}) // closed when Escape fn begins executing

	// Start a goroutine that holds a read lock inside Escape.
	var escapeErr error
	escapeDone := make(chan struct{})
	go func() {
		defer close(escapeDone)
		escapeErr = s.Escape(func(_ *gorm.DB, _ ...Option) error {
			close(escapeStarted) // signal: we're inside Escape, read lock is held
			<-holdEscape         // block until the test releases us
			return nil
		})
	}()

	// Wait until Escape has the read lock.
	<-escapeStarted

	// Call Swap in another goroutine; it must block because Escape holds RLock.
	swapDone := make(chan struct{})
	var swapErr error
	go func() {
		defer close(swapDone)
		swapErr = s.Swap(ctx, g2)
	}()

	// Give Swap a moment to attempt the lock; it should NOT complete yet.
	select {
	case <-swapDone:
		t.Fatal("Swap completed before Escape released the read lock — locking is broken")
	case <-time.After(50 * time.Millisecond):
		// Expected: Swap is still blocked.
	}

	// Release the Escape fn.
	close(holdEscape)

	// Both goroutines must complete without error.
	<-escapeDone
	<-swapDone

	require.NoError(t, escapeErr, "Escape fn must not return an error")
	require.NoError(t, swapErr, "Swap must succeed after Escape releases the lock")
}

// TestSwapSafeDB_ConcurrentReads_NoRace launches 50 concurrent LookupByID calls on a
// SwapSafeDB and confirms no data race occurs.
//
// Run with: go test -race ./internal/db/...
func TestSwapSafeDB_ConcurrentReads_NoRace(t *testing.T) {
	ctx := context.Background()

	s := setupSwapSafeDB(t)

	// Pre-insert a row that all goroutines will look up.
	u := newUser("ConcurrentUser")
	mustCreateUser(t, s, u)

	const goroutines = 50
	var wg sync.WaitGroup
	wg.Add(goroutines)

	errs := make([]error, goroutines)
	for i := range goroutines {
		go func(idx int) {
			defer wg.Done()
			var got User
			errs[idx] = s.LookupByID(ctx, &got, u.PublicId)
		}(i)
	}

	wg.Wait()

	for i, err := range errs {
		require.NoError(t, err, "goroutine %d: LookupByID must not fail", i)
	}
}

// TestSwapSafeDB_Escape_HoldsReadLock verifies that SwapSafeDB.Escape holds the read
// lock for the duration of the fn call, preventing Swap from proceeding concurrently.
//
// This is structurally similar to TestSwapSafeDB_Swap_BlocksUntilInFlightComplete but
// focuses on Escape specifically rather than a generic reader.
func TestSwapSafeDB_Escape_HoldsReadLock(t *testing.T) {
	ctx := context.Background()

	s := setupSwapSafeDB(t)
	g2 := openRawGORM(t, "escape-lock")

	swapAttempted := make(chan struct{})

	// Start Escape first — its fn will verify Swap hasn't completed.
	fnRelease := make(chan struct{})
	fnStarted := make(chan struct{})

	escapeDone := make(chan struct{})
	var escapeErr error
	go func() {
		defer close(escapeDone)
		escapeErr = s.Escape(func(_ *gorm.DB, _ ...Option) error {
			close(fnStarted) // Escape fn is running, read lock held
			// Wait until test signals; meanwhile Swap should be blocked.
			<-fnRelease
			return nil
		})
	}()

	// Wait until Escape fn has the read lock.
	<-fnStarted

	// Now try to Swap in a separate goroutine.
	swapDone := make(chan struct{})
	var swapErr error
	go func() {
		defer close(swapDone)
		close(swapAttempted) // signal we're about to attempt the lock
		swapErr = s.Swap(ctx, g2)
	}()

	<-swapAttempted

	// Swap must still be blocked; give it 50ms to confirm.
	select {
	case <-swapDone:
		t.Fatal("Swap completed while Escape still holds the read lock — locking broken")
	case <-time.After(50 * time.Millisecond):
		// Expected.
	}

	// Release the Escape fn.
	close(fnRelease)

	<-escapeDone
	<-swapDone

	require.NoError(t, escapeErr)
	require.NoError(t, swapErr)
}

// TestSwapSafeDB_DelegatesAllMethods exercises every Reader and Writer method on a
// SwapSafeDB and confirms they produce the same semantics as calling the underlying
// *DB directly.
func TestSwapSafeDB_DelegatesAllMethods(t *testing.T) {
	ctx := context.Background()
	s := setupSwapSafeDB(t)

	// --- Create ---
	u := newUser("DelegateUser")
	err := s.Create(ctx, u)
	require.NoError(t, err, "Create via SwapSafeDB")

	// --- LookupByID ---
	var got User
	err = s.LookupByID(ctx, &got, u.PublicId)
	require.NoError(t, err, "LookupByID via SwapSafeDB")
	assert.Equal(t, u.Name, got.Name)

	// --- SearchWhere ---
	var results []User
	err = s.SearchWhere(ctx, &results, "name = ?", []any{"DelegateUser"})
	require.NoError(t, err, "SearchWhere via SwapSafeDB")
	assert.Len(t, results, 1)

	// --- Update ---
	got.Name = "DelegateUserUpdated"
	err = s.Update(ctx, &got)
	require.NoError(t, err, "Update via SwapSafeDB")
	var updated User
	require.NoError(t, s.LookupByID(ctx, &updated, u.PublicId))
	assert.Equal(t, "DelegateUserUpdated", updated.Name)

	// --- DeleteWhere ---
	r1 := newRole("DeleteWhereRole")
	r2 := newRole("KeepRole")
	mustCreateRole(t, s, r1)
	mustCreateRole(t, s, r2)

	err = s.DeleteWhere(ctx, &Role{}, "name = ?", []any{"DeleteWhereRole"})
	require.NoError(t, err, "DeleteWhere via SwapSafeDB")

	var roles []Role
	require.NoError(t, s.SearchWhere(ctx, &roles, "name = ?", []any{"DeleteWhereRole"}))
	assert.Empty(t, roles, "deleted role must not be found")

	var kept []Role
	require.NoError(t, s.SearchWhere(ctx, &kept, "name = ?", []any{"KeepRole"}))
	assert.Len(t, kept, 1, "non-matching role must remain")

	// --- Delete ---
	err = s.Delete(ctx, &updated)
	require.NoError(t, err, "Delete via SwapSafeDB")
	var gone User
	err = s.LookupByID(ctx, &gone, u.PublicId)
	require.True(t, errors.IsNotFound(err), "user must be gone after Delete")

	// --- DoTx ---
	txUser := newUser("TxUser")
	err = s.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		return w.Create(ctx, txUser)
	})
	require.NoError(t, err, "DoTx via SwapSafeDB")

	var txGot User
	require.NoError(t, s.LookupByID(ctx, &txGot, txUser.PublicId))
	assert.Equal(t, "TxUser", txGot.Name)
}
