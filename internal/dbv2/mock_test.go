package dbv2

// A hand-written [ReadWriter] mock, shared by the tests that must prove a caller
// depends only on the interfaces — §1.5 (a repository needs no type assertion to
// *DB) and §16 (the generic helpers forward their options to the underlying
// method).
//
// It is hand-written rather than gomock-generated because these tests assert on
// the *resolved* option set, which gomock's argument matchers cannot express: the
// options arrive as a []Option of opaque funcs, and only resolving them with
// getOpts makes them assertable.

import (
	"context"
	"time"
)

// mockCall records one invocation: the method name, its positional arguments and
// the resolved option set.
type mockCall struct {
	Method string
	Dest   any
	ID     string
	Where  string
	Args   []any
	SQL    string
	Value  any
	Opts   options
}

// mockReadWriter implements [ReadWriter] by recording every call and returning
// what the test configured.
//
// Each Fn field, when non-nil, decides the outcome of the matching method and
// receives the destination so a read can be made to "return" a row. When nil, the
// method records the call and returns Err (nil unless the test set it).
type mockReadWriter struct {
	Calls []mockCall

	// Err is returned by every method for which no specific Fn is set.
	Err error

	LookupByIDFn  func(ctx context.Context, dest any, id string, opts options) error
	LookupWhereFn func(ctx context.Context, dest any, where string, args []any, opts options) error
	FindWhereFn   func(ctx context.Context, dest any, where string, args []any, opts options) error
	QueryFn       func(ctx context.Context, dest any, sql string, args []any, opts options) error
	ScanRowsFn    func(ctx context.Context, sql string, args []any, fn func(Rows) error, opts options) error
	CreateFn      func(ctx context.Context, value any, opts options) error
	UpdateFn      func(ctx context.Context, value any, opts options) error
	DeleteFn      func(ctx context.Context, value any, opts options) error
	DeleteWhereFn func(ctx context.Context, model any, where string, args []any, opts options) error
	ExecFn        func(ctx context.Context, sql string, args []any, opts options) error
	DoTxFn        func(ctx context.Context, handler TxHandler, opts options) error

	// Tx is reported by IsTx.
	Tx bool

	// TxTime is reported by Now.
	TxTime time.Time
}

var _ ReadWriter = (*mockReadWriter)(nil)

// record appends a call and returns the resolved options, so every method body
// stays a single line of bookkeeping.
func (m *mockReadWriter) record(c mockCall, opt []Option) options {
	c.Opts = getOpts(opt...)
	m.Calls = append(m.Calls, c)
	return c.Opts
}

// lastCall returns the most recent recorded call. It panics when there is none,
// which in a test is the clearest possible failure.
func (m *mockReadWriter) lastCall() mockCall {
	if len(m.Calls) == 0 {
		panic("mockReadWriter: no call recorded")
	}
	return m.Calls[len(m.Calls)-1]
}

func (m *mockReadWriter) LookupByID(ctx context.Context, dest any, id string, opt ...Option) error {
	opts := m.record(mockCall{Method: "LookupByID", Dest: dest, ID: id}, opt)
	if m.LookupByIDFn != nil {
		return m.LookupByIDFn(ctx, dest, id, opts)
	}
	return m.Err
}

func (m *mockReadWriter) LookupWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error {
	opts := m.record(mockCall{Method: "LookupWhere", Dest: dest, Where: where, Args: args}, opt)
	if m.LookupWhereFn != nil {
		return m.LookupWhereFn(ctx, dest, where, args, opts)
	}
	return m.Err
}

func (m *mockReadWriter) FindWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error {
	opts := m.record(mockCall{Method: "FindWhere", Dest: dest, Where: where, Args: args}, opt)
	if m.FindWhereFn != nil {
		return m.FindWhereFn(ctx, dest, where, args, opts)
	}
	return m.Err
}

func (m *mockReadWriter) Query(ctx context.Context, dest any, sql string, args []any, opt ...Option) error {
	opts := m.record(mockCall{Method: "Query", Dest: dest, SQL: sql, Args: args}, opt)
	if m.QueryFn != nil {
		return m.QueryFn(ctx, dest, sql, args, opts)
	}
	return m.Err
}

func (m *mockReadWriter) ScanRows(ctx context.Context, sql string, args []any, fn func(Rows) error, opt ...Option) error {
	opts := m.record(mockCall{Method: "ScanRows", SQL: sql, Args: args}, opt)
	if m.ScanRowsFn != nil {
		return m.ScanRowsFn(ctx, sql, args, fn, opts)
	}
	return m.Err
}

func (m *mockReadWriter) Create(ctx context.Context, value any, opt ...Option) error {
	opts := m.record(mockCall{Method: "Create", Value: value}, opt)
	if m.CreateFn != nil {
		return m.CreateFn(ctx, value, opts)
	}
	return m.Err
}

func (m *mockReadWriter) Update(ctx context.Context, value any, opt ...Option) error {
	opts := m.record(mockCall{Method: "Update", Value: value}, opt)
	if m.UpdateFn != nil {
		return m.UpdateFn(ctx, value, opts)
	}
	return m.Err
}

func (m *mockReadWriter) Delete(ctx context.Context, value any, opt ...Option) error {
	opts := m.record(mockCall{Method: "Delete", Value: value}, opt)
	if m.DeleteFn != nil {
		return m.DeleteFn(ctx, value, opts)
	}
	return m.Err
}

func (m *mockReadWriter) DeleteWhere(ctx context.Context, model any, where string, args []any, opt ...Option) error {
	opts := m.record(mockCall{Method: "DeleteWhere", Value: model, Where: where, Args: args}, opt)
	if m.DeleteWhereFn != nil {
		return m.DeleteWhereFn(ctx, model, where, args, opts)
	}
	return m.Err
}

func (m *mockReadWriter) Exec(ctx context.Context, sql string, args []any, opt ...Option) error {
	opts := m.record(mockCall{Method: "Exec", SQL: sql, Args: args}, opt)
	if m.ExecFn != nil {
		return m.ExecFn(ctx, sql, args, opts)
	}
	return m.Err
}

func (m *mockReadWriter) IsTx() bool { return m.Tx }

func (m *mockReadWriter) Now(_ context.Context) (time.Time, error) { return m.TxTime, nil }

func (m *mockReadWriter) DoTx(ctx context.Context, handler TxHandler, opt ...Option) error {
	opts := m.record(mockCall{Method: "DoTx"}, opt)
	if m.DoTxFn != nil {
		return m.DoTxFn(ctx, handler, opts)
	}
	if m.Err != nil {
		return m.Err
	}
	return handler(ctx, m, m)
}

func (m *mockReadWriter) AdvisoryLock(ctx context.Context, key uint64, opt ...Option) (func() error, error) {
	m.record(mockCall{Method: "AdvisoryLock"}, opt)
	return func() error { return nil }, m.Err
}

func (m *mockReadWriter) TryAdvisoryLock(ctx context.Context, key uint64, opt ...Option) (func() error, bool, error) {
	m.record(mockCall{Method: "TryAdvisoryLock"}, opt)
	return func() error { return nil }, true, m.Err
}
