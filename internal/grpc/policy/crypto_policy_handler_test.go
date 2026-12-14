// Tests replicated from the monolithic internal/grpc handler suite, so that
// each service handler is covered where it now lives. The assertions are
// unchanged; only the wiring differs — the handler is built from a factory
// closure over the mock instead of a ServiceGateway/scope pair.

package policygrpc_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	storepb "github.com/agile-crypto/citius-core/store/v1"
	"github.com/agile-crypto/citius-core/timestamp/v1"
	"google.golang.org/protobuf/proto"

	messagespb "github.com/agile-crypto/citius-api-go/gen/go/messages"
	typespb "github.com/agile-crypto/citius-api-go/gen/go/types"
	core "github.com/agile-crypto/citius-core"
	engerr "github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/policy"
	policygrpc "github.com/agile-crypto/citius-server/internal/grpc/policy"
	grpcstatus "github.com/agile-crypto/citius-server/internal/grpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// mockPolicyManager stubs policy.Engine. Only the three CRUD methods exercised
// by CreateCryptoPolicy/ReadCryptoPolicy/UpdateCryptoPolicy, ListPolicies
// (ListCryptoPolicies) and AllowedTemplates (ListAllowedAlgorithms) are wired;
// the others panic to catch accidental calls.
type mockPolicyManager struct {
	createFn           func(ctx context.Context, p *policy.Policy) (*policy.Policy, error)
	getFn              func(ctx context.Context, name string) (*policy.Policy, error)
	updateFn           func(ctx context.Context, p *policy.Policy, expectedVersion int64) (*policy.Policy, error)
	allowedTemplatesFn func(ctx context.Context, policyName string, scopeSpec *core.ScopeSpecification) ([]string, error)
	listFn             func(ctx context.Context) ([]*policy.Policy, error)
}

func (m *mockPolicyManager) CreatePolicy(ctx context.Context, p *policy.Policy) (*policy.Policy, error) {
	if m.createFn != nil {
		return m.createFn(ctx, p)
	}
	panic("mockPolicyManager.CreatePolicy: not implemented")
}
func (m *mockPolicyManager) GetPolicy(ctx context.Context, name string) (*policy.Policy, error) {
	if m.getFn != nil {
		return m.getFn(ctx, name)
	}
	panic("mockPolicyManager.GetPolicy: not implemented")
}
func (m *mockPolicyManager) UpdatePolicy(ctx context.Context, p *policy.Policy, expectedVersion int64) (*policy.Policy, error) {
	if m.updateFn != nil {
		return m.updateFn(ctx, p, expectedVersion)
	}
	panic("mockPolicyManager.UpdatePolicy: not implemented")
}
func (m *mockPolicyManager) DeletePolicy(_ context.Context, _ string) error {
	panic("mockPolicyManager.DeletePolicy: not implemented")
}
func (m *mockPolicyManager) ListPolicies(ctx context.Context) ([]*policy.Policy, error) {
	if m.listFn != nil {
		return m.listFn(ctx)
	}
	panic("mockPolicyManager.ListPolicies: not implemented")
}
func (m *mockPolicyManager) ValidateOperation(_ context.Context, _ string, _ core.Operation, _, _ string) error {
	panic("mockPolicyManager.ValidateOperation: not implemented")
}
func (m *mockPolicyManager) ValidateKeyCreation(_ context.Context, _ string, _ *core.KeyCreationSpec) error {
	panic("mockPolicyManager.ValidateKeyCreation: not implemented")
}
func (m *mockPolicyManager) AllowedTemplates(ctx context.Context, policyName string, scopeSpec *core.ScopeSpecification) ([]string, error) {
	if m.allowedTemplatesFn != nil {
		return m.allowedTemplatesFn(ctx, policyName, scopeSpec)
	}
	panic("mockPolicyManager.AllowedTemplates: not implemented")
}
func (m *mockPolicyManager) ProviderRequirements(_ context.Context, _ string) (core.ProviderRequirements, error) {
	panic("mockPolicyManager.ProviderRequirements: not implemented")
}

// wirePolicy builds the handler under test over a fixed policy engine, with
// policy authorization always allowing.
func wirePolicy(t *testing.T, engine policy.Engine) *policygrpc.CryptoPolicyHandler {
	t.Helper()
	newPolicy := policy.EngineFactory(func(_ context.Context) (policy.Engine, error) {
		return engine, nil
	})
	authFn := func(ctx context.Context, op engerr.Op, name string) error {
		return nil
	}
	return wirePolicyFactory(t, newPolicy, authFn)
}

// wirePolicyFactory builds the handler under test from newPolicy and the
// given policy authorization check.
func wirePolicyFactory(t *testing.T, newPolicy policy.EngineFactory, authorizePolicy grpcstatus.AuthorizePolicyName) *policygrpc.CryptoPolicyHandler {
	t.Helper()
	h, err := policygrpc.New(context.Background(), newPolicy, authorizePolicy)
	if err != nil {
		t.Fatalf("policygrpc.New: %v", err)
	}
	return h
}

func TestCryptoPolicyHandler_CreateCryptoPolicy_Success(t *testing.T) {
	ctx := context.Background()
	pm := &mockPolicyManager{
		createFn: func(_ context.Context, p *policy.Policy) (*policy.Policy, error) {
			if p.Name() != "tenant-a/strict" {
				t.Errorf("name: got %q want tenant-a/strict", p.Name())
			}
			if string(p.RulesJSON()) != `{"version":1}` {
				t.Errorf("rules_json: got %q", string(p.RulesJSON()))
			}
			return policy.New(&storepb.StoredPolicy{
				PublicId:  p.PublicID(),
				Name:      p.Name(),
				RulesJson: p.RulesJSON(),
				Version:   "1",
			}), nil
		},
	}
	h := wirePolicy(t, pm)

	resp, err := h.CreateCryptoPolicy(ctx, &messagespb.CreateCryptoPolicyRequest{
		Name:           "tenant-a/strict",
		PolicyDocument: `{"version":1}`,
	})
	if err != nil {
		t.Fatalf("CreateCryptoPolicy: %v", err)
	}
	if !resp.GetSuccess() {
		t.Error("expected Success: true")
	}
	if resp.GetVersion() != 1 {
		t.Errorf("version = %d, want 1", resp.GetVersion())
	}
}

func TestCryptoPolicyHandler_UnsupportedFormat_ReturnsInvalidArgument(t *testing.T) {
	ctx := context.Background()
	// No engine call is expected: the format is rejected first.
	h := wirePolicy(t, &mockPolicyManager{})

	_, err := h.CreateCryptoPolicy(ctx, &messagespb.CreateCryptoPolicyRequest{
		Name: "p", PolicyDocument: `{}`, Format: "rego",
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("create: expected InvalidArgument, got %v", status.Code(err))
	}
	_, err = h.UpdateCryptoPolicy(ctx, &messagespb.UpdateCryptoPolicyRequest{
		Name: "p", PolicyDocument: `{}`, Format: "cedar",
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("update: expected InvalidArgument, got %v", status.Code(err))
	}
}

func TestCryptoPolicyHandler_CreateCryptoPolicy_AlreadyExists_ReturnsAlreadyExists(t *testing.T) {
	ctx := context.Background()
	pm := &mockPolicyManager{
		createFn: func(ctx context.Context, _ *policy.Policy) (*policy.Policy, error) {
			return nil, engerr.New(ctx, "test", engerr.CodeAlreadyExists, "duplicate")
		},
	}
	h := wirePolicy(t, pm)

	_, err := h.CreateCryptoPolicy(ctx, &messagespb.CreateCryptoPolicyRequest{
		Name:           "dup",
		PolicyDocument: `{}`,
	})
	if status.Code(err) != codes.AlreadyExists {
		t.Errorf("expected AlreadyExists, got %v", status.Code(err))
	}
}

func TestCryptoPolicyHandler_CreateCryptoPolicy_EmptyName_ReturnsInvalidArgument(t *testing.T) {
	ctx := context.Background()
	// createFn must not be called — empty name is rejected before getScope.
	h := wirePolicy(t, &mockPolicyManager{})

	_, err := h.CreateCryptoPolicy(ctx, &messagespb.CreateCryptoPolicyRequest{
		Name:           "",
		PolicyDocument: `{}`,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", status.Code(err))
	}
}

// ============================================================================
// ReadCryptoPolicy
// ============================================================================

func TestCryptoPolicyHandler_ReadCryptoPolicy_Success(t *testing.T) {
	ctx := context.Background()
	created := timestamp.New(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	updated := timestamp.New(time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC))
	pm := &mockPolicyManager{
		getFn: func(_ context.Context, name string) (*policy.Policy, error) {
			return policy.New(&storepb.StoredPolicy{
				PublicId:   name,
				Name:       name,
				RulesJson:  []byte(`{"version":1}`),
				Version:    "3",
				CreateTime: created,
				UpdateTime: updated,
			}), nil
		},
	}
	h := wirePolicy(t, pm)

	resp, err := h.ReadCryptoPolicy(ctx, &messagespb.ReadCryptoPolicyRequest{Name: "tenant-a/strict"})
	if err != nil {
		t.Fatalf("ReadCryptoPolicy: %v", err)
	}
	if resp.GetName() != "tenant-a/strict" {
		t.Errorf("name: got %q", resp.GetName())
	}
	if resp.GetPolicyDocument() != `{"version":1}` {
		t.Errorf("policy_document: got %q", resp.GetPolicyDocument())
	}
	if resp.GetFormat() != "json" || resp.GetVersion() != 3 {
		t.Errorf("format/version = %q/%d, want json/3", resp.GetFormat(), resp.GetVersion())
	}
	if !proto.Equal(resp.GetCreatedAt(), created.GetTimestamp()) || !proto.Equal(resp.GetUpdatedAt(), updated.GetTimestamp()) {
		t.Errorf("times = %v/%v, want %v/%v", resp.GetCreatedAt(), resp.GetUpdatedAt(), created, updated)
	}
}

func TestCryptoPolicyHandler_ReadCryptoPolicy_NotFound_ReturnsNotFound(t *testing.T) {
	ctx := context.Background()
	pm := &mockPolicyManager{
		getFn: func(ctx context.Context, _ string) (*policy.Policy, error) {
			return nil, engerr.New(ctx, "test", engerr.CodePolicyNotFound, "not found")
		},
	}
	h := wirePolicy(t, pm)

	_, err := h.ReadCryptoPolicy(ctx, &messagespb.ReadCryptoPolicyRequest{Name: "missing"})
	if status.Code(err) != codes.NotFound {
		t.Errorf("expected NotFound, got %v", status.Code(err))
	}
}

func TestCryptoPolicyHandler_ReadCryptoPolicy_EmptyName_ReturnsInvalidArgument(t *testing.T) {
	ctx := context.Background()
	h := wirePolicy(t, &mockPolicyManager{})

	_, err := h.ReadCryptoPolicy(ctx, &messagespb.ReadCryptoPolicyRequest{Name: ""})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", status.Code(err))
	}
}

// ============================================================================
// UpdateCryptoPolicy
// ============================================================================

func TestCryptoPolicyHandler_UpdateCryptoPolicy_Success(t *testing.T) {
	ctx := context.Background()
	pm := &mockPolicyManager{
		updateFn: func(_ context.Context, p *policy.Policy, expectedVersion int64) (*policy.Policy, error) {
			if p.Name() != "tenant-a/strict" {
				t.Errorf("name: got %q want tenant-a/strict", p.Name())
			}
			if string(p.RulesJSON()) != `{"version":2}` {
				t.Errorf("rules_json: got %q", string(p.RulesJSON()))
			}
			if expectedVersion != 4 {
				t.Errorf("expected_version passed as %d, want 4", expectedVersion)
			}
			return policy.New(&storepb.StoredPolicy{Name: p.Name(), Version: "5"}), nil
		},
	}
	h := wirePolicy(t, pm)

	resp, err := h.UpdateCryptoPolicy(ctx, &messagespb.UpdateCryptoPolicyRequest{
		Name:            "tenant-a/strict",
		PolicyDocument:  `{"version":2}`,
		ExpectedVersion: 4,
	})
	if err != nil {
		t.Fatalf("UpdateCryptoPolicy: %v", err)
	}
	if !resp.GetSuccess() {
		t.Error("expected Success: true")
	}
	if resp.GetVersion() != 5 {
		t.Errorf("version = %d, want 5", resp.GetVersion())
	}
}

func TestCryptoPolicyHandler_UpdateCryptoPolicy_VersionConflict_ReturnsFailedPrecondition(t *testing.T) {
	ctx := context.Background()
	pm := &mockPolicyManager{
		updateFn: func(ctx context.Context, _ *policy.Policy, _ int64) (*policy.Policy, error) {
			return nil, engerr.New(ctx, "test", engerr.CodeFailedPrecondition, "policy version conflict")
		},
	}
	h := wirePolicy(t, pm)

	_, err := h.UpdateCryptoPolicy(ctx, &messagespb.UpdateCryptoPolicyRequest{
		Name: "p", PolicyDocument: `{}`, ExpectedVersion: 1,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("expected FailedPrecondition, got %v", status.Code(err))
	}
}

func TestCryptoPolicyHandler_UpdateCryptoPolicy_NotFound_ReturnsNotFound(t *testing.T) {
	ctx := context.Background()
	pm := &mockPolicyManager{
		updateFn: func(ctx context.Context, _ *policy.Policy, _ int64) (*policy.Policy, error) {
			return nil, engerr.New(ctx, "test", engerr.CodePolicyNotFound, "not found")
		},
	}
	h := wirePolicy(t, pm)

	_, err := h.UpdateCryptoPolicy(ctx, &messagespb.UpdateCryptoPolicyRequest{
		Name:           "missing",
		PolicyDocument: `{}`,
	})
	if status.Code(err) != codes.NotFound {
		t.Errorf("expected NotFound, got %v", status.Code(err))
	}
}

func TestCryptoPolicyHandler_UpdateCryptoPolicy_EmptyName_ReturnsInvalidArgument(t *testing.T) {
	ctx := context.Background()
	h := wirePolicy(t, &mockPolicyManager{})

	_, err := h.UpdateCryptoPolicy(ctx, &messagespb.UpdateCryptoPolicyRequest{Name: ""})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", status.Code(err))
	}
}

// ============================================================================
// ListAllowedAlgorithms
// ============================================================================

// signatureFilter is a ListAllowedAlgorithms filter on the standard signature
// scope.
func signatureFilter() *typespb.ScopeSpecification {
	return &typespb.ScopeSpecification{
		ScopeSpec: &typespb.ScopeSpecification_Signature{
			Signature: &typespb.SignatureScopeSpec{Scope: typespb.SignatureScope_SIGNATURE_SCOPE_STANDARD},
		},
	}
}

// failOnEngine is a policy engine factory that fails the test if the handler
// reaches the engine.
func failOnEngine(t *testing.T) policy.EngineFactory {
	return func(_ context.Context) (policy.Engine, error) {
		t.Error("policy engine factory must not be called")
		return &mockPolicyManager{}, nil
	}
}

func allowAllPolicies(_ context.Context, _ engerr.Op, _ string) error { return nil }

func TestCryptoPolicyHandler_ListAllowedAlgorithms_WithFilters_Success(t *testing.T) {
	ctx := context.Background()
	allowed := []string{"ecdsa-p256-sha256-der", "ml-dsa-65"}
	pm := &mockPolicyManager{
		allowedTemplatesFn: func(_ context.Context, policyName string, scopeSpec *core.ScopeSpecification) ([]string, error) {
			if policyName != "tenant-a/strict" {
				t.Errorf("policy name: got %q want tenant-a/strict", policyName)
			}
			if scopeSpec == nil {
				t.Fatal("expected the filters to be converted to a scope specification")
			}
			if scopeSpec.Scope != core.ScopeSignatureStandard {
				t.Errorf("scope: got %q want %q", scopeSpec.Scope, core.ScopeSignatureStandard)
			}
			return allowed, nil
		},
	}
	h := wirePolicy(t, pm)

	resp, err := h.ListAllowedAlgorithms(ctx, &messagespb.ListAllowedAlgorithmsRequest{
		PolicyName: "tenant-a/strict",
		Filters:    signatureFilter(),
	})
	if err != nil {
		t.Fatalf("ListAllowedAlgorithms: %v", err)
	}
	if resp.GetPolicyName() != "tenant-a/strict" {
		t.Errorf("policy_name: got %q", resp.GetPolicyName())
	}
	if resp.GetPolicyVersion() != -1 {
		t.Errorf("policy_version: got %d want -1 (not supported yet)", resp.GetPolicyVersion())
	}
	if !slices.Equal(resp.GetAllowedTemplates(), allowed) {
		t.Errorf("allowed_templates: got %v want %v", resp.GetAllowedTemplates(), allowed)
	}
	if len(resp.GetLegacyTemplates()) != 0 {
		t.Errorf("legacy_templates: expected none, got %v", resp.GetLegacyTemplates())
	}
}

func TestCryptoPolicyHandler_ListAllowedAlgorithms_NoFilters_PassesNilScope(t *testing.T) {
	ctx := context.Background()
	allowed := []string{"ml-dsa-65"}
	pm := &mockPolicyManager{
		allowedTemplatesFn: func(_ context.Context, _ string, scopeSpec *core.ScopeSpecification) ([]string, error) {
			if scopeSpec != nil {
				t.Errorf("expected nil scope specification without filters, got %+v", scopeSpec)
			}
			return allowed, nil
		},
	}
	h := wirePolicy(t, pm)

	resp, err := h.ListAllowedAlgorithms(ctx, &messagespb.ListAllowedAlgorithmsRequest{PolicyName: "tenant-a/strict"})
	if err != nil {
		t.Fatalf("ListAllowedAlgorithms: %v", err)
	}
	if !slices.Equal(resp.GetAllowedTemplates(), allowed) {
		t.Errorf("allowed_templates: got %v want %v", resp.GetAllowedTemplates(), allowed)
	}
}

// A policy without an allowed-templates section allows nothing (deny by
// default): an empty list, not an error.
func TestCryptoPolicyHandler_ListAllowedAlgorithms_NothingAllowed_ReturnsEmptyList(t *testing.T) {
	ctx := context.Background()
	pm := &mockPolicyManager{
		allowedTemplatesFn: func(_ context.Context, _ string, _ *core.ScopeSpecification) ([]string, error) {
			return []string{}, nil
		},
	}
	h := wirePolicy(t, pm)

	resp, err := h.ListAllowedAlgorithms(ctx, &messagespb.ListAllowedAlgorithmsRequest{PolicyName: "deny-all"})
	if err != nil {
		t.Fatalf("ListAllowedAlgorithms: %v", err)
	}
	if len(resp.GetAllowedTemplates()) != 0 {
		t.Errorf("allowed_templates: expected none, got %v", resp.GetAllowedTemplates())
	}
	if resp.GetPolicyName() != "deny-all" {
		t.Errorf("policy_name: got %q", resp.GetPolicyName())
	}
}

func TestCryptoPolicyHandler_ListAllowedAlgorithms_EmptyPolicyName_ReturnsInvalidArgument(t *testing.T) {
	authorize := func(_ context.Context, _ engerr.Op, _ string) error {
		t.Error("policy authorization must not be called for an empty name")
		return nil
	}
	h := wirePolicyFactory(t, failOnEngine(t), authorize)

	_, err := h.ListAllowedAlgorithms(context.Background(), &messagespb.ListAllowedAlgorithmsRequest{
		PolicyName: "",
		Filters:    signatureFilter(),
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("expected InvalidArgument, got %v", status.Code(err))
	}
}

func TestCryptoPolicyHandler_ListAllowedAlgorithms_NotAuthorized_ReturnsPermissionDenied(t *testing.T) {
	var authorized string
	authorize := func(ctx context.Context, op engerr.Op, name string) error {
		authorized = name
		return engerr.New(ctx, op, engerr.CodePolicyViolation, "caller may not read policy "+name)
	}
	h := wirePolicyFactory(t, failOnEngine(t), authorize)

	_, err := h.ListAllowedAlgorithms(context.Background(), &messagespb.ListAllowedAlgorithmsRequest{PolicyName: "tenant-a/strict"})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("expected PermissionDenied, got %v", status.Code(err))
	}
	if authorized != "tenant-a/strict" {
		t.Errorf("policy authorization: got name %q want tenant-a/strict", authorized)
	}
}

func TestCryptoPolicyHandler_ListAllowedAlgorithms_InvalidFilters_ReturnsInvalidArgument(t *testing.T) {
	tests := []struct {
		name    string
		filters *typespb.ScopeSpecification
	}{
		{"no scope family set", &typespb.ScopeSpecification{}},
		{"unrecognized scope", &typespb.ScopeSpecification{
			ScopeSpec: &typespb.ScopeSpecification_Signature{
				Signature: &typespb.SignatureScopeSpec{Scope: typespb.SignatureScope_SIGNATURE_SCOPE_UNSPECIFIED},
			},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pm := &mockPolicyManager{} // AllowedTemplates panics if reached
			h := wirePolicy(t, pm)

			_, err := h.ListAllowedAlgorithms(context.Background(), &messagespb.ListAllowedAlgorithmsRequest{
				PolicyName: "tenant-a/strict",
				Filters:    tt.filters,
			})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("expected InvalidArgument, got %v", status.Code(err))
			}
		})
	}
}

func TestCryptoPolicyHandler_ListAllowedAlgorithms_EngineError_MapsToStatus(t *testing.T) {
	tests := []struct {
		name string
		code engerr.Code
		want codes.Code
	}{
		{"policy not found", engerr.CodePolicyNotFound, codes.NotFound},
		{"malformed policy document", engerr.CodeInternal, codes.Internal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pm := &mockPolicyManager{
				allowedTemplatesFn: func(ctx context.Context, _ string, _ *core.ScopeSpecification) ([]string, error) {
					return nil, engerr.New(ctx, "test", tt.code, tt.name)
				},
			}
			h := wirePolicy(t, pm)

			_, err := h.ListAllowedAlgorithms(context.Background(), &messagespb.ListAllowedAlgorithmsRequest{PolicyName: "tenant-a/strict"})
			if status.Code(err) != tt.want {
				t.Errorf("expected %v, got %v", tt.want, status.Code(err))
			}
		})
	}
}

func TestCryptoPolicyHandler_ListAllowedAlgorithms_EngineFactoryError_MapsToStatus(t *testing.T) {
	newPolicy := policy.EngineFactory(func(ctx context.Context) (policy.Engine, error) {
		return nil, engerr.New(ctx, "test", engerr.CodeInternal, "policy store unavailable")
	})
	h := wirePolicyFactory(t, newPolicy, allowAllPolicies)

	_, err := h.ListAllowedAlgorithms(context.Background(), &messagespb.ListAllowedAlgorithmsRequest{PolicyName: "tenant-a/strict"})
	if status.Code(err) != codes.Internal {
		t.Errorf("expected Internal, got %v", status.Code(err))
	}
}

// listingOf returns a policy engine whose ListPolicies gives policies with
// the given names, in that order.
func listingOf(names ...string) *mockPolicyManager {
	return &mockPolicyManager{
		listFn: func(_ context.Context) ([]*policy.Policy, error) {
			out := make([]*policy.Policy, 0, len(names))
			for _, n := range names {
				out = append(out, policy.NewPolicy(n, n, []byte("{}")))
			}
			return out, nil
		},
	}
}

func policyNames(resp *messagespb.ListCryptoPoliciesResponse) []string {
	names := make([]string, 0, len(resp.GetPolicies()))
	for _, p := range resp.GetPolicies() {
		names = append(names, p.GetName())
	}
	return names
}

func TestCryptoPolicyHandler_ListCryptoPolicies_SortedAndFilteredByPrefix(t *testing.T) {
	h := wirePolicy(t, listingOf("tenant-b/strict", "tenant-a/strict", "other", "tenant-a/legacy"))

	resp, err := h.ListCryptoPolicies(context.Background(), &messagespb.ListCryptoPoliciesRequest{})
	if err != nil {
		t.Fatalf("ListCryptoPolicies: %v", err)
	}
	if got, want := policyNames(resp), []string{"other", "tenant-a/legacy", "tenant-a/strict", "tenant-b/strict"}; !slices.Equal(got, want) {
		t.Errorf("all policies: got %v want %v", got, want)
	}

	resp, err = h.ListCryptoPolicies(context.Background(), &messagespb.ListCryptoPoliciesRequest{NamePrefix: "tenant-a/"})
	if err != nil {
		t.Fatalf("ListCryptoPolicies with prefix: %v", err)
	}
	if got, want := policyNames(resp), []string{"tenant-a/legacy", "tenant-a/strict"}; !slices.Equal(got, want) {
		t.Errorf("prefix tenant-a/: got %v want %v", got, want)
	}
	if resp.GetNextPageToken() != "" {
		t.Errorf("single page: got next_page_token %q want empty", resp.GetNextPageToken())
	}
}

func TestCryptoPolicyHandler_ListCryptoPolicies_Paging(t *testing.T) {
	h := wirePolicy(t, listingOf("c", "a", "b"))

	var got []string
	token := ""
	for pages := 0; ; pages++ {
		if pages > 3 {
			t.Fatal("paging did not end")
		}
		resp, err := h.ListCryptoPolicies(context.Background(), &messagespb.ListCryptoPoliciesRequest{PageSize: 2, PageToken: token})
		if err != nil {
			t.Fatalf("ListCryptoPolicies page %d: %v", pages, err)
		}
		if n := len(resp.GetPolicies()); n > 2 {
			t.Fatalf("page %d: %d policies, over page_size 2", pages, n)
		}
		got = append(got, policyNames(resp)...)
		token = resp.GetNextPageToken()
		if token == "" {
			break
		}
	}
	if want := []string{"a", "b", "c"}; !slices.Equal(got, want) {
		t.Errorf("pages: got %v want %v", got, want)
	}
}

func TestCryptoPolicyHandler_ListCryptoPolicies_InvalidPaging_ReturnsInvalidArgument(t *testing.T) {
	h := wirePolicy(t, listingOf("a"))

	for _, req := range []*messagespb.ListCryptoPoliciesRequest{
		{PageSize: -1},
		{PageToken: "not-a-token"},
		{PageToken: "5"},
	} {
		_, err := h.ListCryptoPolicies(context.Background(), req)
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("%v: expected InvalidArgument, got %v", req, status.Code(err))
		}
	}
}

func TestCryptoPolicyHandler_ListCryptoPolicies_DropsForbiddenPolicies(t *testing.T) {
	authorize := func(ctx context.Context, op engerr.Op, name string) error {
		if !strings.HasPrefix(name, "strict/") {
			return engerr.New(ctx, op, engerr.CodePolicyViolation, "caller may not read policy "+name)
		}
		return nil
	}
	newPolicy := policy.EngineFactory(func(_ context.Context) (policy.Engine, error) {
		return listingOf("lax/a", "strict/b", "strict/a", "other"), nil
	})
	h := wirePolicyFactory(t, newPolicy, authorize)

	resp, err := h.ListCryptoPolicies(context.Background(), &messagespb.ListCryptoPoliciesRequest{})
	if err != nil {
		t.Fatalf("ListCryptoPolicies: %v", err)
	}
	if got, want := policyNames(resp), []string{"strict/a", "strict/b"}; !slices.Equal(got, want) {
		t.Errorf("visible policies: got %v want %v", got, want)
	}
}

func TestCryptoPolicyHandler_ListCryptoPolicies_Unauthenticated_Fails(t *testing.T) {
	authorize := func(ctx context.Context, op engerr.Op, _ string) error {
		return engerr.New(ctx, op, engerr.CodeUnauthenticated, "no credentials")
	}
	newPolicy := policy.EngineFactory(func(_ context.Context) (policy.Engine, error) {
		return listingOf("strict/a"), nil
	})
	h := wirePolicyFactory(t, newPolicy, authorize)

	_, err := h.ListCryptoPolicies(context.Background(), &messagespb.ListCryptoPoliciesRequest{})
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("expected Unauthenticated, got %v", status.Code(err))
	}
}
