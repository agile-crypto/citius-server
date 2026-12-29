//go:build !awslc_fips

package awslc_test

import (
	"context"
	"testing"

	awslcgo "github.com/agile-crypto/awslc-go/awslc"
	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/provider"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"
	"github.com/agile-crypto/citius-server/internal/provider/awslc"
	"google.golang.org/protobuf/proto"
)

// Compile-time assertion: Provider implements provider.Backend.
var _ provider.Backend = (*awslc.Provider)(nil)

// Compile-time assertion: Provider implements ImplementationDescriber.
var _ provider.ImplementationDescriber = (*awslc.Provider)(nil)

func ecdsaP256Details() *types.AlgorithmDetails {
	return &types.AlgorithmDetails{
		Algorithm: &types.AlgorithmDetails_Ecdsa{
			Ecdsa: &types.EcdsaParams{
				Curve: types.EllipticCurve_ELLIPTIC_CURVE_P256,
				Hash:  types.HashAlgorithm_HASH_ALGORITHM_SHA256,
			},
		},
	}
}

// ============================================================================
// Constructor tests
// ============================================================================

func TestNew_name(t *testing.T) {
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	if got := p.Name(); got != "aws-lc" {
		t.Errorf("Name: got %q want %q", got, "aws-lc")
	}
	if got := p.Type(); got != "aws-lc" {
		t.Errorf("Type: got %q want %q", got, "aws-lc")
	}
}

// TestNew_multipleInstances_independentLifecycle proves two instances are
// independently constructible and closeable: closing one instance must not
// break the other's Backend surface. A key generation on p2 after p1.Close
// exercises p2's own context.
func TestNew_multipleInstances_independentLifecycle(t *testing.T) {
	p1, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New(p1): %v", err)
	}
	p2, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New(p2): %v", err)
	}
	defer p2.Close()

	if closeErr := p1.Close(); closeErr != nil {
		t.Fatalf("p1.Close: %v", closeErr)
	}
	if _, closedErr := p1.GenerateKey(context.Background(), &providerpb.GenerateKeyRequest{Algorithm: ecdsaP256Details()}); closedErr == nil {
		t.Error("GenerateKey on a closed provider: got nil error")
	}

	resp, err := p2.GenerateKey(context.Background(), &providerpb.GenerateKeyRequest{Algorithm: ecdsaP256Details()})
	if err != nil {
		t.Fatalf("GenerateKey on p2 after p1.Close: %v", err)
	}
	if len(resp.GetKeyMaterial()) == 0 || len(resp.GetPublicKeyBytes()) == 0 {
		t.Errorf("expected non-empty key material and public key bytes, got %+v", resp)
	}
}

func TestProvider_Close_idempotent(t *testing.T) {
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// ============================================================================
// Backend stub tests
// ============================================================================

// TestProvider_GenerateKey_notImplemented probes GenerateKey's dispatch
// default case with an AlgorithmDetails whose oneof is present but empty --
// every real algorithm arm now has a case (ECDSA, RSA, Ed25519, ML-DSA, and
// symmetric all landed), so this is the only shape left that still reaches
// default rather than a real implementation.
func TestProvider_GenerateKey_notImplemented(t *testing.T) {
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	req := &providerpb.GenerateKeyRequest{Algorithm: &types.AlgorithmDetails{}}
	_, err = p.GenerateKey(context.Background(), req)
	if !errors.IsNotImplemented(err) {
		t.Errorf("expected CodeNotImplemented, got: %v", err)
	}
}

// TestProvider_GenerateKey_validatesBeforeStub is the negative control for
// the validate-then-dispatch shape: an invalid request (no Algorithm) must
// fail with CodeInvalidArgument, not the stub's CodeNotImplemented — proving
// validateRequest genuinely runs first rather than the stub swallowing every
// input into the same error.
func TestProvider_GenerateKey_validatesBeforeStub(t *testing.T) {
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	_, err = p.GenerateKey(context.Background(), &providerpb.GenerateKeyRequest{})
	if !errors.IsInvalidArgument(err) {
		t.Errorf("expected CodeInvalidArgument for missing algorithm, got: %v", err)
	}
}

// TestProvider_DestroyKey_isNoOp proves DestroyKey succeeds without error,
// matching software.Provider.DestroyKey: the provider is stateless, so
// there is nothing for it to actually destroy.
func TestProvider_DestroyKey_isNoOp(t *testing.T) {
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	resp, err := p.DestroyKey(context.Background(), &providerpb.DestroyKeyRequest{})
	if err != nil {
		t.Fatalf("DestroyKey: %v", err)
	}
	if resp == nil {
		t.Error("expected a non-nil response")
	}
}

func TestProvider_ExportPublicKey_notImplemented(t *testing.T) {
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	_, err = p.ExportPublicKey(context.Background(), &providerpb.ExportPublicKeyRequest{})
	if !errors.IsNotImplemented(err) {
		t.Errorf("expected CodeNotImplemented, got: %v", err)
	}
}

// ============================================================================
// Capability tests
// ============================================================================

// TestProvider_SupportedAlgorithms_includesAllKeygenFamilies documents the
// current state: catalog has exactly the entries every algorithm family
// with a working GenerateKey path added so far — every asymmetric family
// (ECDSA, RSA, Ed25519, ML-DSA) plus every symmetric family representable
// as an awslcgo.Capability, which with awslc-go v0.1.0 that is
// now all four of them: AES-GCM and ChaCha20-Poly1305 (AEADCapability),
// AES-CBC and AES-CTR (CipherCapability). This test is meant to start
// failing the moment the next entry lands — that failure is the signal to
// update it, not a regression.
func TestProvider_SupportedAlgorithms_includesAllKeygenFamilies(t *testing.T) {
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	want := map[string]bool{
		"ecdsa-p256-sha256-der":       true,
		"ecdsa-p384-sha384-der":       true,
		"ecdsa-p521-sha512-der":       true,
		"rsa-pss-sha256-mgf1-32-2048": true,
		"rsa-pss-sha256-mgf1-32-3072": true,
		"rsa-pss-sha384-mgf1-48-4096": true,
		"rsa-pkcs1v15-sha256-2048":    true,
		"ed25519":                     true,
		"ed25519ph":                   true,
		"ml-dsa-44":                   true,
		"ml-dsa-65":                   true,
		"ml-dsa-87":                   true,
		"aes-128-gcm-128-96":          true,
		"aes-192-gcm-128-96":          true,
		"aes-256-gcm-128-96":          true,
		"chacha20-poly1305":           true,
		"aes-128-cbc-pkcs7-128":       true,
		"aes-192-cbc-pkcs7-128":       true,
		"aes-256-cbc-pkcs7-128":       true,
		"aes-128-ctr":                 true,
		"aes-192-ctr":                 true,
		"aes-256-ctr":                 true,
	}
	got := p.SupportedAlgorithms()
	if len(got) != len(want) {
		t.Fatalf("SupportedAlgorithms: got %v, want exactly %d entries", got, len(want))
	}
	for _, id := range got {
		if !want[id] {
			t.Errorf("unexpected algorithm %q in SupportedAlgorithms", id)
		}
	}
}

// TestProvider_ImplementationProperties_defaultMode checks the properties
// that don't depend on FIPS mode — the FIPS-varying half is covered by
// fips_test.go, which needs the FIPS module installed and skips otherwise.
func TestProvider_ImplementationProperties_defaultMode(t *testing.T) {
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	props := p.ImplementationProperties()
	if got := props.GetImplementationLanguage(); got != "c" {
		t.Errorf("ImplementationLanguage: got %q want %q", got, "c")
	}
	if props.GetMemorySafeLanguage() {
		t.Error("MemorySafeLanguage: got true, want false (AWS-LC libcrypto is C)")
	}
	if !props.GetHardwareAccelerated() {
		t.Error("HardwareAccelerated: got false, want true")
	}
	if props.GetFips_140() != nil {
		t.Errorf("Fips_140: got %v, want nil for a default-mode (non-FIPS) instance", props.GetFips_140())
	}
}

// TestAwsLcProviderInfo checks the description of the aws-lc provider: its
// own type, AWS-LC's version, a software provider type, and a default
// implementation equal to this (only) instance's properties.
func TestAwsLcProviderInfo(t *testing.T) {
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	if got := p.Type(); got != "aws-lc" {
		t.Errorf("Type: got %q want %q", got, "aws-lc")
	}
	info := provider.InfoOf(p)
	if info.GetType() != "aws-lc" {
		t.Errorf("ProviderInfo.type: got %q want %q", info.GetType(), "aws-lc")
	}
	if got, want := info.GetVersion(), awslcgo.Version(); got != want || want == "" {
		t.Errorf("ProviderInfo.version: got %q want awslc.Version() %q", got, want)
	}
	if info.GetName() == "" || info.GetDescription() == "" {
		t.Errorf("ProviderInfo: name %q description %q, want both set", info.GetName(), info.GetDescription())
	}
	if info.GetProviderType() != types.ProviderType_PROVIDER_TYPE_SOFTWARE {
		t.Errorf("ProviderInfo.provider_type: got %v want PROVIDER_TYPE_SOFTWARE", info.GetProviderType())
	}
	if !proto.Equal(info.GetDefaultImplementation(), provider.ImplementationOf(p)) {
		t.Errorf("ProviderInfo.default_implementation %v differs from ImplementationOf %v",
			info.GetDefaultImplementation(), provider.ImplementationOf(p))
	}
}

// TestProvider_VerifyCapabilities_allKeygenFamilies proves VerifyCapabilities
// performs a real key generation and full round trip (sign+verify for
// signatures, seal+open for AEAD, encrypt+decrypt for CBC/CTR) for every
// advertised capability (awslcgo.Context.VerifyCapability), not just the
// structural Supports check SupportedAlgorithms relies on. The RSA entries
// carry their modulus size and padding, so each trial runs the template's
// own scheme.
func TestProvider_VerifyCapabilities_allKeygenFamilies(t *testing.T) {
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	if err := p.VerifyCapabilities(context.Background()); err != nil {
		t.Errorf("VerifyCapabilities: %v", err)
	}
}
