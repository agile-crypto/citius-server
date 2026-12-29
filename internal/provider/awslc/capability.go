package awslc

import (
	"context"
	"sort"

	"github.com/agile-crypto/awslc-go/awslc"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"
	"google.golang.org/protobuf/proto"
)

// catalog maps a template ID of the standard algorithm catalogue to the
// awslc.Capability New checks the instance's context against.
//
// The "-prehashed-der" and "-prehashed" variants are not in it, as in the
// openssl provider this package was ported from. No RSA KEM template is in
// it either: AWS-LC has no RSA encapsulation (see kem.go).
var catalog = map[string]awslc.Capability{
	"ecdsa-p256-sha256-der": awslc.SignatureCapability{Key: awslc.EC, Curve: awslc.P256, Digest: awslc.SHA256},
	"ecdsa-p384-sha384-der": awslc.SignatureCapability{Key: awslc.EC, Curve: awslc.P384, Digest: awslc.SHA384},
	"ecdsa-p521-sha512-der": awslc.SignatureCapability{Key: awslc.EC, Curve: awslc.P521, Digest: awslc.SHA512},

	// The RSA entries carry the template's modulus size and padding, as the
	// binding's own capability tables do, so VerifyCapabilities' trial
	// generates a key of that size and signs with that scheme. All four use
	// the plain RSA key type keyAlgorithmFor generates for both RsaPss and
	// RsaPkcs1V15 (see its doc comment).
	"rsa-pss-sha256-mgf1-32-2048": awslc.SignatureCapability{Key: awslc.RSA, Digest: awslc.SHA256, RSABits: 2048},
	"rsa-pss-sha256-mgf1-32-3072": awslc.SignatureCapability{Key: awslc.RSA, Digest: awslc.SHA256, RSABits: 3072},
	"rsa-pss-sha384-mgf1-48-4096": awslc.SignatureCapability{Key: awslc.RSA, Digest: awslc.SHA384, RSABits: 4096},
	"rsa-pkcs1v15-sha256-2048":    awslc.SignatureCapability{Key: awslc.RSA, Digest: awslc.SHA256, Padding: awslc.RSAPKCS1v15, RSABits: 2048},

	// Ed25519 hashes internally, so Digest stays empty. ed25519 and
	// ed25519ph generate an identical key (see generateEd25519Key's doc);
	// Prehash is what distinguishes the two capabilities.
	"ed25519":   awslc.SignatureCapability{Key: awslc.Ed25519},
	"ed25519ph": awslc.SignatureCapability{Key: awslc.Ed25519, Prehash: true},

	// ML-DSA also hashes internally, so Digest stays empty. See
	// generateMLDSAKey's doc comment for the public key encoding (RAW, which
	// the software provider reads).
	"ml-dsa-44": awslc.SignatureCapability{Key: awslc.MLDSA44},
	"ml-dsa-65": awslc.SignatureCapability{Key: awslc.MLDSA65},
	"ml-dsa-87": awslc.SignatureCapability{Key: awslc.MLDSA87},

	// AEAD ciphers: AES-GCM and ChaCha20-Poly1305.
	"aes-128-gcm-128-96": awslc.AEADCapability{Cipher: awslc.AES128GCM},
	"aes-192-gcm-128-96": awslc.AEADCapability{Cipher: awslc.AES192GCM},
	"aes-256-gcm-128-96": awslc.AEADCapability{Cipher: awslc.AES256GCM},
	"chacha20-poly1305":  awslc.AEADCapability{Cipher: awslc.ChaCha20Poly1305},

	// Plain block/stream ciphers: AES-CBC and AES-CTR. These are not AEAD,
	// so AEADCapability cannot represent them -- awslc.CipherCapability
	// (awslc-go v0.1.0) is the counterpart built on NewCipher instead of
	// NewAEAD. Padding matters for CBC's partial final block; CTR is a
	// stream mode and ignores it (awslc.CipherCapability's own doc comment),
	// so it is left at its zero value there rather than restated.
	"aes-128-cbc-pkcs7-128": awslc.CipherCapability{Cipher: awslc.AES128CBC, Padding: awslc.PaddingPKCS7},
	"aes-192-cbc-pkcs7-128": awslc.CipherCapability{Cipher: awslc.AES192CBC, Padding: awslc.PaddingPKCS7},
	"aes-256-cbc-pkcs7-128": awslc.CipherCapability{Cipher: awslc.AES256CBC, Padding: awslc.PaddingPKCS7},
	"aes-128-ctr":           awslc.CipherCapability{Cipher: awslc.AES128CTR},
	"aes-192-ctr":           awslc.CipherCapability{Cipher: awslc.AES192CTR},
	"aes-256-ctr":           awslc.CipherCapability{Cipher: awslc.AES256CTR},
}

// deriveAlgorithms filters table down to the entries libctx can actually
// perform, via awslc.Context.Supports — a structural check, cheap enough to
// run over the whole catalogue (the one exception, an EC curve, costs one
// ephemeral keygen the first time a context is asked and is memoised after).
//
// table is a parameter rather than this function always reading the
// package-level catalog so it stays a pure function: callers — New, and
// this package's tests — can run it against a synthetic table, independent
// of whatever this package currently advertises for real.
//
// The result is sorted so two instances built against the same context
// report algorithms in the same order — map iteration order is not
// something a caller (or a test asserting equality) should have to tolerate.
func deriveAlgorithms(libctx *awslc.Context, table map[string]awslc.Capability) []string {
	var out []string
	for id, cap := range table {
		if err := libctx.Supports(cap); err == nil {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// SupportedAlgorithms returns the algorithm IDs this instance's context
// actually supports — derived once at construction (see New), never
// hardcoded. This is what makes a FIPS- or PKCS#11-restricted instance
// advertise only what it can really do: every mode instance filters the
// same catalog table, and each one's own context decides what survives.
func (p *Provider) SupportedAlgorithms() []string {
	out := make([]string, len(p.algs))
	copy(out, p.algs)
	return out
}

// VerifyCapabilities proves every algorithm this instance advertises by
// actually performing it — awslc.Context.VerifyCapability against ephemeral
// material — rather than relying on the structural check SupportedAlgorithms
// is built on.
//
// This costs a key generation per algorithm — seconds for RSA-4096 — so it
// is opt-in: never called from New or a request path. Run it once during
// deployment validation to confirm a configuration works, not per request.
func (p *Provider) VerifyCapabilities(ctx context.Context) error {
	const op errors.Op = "awslc.(Provider).VerifyCapabilities"
	for _, id := range p.algs {
		if err := p.libctx.VerifyCapability(catalog[id]); err != nil {
			return errors.Wrap(ctx, op, err, errors.WithMessage("algorithm %q", id))
		}
	}
	return nil
}

// ImplementationProperties reports this instance's implementation-security
// properties: C (AWS-LC libcrypto), so not memory-safe, with AWS-LC's CPU
// dispatch to hardware AES and SHA instructions. The default build links the
// non-validated v5.18.0 archive, so no FIPS 140 certification is reported.
func (p *Provider) ImplementationProperties() *types.ImplementationProperties {
	return &types.ImplementationProperties{
		ImplementationLanguage: "c",
		MemorySafeLanguage:     proto.Bool(false),
		HardwareAccelerated:    proto.Bool(true),
	}
}

// ProviderInfo describes the aws-lc provider. It has one instance, so the
// provider-wide default implementation is that instance's, as for the
// software provider.
func (p *Provider) ProviderInfo() *providerpb.ProviderInfo {
	return &providerpb.ProviderInfo{
		Name:                  "AWS-LC libcrypto",
		Version:               awslc.Version(),
		Type:                  p.Type(),
		Description:           "In-process software provider: AWS-LC libcrypto (static, symbol-prefixed) through awslc-go.",
		ProviderType:          types.ProviderType_PROVIDER_TYPE_SOFTWARE,
		DefaultImplementation: p.ImplementationProperties(),
	}
}
