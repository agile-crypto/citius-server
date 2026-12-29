//go:build !awslc_fips

package provider_test

import (
	"context"
	"crypto/sha256"
	"testing"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	provider "github.com/agile-crypto/citius-core/provider"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"

	"github.com/agile-crypto/citius-server/internal/provider/awslc"
	"github.com/agile-crypto/citius-server/internal/provider/openssl"
)

// contractECDSAP256 is the ECDSA-P256 algorithm assertBackendAlwaysSetsOutput
// uses (curve P-256, hash SHA-256).
func contractECDSAP256() *types.AlgorithmDetails {
	return &types.AlgorithmDetails{
		Algorithm: &types.AlgorithmDetails_Ecdsa{
			Ecdsa: &types.EcdsaParams{
				Curve: types.EllipticCurve_ELLIPTIC_CURVE_P256,
				Hash:  types.HashAlgorithm_HASH_ALGORITHM_SHA256,
			},
		},
	}
}

// TestAwsLcBackendAlwaysSetsProviderOutput runs, on aws-lc, every check of
// assertBackendAlwaysSetsOutput except the 34-byte undeclared digest of
// assertSignerAlwaysSetsOutput, which aws-lc refuses as openssl does
// (TestAwsLcRejectsUndeclaredOddLengthDigest). No request carries a key
// encoding, so the test also exercises aws-lc reading an UNSPECIFIED key
// encoding as its own. Digest signing is checked on a 32-byte SHA-256 digest
// with hash_algorithm SHA-256.
func TestAwsLcBackendAlwaysSetsProviderOutput(t *testing.T) {
	ctx := context.Background()
	backend, err := awslc.New(ctx)
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer backend.Close()

	algo := contractECDSAP256()
	genResp, err := backend.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: algo})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	requireAlgorithmOutput(t, "GenerateKey", genResp.GetOutput())
	assertSignVerifyAlwaysSetsOutput(t, ctx, backend, algo, genResp)

	t.Run("digest", func(t *testing.T) {
		digest := sha256.Sum256([]byte("payload"))
		signResp, signErr := backend.SignDigest(ctx, &providerpb.SignDigestRequest{
			KeyMaterial:   genResp.GetKeyMaterial(),
			Digest:        digest[:],
			HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA256,
			Algorithm:     algo,
		})
		if signErr != nil {
			t.Fatalf("SignDigest: %v", signErr)
		}
		requireAlgorithmOutput(t, "SignDigest", signResp.GetOutput())

		verifyResp, verifyErr := backend.VerifyDigest(ctx, &providerpb.VerifyDigestRequest{
			KeyMaterial:   genResp.GetPublicKeyBytes(),
			Digest:        digest[:],
			Signature:     signResp.GetSignature(),
			HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA256,
			Algorithm:     algo,
		})
		if verifyErr != nil {
			t.Fatalf("VerifyDigest: %v", verifyErr)
		}
		requireAlgorithmOutput(t, "VerifyDigest", verifyResp.GetOutput())
		if !verifyResp.GetValid() {
			t.Error("VerifyDigest: signature over SHA-256(payload) not valid")
		}
	})

	for _, sampleAlgo := range additionalSignVerifyOnlyAlgorithms() {
		t.Run(algorithmLabel(sampleAlgo), func(t *testing.T) {
			sampleGenResp, genErr := backend.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: sampleAlgo})
			if genErr != nil {
				t.Fatalf("GenerateKey: %v", genErr)
			}
			requireAlgorithmOutput(t, "GenerateKey", sampleGenResp.GetOutput())
			assertSignVerifyAlwaysSetsOutput(t, ctx, backend, sampleAlgo, sampleGenResp)
		})
	}

	cipherAlgo := &types.AlgorithmDetails{
		Algorithm: &types.AlgorithmDetails_AesGcm{
			AesGcm: &types.AesGcmParams{KeySizeBits: 256, IvSizeBits: 96, TagSizeBits: 128},
		},
	}
	cipherGenResp, err := backend.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: cipherAlgo})
	if err != nil {
		t.Fatalf("GenerateKey (cipher): %v", err)
	}
	requireAlgorithmOutput(t, "GenerateKey (cipher)", cipherGenResp.GetOutput())
	assertCipherAlwaysSetsOutput(t, ctx, backend, cipherAlgo, cipherGenResp)
}

// TestAwsLcRejectsUndeclaredOddLengthDigest pins that aws-lc and openssl
// give the same answer to the 34-byte undeclared digest of
// assertSignerAlwaysSetsOutput: ECDSA infers the hash from a 32-, 48- or
// 64-byte digest only, so both return an invalid-argument error. The
// requests to both declare the key encoding their GenerateKey returned,
// because openssl rejects UNSPECIFIED before it reads the digest length;
// aws-lc is also sent the request with UNSPECIFIED.
func TestAwsLcRejectsUndeclaredOddLengthDigest(t *testing.T) {
	ctx := context.Background()
	awsLc, err := awslc.New(ctx)
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer awsLc.Close()
	ossl, err := openssl.New(ctx)
	if err != nil {
		t.Fatalf("openssl.New: %v", err)
	}
	defer ossl.Close()

	digest := []byte("arbitrary-length-pre-hashed-digest")
	if len(digest) != 34 {
		t.Fatalf("digest is %d bytes, want 34", len(digest))
	}
	algo := contractECDSAP256()

	type signer interface {
		provider.Backend
		provider.Signer
	}
	check := func(t *testing.T, s signer, gen *providerpb.GenerateKeyResponse, enc providerpb.PrivateKeyEncoding) {
		t.Helper()
		resp, err := s.SignDigest(ctx, &providerpb.SignDigestRequest{
			KeyMaterial:         gen.GetKeyMaterial(),
			KeyMaterialEncoding: enc,
			Digest:              digest,
			Algorithm:           algo,
		})
		if !errors.IsInvalidArgument(err) {
			t.Errorf("%s SignDigest (key encoding %s): got error %v, want invalid argument", s.Name(), enc, err)
		}
		if resp != nil {
			t.Errorf("%s SignDigest (key encoding %s): got response %v, want nil", s.Name(), enc, resp)
		}
	}

	for _, s := range []signer{awsLc, ossl} {
		t.Run(s.Name(), func(t *testing.T) {
			gen, err := s.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: algo})
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			if gen.GetKeyMaterialEncoding() != providerpb.PrivateKeyEncoding_PRIVATE_KEY_ENCODING_SEC1 {
				t.Fatalf("GenerateKey: key encoding %s, want SEC1", gen.GetKeyMaterialEncoding())
			}
			check(t, s, gen, gen.GetKeyMaterialEncoding())
			if s.Name() == "aws-lc" {
				check(t, s, gen, providerpb.PrivateKeyEncoding_PRIVATE_KEY_ENCODING_UNSPECIFIED)
			}
		})
	}
}
