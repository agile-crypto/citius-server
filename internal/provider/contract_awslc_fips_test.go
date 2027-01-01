//go:build awslc_fips

package provider_test

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"slices"
	"strings"
	"testing"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"

	"github.com/agile-crypto/citius-server/internal/provider/awslc"
	"github.com/agile-crypto/citius-server/internal/provider/software"
)

func newAwsLcFips(t *testing.T) *awslc.FIPSProvider {
	t.Helper()
	p, err := awslc.NewFIPS(context.Background())
	if err != nil {
		t.Fatalf("awslc.NewFIPS: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// contractECDSAP256 is the ECDSA-P256 algorithm assertBackendAlwaysSetsOutput
// uses (curve P-256, hash SHA-256). contract_awslc_test.go, which the FIPS
// test build does not compile, has the same helper.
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

// templateOf names the catalogue template of a sample algorithm of
// additionalSignVerifyOnlyAlgorithms.
func templateOf(algo *types.AlgorithmDetails) string {
	switch a := algo.GetAlgorithm().(type) {
	case *types.AlgorithmDetails_RsaPss:
		return "rsa-pss-sha256-mgf1-32-2048"
	case *types.AlgorithmDetails_RsaPkcs1V15:
		return "rsa-pkcs1v15-sha256-2048"
	case *types.AlgorithmDetails_Ed25519:
		return "ed25519"
	case *types.AlgorithmDetails_MlDsa:
		return map[types.MlDsaParameterSet]string{
			types.MlDsaParameterSet_ML_DSA_44: "ml-dsa-44",
			types.MlDsaParameterSet_ML_DSA_65: "ml-dsa-65",
			types.MlDsaParameterSet_ML_DSA_87: "ml-dsa-87",
		}[a.MlDsa.GetParameterSet()]
	default:
		return ""
	}
}

// TestAwsLcFipsBackendAlwaysSetsProviderOutput runs, on aws-lc-fips, every
// check of assertBackendAlwaysSetsOutput except ECDSA SignDigest and
// VerifyDigest, which aws-lc-fips refuses (TestAwsLcFipsRefusesDigestSigning).
// No request carries a key encoding.
func TestAwsLcFipsBackendAlwaysSetsProviderOutput(t *testing.T) {
	ctx := context.Background()
	backend := newAwsLcFips(t)
	supported := backend.SupportedAlgorithms()

	algo := contractECDSAP256()
	genResp, err := backend.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: algo})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	requireAlgorithmOutput(t, "GenerateKey", genResp.GetOutput())
	assertSignVerifyAlwaysSetsOutput(t, ctx, backend, algo, genResp)

	for _, sampleAlgo := range additionalSignVerifyOnlyAlgorithms() {
		t.Run(algorithmLabel(sampleAlgo), func(t *testing.T) {
			id := templateOf(sampleAlgo)
			if id == "" {
				t.Fatalf("no catalogue template for %v", sampleAlgo)
			}
			sampleGenResp, genErr := backend.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: sampleAlgo})
			if !slices.Contains(supported, id) {
				// Absent from SupportedAlgorithms: not served, so it must
				// not generate a key either.
				if genErr == nil {
					t.Fatalf("%s is not advertised, yet GenerateKey succeeded", id)
				}
				return
			}
			if genErr != nil {
				t.Fatalf("GenerateKey (%s, advertised): %v", id, genErr)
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

// TestAwsLcFipsRefusesDigestSigning: aws-lc-fips signs and verifies no
// caller-supplied digest for an ECDSA or RSA key, and advertises no RSA or
// ECDSA digest-signing template.
func TestAwsLcFipsRefusesDigestSigning(t *testing.T) {
	ctx := context.Background()
	backend := newAwsLcFips(t)

	for _, id := range backend.SupportedAlgorithms() {
		if strings.Contains(id, "prehashed") {
			t.Errorf("%s is advertised: an RSA or ECDSA digest-signing template", id)
		}
	}

	digest := sha256.Sum256([]byte("payload"))
	for _, algo := range []*types.AlgorithmDetails{
		contractECDSAP256(),
		{Algorithm: &types.AlgorithmDetails_RsaPss{
			RsaPss: &types.RsaPssParams{KeySizeBits: 2048, Hash: types.HashAlgorithm_HASH_ALGORITHM_SHA256},
		}},
	} {
		t.Run(algorithmLabel(algo), func(t *testing.T) {
			gen, err := backend.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: algo})
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			signResp, err := backend.SignDigest(ctx, &providerpb.SignDigestRequest{
				KeyMaterial:   gen.GetKeyMaterial(),
				Digest:        digest[:],
				HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA256,
				Algorithm:     algo,
			})
			if !errors.IsNotImplemented(err) {
				t.Errorf("SignDigest: error %v, want not implemented", err)
			}
			if signResp != nil {
				t.Errorf("SignDigest: response %v, want nil", signResp)
			}
			verifyResp, err := backend.VerifyDigest(ctx, &providerpb.VerifyDigestRequest{
				KeyMaterial:   gen.GetPublicKeyBytes(),
				Digest:        digest[:],
				Signature:     make([]byte, 64),
				HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA256,
				Algorithm:     algo,
			})
			if !errors.IsNotImplemented(err) {
				t.Errorf("VerifyDigest: error %v, want not implemented", err)
			}
			if verifyResp != nil {
				t.Errorf("VerifyDigest: response %v, want nil", verifyResp)
			}
		})
	}
}

// TestAwsLcFipsSignsEd25519phDigest: aws-lc-fips advertises ed25519ph, signs
// a SHA-512 digest that software verifies, verifies software's signature over
// the same digest, and refuses a digest declared as SHA-256.
func TestAwsLcFipsSignsEd25519phDigest(t *testing.T) {
	ctx := context.Background()
	backend := newAwsLcFips(t)
	if !slices.Contains(backend.SupportedAlgorithms(), "ed25519ph") {
		t.Fatal("ed25519ph is not advertised")
	}
	algo := &types.AlgorithmDetails{Algorithm: &types.AlgorithmDetails_Ed25519{
		Ed25519: &types.Ed25519Params{Variant: types.Ed25519Variant_ED25519_VARIANT_PH},
	}}
	gen, err := backend.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: algo})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	digest := sha512.Sum512([]byte("sign this SHA-512 digest under aws-lc-fips"))
	sw := software.New()

	signResp, err := backend.SignDigest(ctx, &providerpb.SignDigestRequest{
		KeyMaterial:   gen.GetKeyMaterial(),
		Digest:        digest[:],
		HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA512,
		Algorithm:     algo,
	})
	if err != nil {
		t.Fatalf("SignDigest: %v", err)
	}
	requireAlgorithmOutput(t, "SignDigest", signResp.GetOutput())
	swVerify, err := sw.VerifyDigest(ctx, &providerpb.VerifyDigestRequest{
		KeyMaterial:         gen.GetPublicKeyBytes(),
		KeyMaterialEncoding: gen.GetPublicKeyEncoding(),
		Digest:              digest[:],
		Signature:           signResp.GetSignature(),
		HashAlgorithm:       types.HashAlgorithm_HASH_ALGORITHM_SHA512,
		Algorithm:           algo,
	})
	if err != nil {
		t.Fatalf("software VerifyDigest: %v", err)
	}
	if !swVerify.GetValid() {
		t.Error("software rejected aws-lc-fips's Ed25519ph digest signature")
	}

	swSign, err := sw.SignDigest(ctx, &providerpb.SignDigestRequest{
		KeyMaterial:         gen.GetKeyMaterial(),
		KeyMaterialEncoding: gen.GetKeyMaterialEncoding(),
		Digest:              digest[:],
		HashAlgorithm:       types.HashAlgorithm_HASH_ALGORITHM_SHA512,
		Algorithm:           algo,
	})
	if err != nil {
		t.Fatalf("software SignDigest: %v", err)
	}
	verifyResp, err := backend.VerifyDigest(ctx, &providerpb.VerifyDigestRequest{
		KeyMaterial:   gen.GetPublicKeyBytes(),
		Digest:        digest[:],
		Signature:     swSign.GetSignature(),
		HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA512,
		Algorithm:     algo,
	})
	if err != nil {
		t.Fatalf("VerifyDigest: %v", err)
	}
	requireAlgorithmOutput(t, "VerifyDigest", verifyResp.GetOutput())
	if !verifyResp.GetValid() {
		t.Error("aws-lc-fips rejected software's Ed25519ph digest signature")
	}

	short := sha256.Sum256([]byte("a SHA-256 digest"))
	resp, err := backend.SignDigest(ctx, &providerpb.SignDigestRequest{
		KeyMaterial:   gen.GetKeyMaterial(),
		Digest:        short[:],
		HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA256,
		Algorithm:     algo,
	})
	if err == nil {
		t.Errorf("SignDigest with hash_algorithm SHA-256: response %v, want an error", resp)
	}
}
