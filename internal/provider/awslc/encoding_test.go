//go:build !awslc_fips

package awslc_test

import (
	"context"
	"crypto/sha256"
	"testing"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"

	"github.com/agile-crypto/citius-server/internal/provider/awslc"
)

const (
	unspecifiedPrivateKeyEncoding = providerpb.PrivateKeyEncoding_PRIVATE_KEY_ENCODING_UNSPECIFIED
	unspecifiedPublicKeyEncoding  = providerpb.PublicKeyEncoding_PUBLIC_KEY_ENCODING_UNSPECIFIED
)

// TestAwsLcReadsUnspecifiedKeyEncoding checks that aws-lc reads a request
// with no declared key encoding as the encoding its own GenerateKey emits for
// the algorithm, as the provider proto asks of a consumer, and still refuses
// a declared encoding the algorithm's keys are not stored in.
func TestAwsLcReadsUnspecifiedKeyEncoding(t *testing.T) {
	ctx := context.Background()
	p, err := awslc.New(ctx)
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	for _, tt := range []struct {
		name string
		alg  *types.AlgorithmDetails
	}{
		{"ecdsa-p256", ecdsaP256Details()},
		{"rsa-pss-2048", rsaPssDetails(2048)},
		{"rsa-pkcs1v15-2048", rsaPkcs1v15Details(2048)},
		{"ed25519", ed25519Details()},
		{"ml-dsa-44", mlDSADetails(types.MlDsaParameterSet_ML_DSA_44)},
		{"ml-dsa-65", mlDSADetails(types.MlDsaParameterSet_ML_DSA_65)},
		{"ml-dsa-87", mlDSADetails(types.MlDsaParameterSet_ML_DSA_87)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			gen := generate(t, p, tt.alg)
			for _, privEnc := range []providerpb.PrivateKeyEncoding{unspecifiedPrivateKeyEncoding, gen.GetKeyMaterialEncoding()} {
				sig := signWithEncoding(t, p, tt.alg, gen, privEnc)
				for _, pubEnc := range []providerpb.PublicKeyEncoding{unspecifiedPublicKeyEncoding, gen.GetPublicKeyEncoding()} {
					verifyWithEncoding(t, p, tt.alg, gen, sig, pubEnc)
				}
			}
		})
	}

	t.Run("ecdsa-p256 digest", func(t *testing.T) {
		alg := ecdsaP256Details()
		gen := generate(t, p, alg)
		digest := sha256.Sum256([]byte("payload"))
		for _, privEnc := range []providerpb.PrivateKeyEncoding{unspecifiedPrivateKeyEncoding, gen.GetKeyMaterialEncoding()} {
			sig := signDigestWithEncoding(t, p, alg, gen, digest[:], privEnc)
			for _, pubEnc := range []providerpb.PublicKeyEncoding{unspecifiedPublicKeyEncoding, gen.GetPublicKeyEncoding()} {
				verifyDigestWithEncoding(t, p, alg, gen, digest[:], sig, pubEnc)
			}
		}
	})

	t.Run("ecdsa SEC1 bytes declared PKCS8", func(t *testing.T) {
		alg := ecdsaP256Details()
		gen := generate(t, p, alg)
		if gen.GetKeyMaterialEncoding() != providerpb.PrivateKeyEncoding_PRIVATE_KEY_ENCODING_SEC1 {
			t.Fatalf("GenerateKey: key encoding %s, want SEC1", gen.GetKeyMaterialEncoding())
		}
		requireSignRefused(t, p, alg, gen, providerpb.PrivateKeyEncoding_PRIVATE_KEY_ENCODING_PKCS8)
	})

	t.Run("rsa declared SEC1", func(t *testing.T) {
		alg := rsaPssDetails(2048)
		requireSignRefused(t, p, alg, generate(t, p, alg), providerpb.PrivateKeyEncoding_PRIVATE_KEY_ENCODING_SEC1)
	})
}

func generate(t *testing.T, p *awslc.Provider, alg *types.AlgorithmDetails) *providerpb.GenerateKeyResponse {
	t.Helper()
	gen, err := p.GenerateKey(context.Background(), &providerpb.GenerateKeyRequest{Algorithm: alg})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return gen
}

func signWithEncoding(t *testing.T, p *awslc.Provider, alg *types.AlgorithmDetails, gen *providerpb.GenerateKeyResponse, enc providerpb.PrivateKeyEncoding) []byte {
	t.Helper()
	resp, err := p.Sign(context.Background(), &providerpb.SignRequest{
		KeyMaterial: gen.GetKeyMaterial(), KeyMaterialEncoding: enc, Input: []byte("payload"), Algorithm: alg,
	})
	if err != nil {
		t.Fatalf("Sign with key encoding %s: %v", enc, err)
	}
	return resp.GetSignature()
}

func verifyWithEncoding(t *testing.T, p *awslc.Provider, alg *types.AlgorithmDetails, gen *providerpb.GenerateKeyResponse, sig []byte, enc providerpb.PublicKeyEncoding) {
	t.Helper()
	resp, err := p.Verify(context.Background(), &providerpb.VerifyRequest{
		KeyMaterial: gen.GetPublicKeyBytes(), KeyMaterialEncoding: enc, Input: []byte("payload"), Signature: sig, Algorithm: alg,
	})
	if err != nil {
		t.Fatalf("Verify with public key encoding %s: %v", enc, err)
	}
	if !resp.GetValid() {
		t.Errorf("Verify with public key encoding %s: not valid", enc)
	}
}

func signDigestWithEncoding(t *testing.T, p *awslc.Provider, alg *types.AlgorithmDetails, gen *providerpb.GenerateKeyResponse, digest []byte, enc providerpb.PrivateKeyEncoding) []byte {
	t.Helper()
	resp, err := p.SignDigest(context.Background(), &providerpb.SignDigestRequest{
		KeyMaterial: gen.GetKeyMaterial(), KeyMaterialEncoding: enc,
		Digest: digest, HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA256, Algorithm: alg,
	})
	if err != nil {
		t.Fatalf("SignDigest with key encoding %s: %v", enc, err)
	}
	return resp.GetSignature()
}

func verifyDigestWithEncoding(t *testing.T, p *awslc.Provider, alg *types.AlgorithmDetails, gen *providerpb.GenerateKeyResponse, digest, sig []byte, enc providerpb.PublicKeyEncoding) {
	t.Helper()
	resp, err := p.VerifyDigest(context.Background(), &providerpb.VerifyDigestRequest{
		KeyMaterial: gen.GetPublicKeyBytes(), KeyMaterialEncoding: enc,
		Digest: digest, Signature: sig, HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA256, Algorithm: alg,
	})
	if err != nil {
		t.Fatalf("VerifyDigest with public key encoding %s: %v", enc, err)
	}
	if !resp.GetValid() {
		t.Errorf("VerifyDigest with public key encoding %s: not valid", enc)
	}
}

func requireSignRefused(t *testing.T, p *awslc.Provider, alg *types.AlgorithmDetails, gen *providerpb.GenerateKeyResponse, enc providerpb.PrivateKeyEncoding) {
	t.Helper()
	resp, err := p.Sign(context.Background(), &providerpb.SignRequest{
		KeyMaterial: gen.GetKeyMaterial(), KeyMaterialEncoding: enc, Input: []byte("payload"), Algorithm: alg,
	})
	if err == nil || resp != nil {
		t.Errorf("Sign with key encoding %s: got response %v error %v, want an error and no response", enc, resp, err)
	}
}
