//go:build !awslc_fips

package awslc_test

import (
	"context"
	"crypto/sha512"
	"strings"
	"testing"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"
)

// wantKeyFamilyRefused asserts err is the key-family guard's refusal: code
// CodeInvalidArgument and the guard's own message, so neither a later
// binding failure nor another invalid-argument check passes for it.
func wantKeyFamilyRefused(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.IsInvalidArgument(err) {
		t.Errorf("%s: want CodeInvalidArgument from the key-family guard, got %v", what, err)
		return
	}
	if !strings.Contains(err.Error(), "key type ") {
		t.Errorf("%s: want the key-family guard's refusal, got %v", what, err)
	}
}

// TestEd25519_refusesKeyOfAnotherFamily is the negative control for the
// key-family guard on all four Ed25519 paths: an RSA key is stored in the
// same encodings Ed25519 keys are (PKCS#8 private, SPKI public), so it
// parses, and only the guard stops it being used under an Ed25519 request.
func TestEd25519_refusesKeyOfAnotherFamily(t *testing.T) {
	ctx := context.Background()
	p := newAwsLc(t)
	rsaKey, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: rsaPssDetails(2048)})
	if err != nil {
		t.Fatalf("GenerateKey RSA: %v", err)
	}
	message := []byte("an RSA key under an Ed25519 request")
	digest := sha512.Sum512(message)
	signature := make([]byte, 64)

	for _, alg := range []struct {
		name    string
		details *types.AlgorithmDetails
	}{
		{"pure", ed25519Details()},
		{"ph", ed25519phDetails()},
	} {
		t.Run(alg.name, func(t *testing.T) {
			_, signErr := p.Sign(ctx, &providerpb.SignRequest{
				Algorithm: alg.details, KeyMaterial: rsaKey.GetKeyMaterial(), KeyMaterialEncoding: rsaKey.GetKeyMaterialEncoding(),
				Input: message, ScopeParams: signRequestNoContext(),
			})
			wantKeyFamilyRefused(t, "Sign", signErr)
			_, verifyErr := p.Verify(ctx, &providerpb.VerifyRequest{
				Algorithm: alg.details, KeyMaterial: rsaKey.GetPublicKeyBytes(), KeyMaterialEncoding: rsaKey.GetPublicKeyEncoding(),
				Input: message, Signature: signature, ScopeParams: verifyRequestNoContext(),
			})
			wantKeyFamilyRefused(t, "Verify", verifyErr)
		})
	}

	_, err = p.SignDigest(ctx, &providerpb.SignDigestRequest{
		Algorithm: ed25519phDetails(), KeyMaterial: rsaKey.GetKeyMaterial(), KeyMaterialEncoding: rsaKey.GetKeyMaterialEncoding(),
		Digest: digest[:], HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA512,
	})
	wantKeyFamilyRefused(t, "SignDigest ph", err)
	_, err = p.VerifyDigest(ctx, &providerpb.VerifyDigestRequest{
		Algorithm: ed25519phDetails(), KeyMaterial: rsaKey.GetPublicKeyBytes(), KeyMaterialEncoding: rsaKey.GetPublicKeyEncoding(),
		Digest: digest[:], Signature: signature, HashAlgorithm: types.HashAlgorithm_HASH_ALGORITHM_SHA512,
	})
	wantKeyFamilyRefused(t, "VerifyDigest ph", err)
}

// TestMLDSA_signRefusesKeyOfAnotherFamily is the negative control for the
// key-family guard on ML-DSA's Sign path: a PKCS#8 key of another family
// (RSA) or of another parameter set (ML-DSA-44 under an ML-DSA-65 request)
// parses, and only the guard refuses it. ML-DSA's Verify parses its RAW
// public key with the algorithm the request resolves, so the parsed key
// always has that algorithm and the guard there cannot be reached with a
// key of another family; a RAW key of another length fails in the parser.
func TestMLDSA_signRefusesKeyOfAnotherFamily(t *testing.T) {
	ctx := context.Background()
	p := newAwsLc(t)
	rsaKey, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: rsaPssDetails(2048)})
	if err != nil {
		t.Fatalf("GenerateKey RSA: %v", err)
	}
	mldsa44, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: mlDSADetails(types.MlDsaParameterSet_ML_DSA_44)})
	if err != nil {
		t.Fatalf("GenerateKey ML-DSA-44: %v", err)
	}
	for _, c := range []struct {
		name string
		key  *providerpb.GenerateKeyResponse
	}{
		{"RSA key", rsaKey},
		{"ML-DSA-44 key", mldsa44},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, signErr := p.Sign(ctx, &providerpb.SignRequest{
				Algorithm:   mlDSADetails(types.MlDsaParameterSet_ML_DSA_65),
				KeyMaterial: c.key.GetKeyMaterial(), KeyMaterialEncoding: c.key.GetKeyMaterialEncoding(),
				Input: []byte("message"), ScopeParams: signRequestNoContext(),
			})
			wantKeyFamilyRefused(t, "Sign ML-DSA-65", signErr)
		})
	}
}

// TestRSA_refusesKeyOfAnotherFamily is the sweep's control for the RSA
// paths: an ML-DSA-44 private key is stored in PKCS#8 as RSA keys are, and
// awslc-go reports its size as 10496 bits (eight times its public key's
// length), a size an RSA request may declare. The size check alone does not
// tell it from an RSA key, so both RSA signing paths must refuse it as a key
// of another family. The verify side has no such key: ML-DSA public keys
// are RAW while RSA requests read SPKI, and an Ed25519 or EC SPKI key's size
// is below the smallest RSA size a request may declare.
func TestRSA_refusesKeyOfAnotherFamily(t *testing.T) {
	ctx := context.Background()
	p := newAwsLc(t)
	mlKey, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: mlDSADetails(types.MlDsaParameterSet_ML_DSA_44)})
	if err != nil {
		t.Fatalf("GenerateKey ML-DSA-44: %v", err)
	}
	message := []byte("an ML-DSA key under an RSA request")
	digest := sha512.Sum512(message)
	sha512Alg := types.HashAlgorithm_HASH_ALGORITHM_SHA512

	for _, alg := range []struct {
		name    string
		details *types.AlgorithmDetails
	}{
		{"RSA-PSS", &types.AlgorithmDetails{Algorithm: &types.AlgorithmDetails_RsaPss{
			RsaPss: &types.RsaPssParams{KeySizeBits: 10496, Hash: sha512Alg}}}},
		{"RSA PKCS#1 v1.5", &types.AlgorithmDetails{Algorithm: &types.AlgorithmDetails_RsaPkcs1V15{
			RsaPkcs1V15: &types.RsaPkcs1V15Params{KeySizeBits: 10496, Hash: sha512Alg}}}},
	} {
		t.Run(alg.name, func(t *testing.T) {
			_, signErr := p.Sign(ctx, &providerpb.SignRequest{
				Algorithm: alg.details, KeyMaterial: mlKey.GetKeyMaterial(), KeyMaterialEncoding: mlKey.GetKeyMaterialEncoding(),
				Input: message, ScopeParams: signRequestNoContext(),
			})
			wantKeyFamilyRefused(t, "Sign", signErr)
			_, digestErr := p.SignDigest(ctx, &providerpb.SignDigestRequest{
				Algorithm: alg.details, KeyMaterial: mlKey.GetKeyMaterial(), KeyMaterialEncoding: mlKey.GetKeyMaterialEncoding(),
				Digest: digest[:], HashAlgorithm: sha512Alg,
			})
			wantKeyFamilyRefused(t, "SignDigest", digestErr)
		})
	}
}
