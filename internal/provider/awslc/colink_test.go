//go:build !awslc_fips

package awslc_test

import (
	"context"
	"strings"
	"testing"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/provider"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"

	"github.com/agile-crypto/citius-server/internal/provider/awslc"
	"github.com/agile-crypto/citius-server/internal/provider/openssl"
)

// TestCoLinkOpensslAndAwslc links the openssl provider (ossl-go over OpenSSL
// 3.5, dynamic) and the aws-lc provider (awslc-go over the prefixed static
// AWS-LC v5.18.0) into one test binary. Each must answer from its own
// library: openssl reports OpenSSL 3.5.x and aws-lc reports AWS-LC 5.18.0,
// and an ECDSA P-256 signature made by either verifies under the other,
// while a changed message fails under both. Without the archive's symbol
// prefix, OpenSSL's calls would reach AWS-LC.
func TestCoLinkOpensslAndAwslc(t *testing.T) {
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

	if v := provider.InfoOf(ossl).GetVersion(); !strings.HasPrefix(v, "3.5.") {
		t.Errorf("openssl version: got %q, want OpenSSL 3.5.x", v)
	}
	if v := provider.InfoOf(awsLc).GetVersion(); v != "AWS-LC 5.18.0" {
		t.Errorf("aws-lc version: got %q, want %q", v, "AWS-LC 5.18.0")
	}

	type signer interface {
		provider.Backend
		provider.Signer
	}
	alg := ecdsaP256Details()
	msg := []byte("citius-server co-link message")
	bad := []byte("citius-server co-link messagf")
	for _, pair := range [][2]signer{{ossl, awsLc}, {awsLc, ossl}} {
		signerP, verifierP := pair[0], pair[1]
		t.Run(signerP.Name()+" signs, "+verifierP.Name()+" verifies", func(t *testing.T) {
			gen, err := signerP.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: alg})
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			sig, err := signerP.Sign(ctx, &providerpb.SignRequest{
				KeyMaterial: gen.GetKeyMaterial(), KeyMaterialEncoding: gen.GetKeyMaterialEncoding(),
				Input: msg, Algorithm: alg,
			})
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			for _, v := range []provider.Signer{verifierP, signerP} {
				requireVerifies(t, v, gen, alg, msg, sig.GetSignature(), true)
				requireVerifies(t, v, gen, alg, bad, sig.GetSignature(), false)
			}
		})
	}
}

// requireVerifies checks that v's Verify of sig over input says want.
func requireVerifies(t *testing.T, v provider.Signer, gen *providerpb.GenerateKeyResponse, alg *types.AlgorithmDetails, input, sig []byte, want bool) {
	t.Helper()
	resp, err := v.Verify(context.Background(), &providerpb.VerifyRequest{
		KeyMaterial: gen.GetPublicKeyBytes(), KeyMaterialEncoding: gen.GetPublicKeyEncoding(),
		Input: input, Signature: sig, Algorithm: alg,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if resp.GetValid() != want {
		t.Errorf("Verify(%q): valid %v, want %v", input, resp.GetValid(), want)
	}
}
