//go:build !awslc_fips

package awslc_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"
	"github.com/agile-crypto/citius-server/internal/provider/awslc"
	"github.com/agile-crypto/citius-server/internal/provider/software"
)

func newAwsLc(t *testing.T) *awslc.Provider {
	t.Helper()
	p, err := awslc.New(context.Background())
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// TestMLDSA_maxDomainContextInterop is the positive control at the FIPS 204
// §3.2 boundary: a 255-byte domain context is valid. aws-lc signs under it
// and software verifies, software signs and aws-lc verifies, and aws-lc
// verifies its own signature.
func TestMLDSA_maxDomainContextInterop(t *testing.T) {
	ctx := context.Background()
	p := newAwsLc(t)
	sw := software.New()
	maxContext := bytes.Repeat([]byte{0xA5}, 255)
	message := []byte("signed under a 255-byte domain context")

	for _, ps := range []types.MlDsaParameterSet{
		types.MlDsaParameterSet_ML_DSA_44, types.MlDsaParameterSet_ML_DSA_65, types.MlDsaParameterSet_ML_DSA_87,
	} {
		t.Run(ps.String(), func(t *testing.T) {
			alg := mlDSADetails(ps)
			type signerVerifier interface {
				GenerateKey(context.Context, *providerpb.GenerateKeyRequest) (*providerpb.GenerateKeyResponse, error)
				Sign(context.Context, *providerpb.SignRequest) (*providerpb.SignResponse, error)
				Verify(context.Context, *providerpb.VerifyRequest) (*providerpb.VerifyResponse, error)
			}
			for _, dir := range []struct {
				name           string
				signer, verify signerVerifier
			}{
				{"aws-lc to software", p, sw},
				{"software to aws-lc", sw, p},
				{"aws-lc to aws-lc", p, p},
			} {
				key, err := dir.signer.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: alg})
				if err != nil {
					t.Fatalf("%s: GenerateKey: %v", dir.name, err)
				}
				sig, err := dir.signer.Sign(ctx, &providerpb.SignRequest{
					Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), KeyMaterialEncoding: key.GetKeyMaterialEncoding(),
					Input: message, ScopeParams: signRequestDomainContext(maxContext),
				})
				if err != nil {
					t.Fatalf("%s: Sign with a 255-byte context: %v", dir.name, err)
				}
				v, err := dir.verify.Verify(ctx, &providerpb.VerifyRequest{
					Algorithm: alg, KeyMaterial: key.GetPublicKeyBytes(), KeyMaterialEncoding: key.GetPublicKeyEncoding(),
					Input: message, Signature: sig.GetSignature(), ScopeParams: verifyRequestDomainContext(maxContext),
				})
				if err != nil {
					t.Fatalf("%s: Verify with a 255-byte context: %v", dir.name, err)
				}
				if !v.GetValid() {
					t.Errorf("%s: a signature under a 255-byte context did not verify", dir.name)
				}
			}
		})
	}
}

// TestVerify_MLDSA_contextTooLong is the verify-side negative control for
// checkMLDSAContextLength: a 256-byte context is refused with
// CodeInvalidArgument, as on the sign side.
func TestVerify_MLDSA_contextTooLong(t *testing.T) {
	ctx := context.Background()
	p := newAwsLc(t)
	alg := mlDSADetails(types.MlDsaParameterSet_ML_DSA_65)
	key, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: alg})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sig, err := p.Sign(ctx, &providerpb.SignRequest{
		Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), KeyMaterialEncoding: key.GetKeyMaterialEncoding(),
		Input: []byte("message"), ScopeParams: signRequestNoContext(),
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	_, err = p.Verify(ctx, &providerpb.VerifyRequest{
		Algorithm: alg, KeyMaterial: key.GetPublicKeyBytes(), KeyMaterialEncoding: key.GetPublicKeyEncoding(),
		Input: []byte("message"), Signature: sig.GetSignature(),
		ScopeParams: verifyRequestDomainContext(make([]byte, 256)),
	})
	if !errors.IsInvalidArgument(err) {
		t.Errorf("Verify with a 256-byte context: want CodeInvalidArgument, got %v", err)
	}
}

func aesGCMWithTag(keyBits, tagBits uint32) *types.AlgorithmDetails {
	return &types.AlgorithmDetails{Algorithm: &types.AlgorithmDetails_AesGcm{
		AesGcm: &types.AesGcmParams{KeySizeBits: keyBits, IvSizeBits: 96, TagSizeBits: tagBits},
	}}
}

// TestEncrypt_AEADOutputMetadata asserts the AeadOutput aws-lc returns:
// tag_length_bytes is the declared tag size over eight for every AES-GCM tag
// size (and 16 for ChaCha20-Poly1305), the nonce has the declared IV size,
// the ciphertext is the plaintext plus that tag, and software, an independent
// consumer, decrypts it with that metadata.
func TestEncrypt_AEADOutputMetadata(t *testing.T) {
	p := newAwsLc(t)
	sw := software.New()
	plaintext := []byte("metadata of an aead ciphertext")
	aad := []byte("aad")

	type tc struct {
		name              string
		alg               *types.AlgorithmDetails
		wantTag, wantNonc int
	}
	var cases []tc
	for _, keyBits := range []uint32{128, 256} {
		for _, tagBits := range []uint32{96, 104, 112, 120, 128} {
			cases = append(cases, tc{fmt.Sprintf("aes-%d-gcm-tag-%d", keyBits, tagBits), aesGCMWithTag(keyBits, tagBits), int(tagBits / 8), 12})
		}
	}
	cases = append(cases, tc{"chacha20-poly1305", chacha20Poly1305Details(), 16, 12})

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			checkAEADOutput(t, p, sw, c.alg, c.wantTag, c.wantNonc, plaintext, aad)
		})
	}
}

// checkAEADOutput encrypts plaintext under a fresh key of alg with aws-lc,
// asserts the AeadOutput's tag length and nonce size and the ciphertext
// length, and has software decrypt it with that metadata.
func checkAEADOutput(t *testing.T, p *awslc.Provider, sw *software.Provider, alg *types.AlgorithmDetails, wantTag, wantNonce int, plaintext, aad []byte) {
	t.Helper()
	ctx := context.Background()
	key, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: alg})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	enc, err := p.Encrypt(ctx, &providerpb.EncryptRequest{
		Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), Plaintext: plaintext, ScopeParams: encryptRequestAead(aad),
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	out := enc.GetOutput().GetAeadOutput()
	if out == nil {
		t.Fatalf("Output = %v, want an AeadOutput", enc.GetOutput())
	}
	if got := int(out.GetTagLengthBytes()); got != wantTag {
		t.Errorf("AeadOutput.tag_length_bytes = %d, want %d", got, wantTag)
	}
	if got := len(out.GetNonce()); got != wantNonce {
		t.Errorf("AeadOutput nonce is %d bytes, want %d", got, wantNonce)
	}
	if got, want := len(enc.GetCiphertext()), len(plaintext)+wantTag; got != want {
		t.Errorf("ciphertext is %d bytes, want plaintext plus tag = %d", got, want)
	}
	dec, err := sw.Decrypt(ctx, &providerpb.DecryptRequest{
		Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), Ciphertext: enc.GetCiphertext(),
		Output: enc.GetOutput(), ScopeParams: encryptRequestAeadForDecrypt(aad),
	})
	if err != nil {
		t.Fatalf("software Decrypt: %v", err)
	}
	if !bytes.Equal(dec.GetPlaintext(), plaintext) {
		t.Errorf("software Decrypt = %q, want %q", dec.GetPlaintext(), plaintext)
	}
}

func rsaPSSWithMGF(mgf types.MaskGenerationFunction, hash, mgfHash types.HashAlgorithm) *types.AlgorithmDetails {
	return &types.AlgorithmDetails{Algorithm: &types.AlgorithmDetails_RsaPss{RsaPss: &types.RsaPssParams{
		KeySizeBits: 2048, Hash: hash, Mgf: mgf, MgfHash: mgfHash,
	}}}
}

// TestRSAPSS_explicitMGF1Interop is the positive control for checkRSAPSSMGF:
// a template that names MGF1 and an mgf_hash equal to its hash is served on
// every RSA-PSS path (Sign, Verify, SignDigest, VerifyDigest), and software
// verifies what aws-lc signs and the reverse.
func TestRSAPSS_explicitMGF1Interop(t *testing.T) {
	ctx := context.Background()
	p := newAwsLc(t)
	sw := software.New()
	sha256Alg := types.HashAlgorithm_HASH_ALGORITHM_SHA256
	message := []byte("rsa-pss with an explicit mgf1")
	digest := sha256.Sum256(message)

	for _, alg := range []struct {
		name string
		alg  *types.AlgorithmDetails
	}{
		{"mgf1, mgf_hash sha256", rsaPSSWithMGF(types.MaskGenerationFunction_MGF_MGF1, sha256Alg, sha256Alg)},
		{"mgf1, mgf_hash unset", rsaPSSWithMGF(types.MaskGenerationFunction_MGF_MGF1, sha256Alg, types.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED)},
		{"mgf unset, mgf_hash sha256", rsaPSSWithMGF(types.MaskGenerationFunction_MGF_UNSPECIFIED, sha256Alg, sha256Alg)},
	} {
		t.Run(alg.name, func(t *testing.T) {
			key, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: alg.alg})
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			checkRSAPSSInterop(t, "aws-lc to software", p, sw, alg.alg, key, message, digest[:])
			checkRSAPSSInterop(t, "software to aws-lc", sw, p, alg.alg, key, message, digest[:])
		})
	}
}

// rsaPSSBackend is what checkRSAPSSInterop calls on a signer and a verifier.
type rsaPSSBackend interface {
	Sign(context.Context, *providerpb.SignRequest) (*providerpb.SignResponse, error)
	Verify(context.Context, *providerpb.VerifyRequest) (*providerpb.VerifyResponse, error)
	SignDigest(context.Context, *providerpb.SignDigestRequest) (*providerpb.SignDigestResponse, error)
	VerifyDigest(context.Context, *providerpb.VerifyDigestRequest) (*providerpb.VerifyDigestResponse, error)
}

// checkRSAPSSInterop signs message, and its SHA-256 digest, with signer
// under alg, and checks that verifier accepts both signatures.
func checkRSAPSSInterop(t *testing.T, name string, signer, verifier rsaPSSBackend, alg *types.AlgorithmDetails, key *providerpb.GenerateKeyResponse, message, digest []byte) {
	t.Helper()
	ctx := context.Background()
	sha256Alg := types.HashAlgorithm_HASH_ALGORITHM_SHA256
	sig, err := signer.Sign(ctx, &providerpb.SignRequest{
		Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), KeyMaterialEncoding: key.GetKeyMaterialEncoding(),
		Input: message, ScopeParams: signRequestNoContext(),
	})
	if err != nil {
		t.Fatalf("%s: Sign: %v", name, err)
	}
	v, err := verifier.Verify(ctx, &providerpb.VerifyRequest{
		Algorithm: alg, KeyMaterial: key.GetPublicKeyBytes(), KeyMaterialEncoding: key.GetPublicKeyEncoding(),
		Input: message, Signature: sig.GetSignature(), ScopeParams: verifyRequestNoContext(),
	})
	if err != nil || !v.GetValid() {
		t.Errorf("%s: Verify = %v, %v; want valid", name, v.GetValid(), err)
	}
	dsig, err := signer.SignDigest(ctx, &providerpb.SignDigestRequest{
		Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), KeyMaterialEncoding: key.GetKeyMaterialEncoding(),
		Digest: digest, HashAlgorithm: sha256Alg,
	})
	if err != nil {
		t.Fatalf("%s: SignDigest: %v", name, err)
	}
	dv, err := verifier.VerifyDigest(ctx, &providerpb.VerifyDigestRequest{
		Algorithm: alg, KeyMaterial: key.GetPublicKeyBytes(), KeyMaterialEncoding: key.GetPublicKeyEncoding(),
		Digest: digest, Signature: dsig.GetSignature(), HashAlgorithm: sha256Alg,
	})
	if err != nil || !dv.GetValid() {
		t.Errorf("%s: VerifyDigest = %v, %v; want valid", name, dv.GetValid(), err)
	}
}

// TestRSAPSS_unsupportedMGFRefused is the negative control for
// checkRSAPSSMGF on every RSA-PSS path: an mgf_hash other than the hash, and
// a mask generation function other than MGF1, are not implemented.
func TestRSAPSS_unsupportedMGFRefused(t *testing.T) {
	ctx := context.Background()
	p := newAwsLc(t)
	sha256Alg := types.HashAlgorithm_HASH_ALGORITHM_SHA256
	good := rsaPSSWithMGF(types.MaskGenerationFunction_MGF_MGF1, sha256Alg, sha256Alg)
	key, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: good})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	message := []byte("message")
	digest := sha256.Sum256(message)
	sig, err := p.Sign(ctx, &providerpb.SignRequest{
		Algorithm: good, KeyMaterial: key.GetKeyMaterial(), KeyMaterialEncoding: key.GetKeyMaterialEncoding(),
		Input: message, ScopeParams: signRequestNoContext(),
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	for _, bad := range []struct {
		name string
		alg  *types.AlgorithmDetails
	}{
		{"mgf_hash sha384 under hash sha256", rsaPSSWithMGF(types.MaskGenerationFunction_MGF_MGF1, sha256Alg, types.HashAlgorithm_HASH_ALGORITHM_SHA384)},
		{"unknown mask generation function", rsaPSSWithMGF(types.MaskGenerationFunction(99), sha256Alg, sha256Alg)},
	} {
		t.Run(bad.name, func(t *testing.T) {
			_, err := p.Sign(ctx, &providerpb.SignRequest{
				Algorithm: bad.alg, KeyMaterial: key.GetKeyMaterial(), KeyMaterialEncoding: key.GetKeyMaterialEncoding(),
				Input: message, ScopeParams: signRequestNoContext(),
			})
			if !errors.IsNotImplemented(err) {
				t.Errorf("Sign: want CodeNotImplemented, got %v", err)
			}
			_, err = p.Verify(ctx, &providerpb.VerifyRequest{
				Algorithm: bad.alg, KeyMaterial: key.GetPublicKeyBytes(), KeyMaterialEncoding: key.GetPublicKeyEncoding(),
				Input: message, Signature: sig.GetSignature(), ScopeParams: verifyRequestNoContext(),
			})
			if !errors.IsNotImplemented(err) {
				t.Errorf("Verify: want CodeNotImplemented, got %v", err)
			}
			_, err = p.SignDigest(ctx, &providerpb.SignDigestRequest{
				Algorithm: bad.alg, KeyMaterial: key.GetKeyMaterial(), KeyMaterialEncoding: key.GetKeyMaterialEncoding(),
				Digest: digest[:], HashAlgorithm: sha256Alg,
			})
			if !errors.IsNotImplemented(err) {
				t.Errorf("SignDigest: want CodeNotImplemented, got %v", err)
			}
			_, err = p.VerifyDigest(ctx, &providerpb.VerifyDigestRequest{
				Algorithm: bad.alg, KeyMaterial: key.GetPublicKeyBytes(), KeyMaterialEncoding: key.GetPublicKeyEncoding(),
				Digest: digest[:], Signature: sig.GetSignature(), HashAlgorithm: sha256Alg,
			})
			if !errors.IsNotImplemented(err) {
				t.Errorf("VerifyDigest: want CodeNotImplemented, got %v", err)
			}
		})
	}
}
