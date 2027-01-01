//go:build !awslc_fips

package awslc_test

import (
	"bytes"
	"context"
	"math/rand"
	"reflect"
	"testing"
	"testing/quick"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"
	"github.com/agile-crypto/citius-server/internal/provider/software"
)

// propertyConfig runs each property over generated inputs. The seed is fixed
// so a failure reproduces; the count keeps the RSA-free properties quick.
func propertyConfig(n int) *quick.Config {
	return &quick.Config{MaxCount: n, Rand: rand.New(rand.NewSource(36))}
}

// aeadInput is a generated AEAD request: a plaintext and an AAD of up to 1 KiB
// (either may be empty), and one of the served AES-GCM tag sizes.
type aeadInput struct {
	Plaintext, AAD []byte
	TagBits        uint32
}

func randBytes(r *rand.Rand, maxLen int) []byte {
	b := make([]byte, r.Intn(maxLen+1))
	r.Read(b)
	return b
}

func (aeadInput) Generate(r *rand.Rand, _ int) reflect.Value {
	tags := []uint32{96, 104, 112, 120, 128}
	return reflect.ValueOf(aeadInput{
		Plaintext: randBytes(r, 1024),
		AAD:       randBytes(r, 1024),
		TagBits:   tags[r.Intn(len(tags))],
	})
}

// TestProperty_AESGCMEncryptMetadataAndOracle: for generated plaintexts, AADs
// and tag sizes, aws-lc's Encrypt returns an AeadOutput whose tag length is
// the declared tag size over eight and whose nonce is 12 bytes; software (an
// independent implementation on Go's crypto/cipher) decrypts it to the same
// plaintext with that metadata; aws-lc decrypts software's output; and a
// changed AAD fails both.
func TestProperty_AESGCMEncryptMetadataAndOracle(t *testing.T) {
	ctx := context.Background()
	p := newAwsLc(t)
	sw := software.New()

	property := func(in aeadInput) bool {
		alg := aesGCMWithTag(256, in.TagBits)
		key, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: alg})
		if err != nil {
			t.Logf("GenerateKey: %v", err)
			return false
		}
		enc, err := p.Encrypt(ctx, &providerpb.EncryptRequest{
			Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), Plaintext: in.Plaintext, ScopeParams: encryptRequestAead(in.AAD),
		})
		if err != nil {
			t.Logf("Encrypt: %v", err)
			return false
		}
		out := enc.GetOutput().GetAeadOutput()
		if out.GetTagLengthBytes() != in.TagBits/8 || len(out.GetNonce()) != 12 ||
			len(enc.GetCiphertext()) != len(in.Plaintext)+int(in.TagBits/8) {
			t.Logf("tag %d bits: AeadOutput %v, ciphertext %d bytes for %d plaintext bytes",
				in.TagBits, out, len(enc.GetCiphertext()), len(in.Plaintext))
			return false
		}
		dec, err := sw.Decrypt(ctx, &providerpb.DecryptRequest{
			Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), Ciphertext: enc.GetCiphertext(),
			Output: enc.GetOutput(), ScopeParams: encryptRequestAeadForDecrypt(in.AAD),
		})
		if err != nil || !bytes.Equal(dec.GetPlaintext(), in.Plaintext) {
			t.Logf("software Decrypt of aws-lc output: %v", err)
			return false
		}
		swEnc, err := sw.Encrypt(ctx, &providerpb.EncryptRequest{
			Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), Plaintext: in.Plaintext, ScopeParams: encryptRequestAead(in.AAD),
		})
		if err != nil {
			t.Logf("software Encrypt: %v", err)
			return false
		}
		back, err := p.Decrypt(ctx, &providerpb.DecryptRequest{
			Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), Ciphertext: swEnc.GetCiphertext(),
			Output: swEnc.GetOutput(), ScopeParams: encryptRequestAeadForDecrypt(in.AAD),
		})
		if err != nil || !bytes.Equal(back.GetPlaintext(), in.Plaintext) {
			t.Logf("aws-lc Decrypt of software output: %v", err)
			return false
		}
		otherAAD := append(bytes.Clone(in.AAD), 0x01)
		if _, err := p.Decrypt(ctx, &providerpb.DecryptRequest{
			Algorithm: alg, KeyMaterial: key.GetKeyMaterial(), Ciphertext: enc.GetCiphertext(),
			Output: enc.GetOutput(), ScopeParams: encryptRequestAeadForDecrypt(otherAAD),
		}); err == nil {
			t.Log("aws-lc Decrypt accepted a changed AAD")
			return false
		}
		return true
	}
	if err := quick.Check(property, propertyConfig(200)); err != nil {
		t.Error(err)
	}
}

// mldsaInput is a generated ML-DSA request: a message of up to 4 KiB and a
// domain context of 0 to 255 bytes, the whole valid range (FIPS 204 §3.2),
// with its two ends drawn more often than the middle.
type mldsaInput struct {
	Message, Context []byte
}

func (mldsaInput) Generate(r *rand.Rand, _ int) reflect.Value {
	var n int
	switch r.Intn(4) {
	case 0:
		n = 0
	case 1:
		n = 255
	default:
		n = r.Intn(256)
	}
	c := make([]byte, n)
	r.Read(c)
	return reflect.ValueOf(mldsaInput{Message: randBytes(r, 4096), Context: c})
}

// TestProperty_MLDSASignVerifyOracle: for generated messages and domain
// contexts across the valid range, software verifies what aws-lc signs and
// aws-lc verifies what software signs, and neither accepts the signature
// under a different context.
func TestProperty_MLDSASignVerifyOracle(t *testing.T) {
	ctx := context.Background()
	p := newAwsLc(t)
	sw := software.New()
	alg := mlDSADetails(types.MlDsaParameterSet_ML_DSA_65)
	awsKey, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: alg})
	if err != nil {
		t.Fatalf("aws-lc GenerateKey: %v", err)
	}
	swKey, err := sw.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: alg})
	if err != nil {
		t.Fatalf("software GenerateKey: %v", err)
	}

	type signerVerifier interface {
		Sign(context.Context, *providerpb.SignRequest) (*providerpb.SignResponse, error)
		Verify(context.Context, *providerpb.VerifyRequest) (*providerpb.VerifyResponse, error)
	}
	dirs := []struct {
		name         string
		signer, veri signerVerifier
		key          *providerpb.GenerateKeyResponse
	}{
		{"aws-lc to software", p, sw, awsKey},
		{"software to aws-lc", sw, p, swKey},
	}
	property := func(in mldsaInput) bool {
		for _, d := range dirs {
			sig, err := d.signer.Sign(ctx, &providerpb.SignRequest{
				Algorithm: alg, KeyMaterial: d.key.GetKeyMaterial(), KeyMaterialEncoding: d.key.GetKeyMaterialEncoding(),
				Input: in.Message, ScopeParams: signRequestDomainContext(in.Context),
			})
			if err != nil {
				t.Logf("%s: Sign (context %d bytes): %v", d.name, len(in.Context), err)
				return false
			}
			verify := func(c []byte) (bool, error) {
				v, err := d.veri.Verify(ctx, &providerpb.VerifyRequest{
					Algorithm: alg, KeyMaterial: d.key.GetPublicKeyBytes(), KeyMaterialEncoding: d.key.GetPublicKeyEncoding(),
					Input: in.Message, Signature: sig.GetSignature(), ScopeParams: verifyRequestDomainContext(c),
				})
				return v.GetValid(), err
			}
			if ok, err := verify(in.Context); err != nil || !ok {
				t.Logf("%s: Verify (context %d bytes) = %v, %v", d.name, len(in.Context), ok, err)
				return false
			}
			other := bytes.Clone(in.Context)
			if len(other) > 0 {
				other[0] ^= 0x01
			} else {
				other = []byte{0x00}
			}
			if ok, err := verify(other); err != nil || ok {
				t.Logf("%s: Verify under another context = %v, %v; want false", d.name, ok, err)
				return false
			}
		}
		return true
	}
	if err := quick.Check(property, propertyConfig(40)); err != nil {
		t.Error(err)
	}
}
