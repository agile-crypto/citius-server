//go:build awslc_fips

package awslc

import (
	"bytes"
	"context"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/quick"

	"github.com/agile-crypto/awslc-go/awslc"
	"google.golang.org/protobuf/proto"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/provider"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"

	"github.com/agile-crypto/citius-server/internal/provider/software"
)

// bindingFIPSTable is the template ids of awslc-go v0.1.0's FIPS table
// (awslc/algorithms_fips.go, fipsTable): what the binding serves under
// RequireApproved. The table is unexported, so its ids are copied here.
var bindingFIPSTable = []string{
	"ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
	"ecdsa-p256-sha256-der", "ecdsa-p384-sha384-der", "ecdsa-p521-sha512-der",
	"ed25519", "ed25519ph",
	"rsa-pss-sha256-mgf1-32-2048", "rsa-pss-sha256-mgf1-32-3072", "rsa-pss-sha384-mgf1-48-4096",
	"rsa-pkcs1v15-sha256-2048",
	"aes-128-gcm-128-96", "aes-256-gcm-128-96",
	"aes-128-cbc-pkcs7-128", "aes-192-cbc-pkcs7-128", "aes-256-cbc-pkcs7-128",
	"aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
	"ml-kem-512", "ml-kem-768", "ml-kem-1024",
}

func newFIPS(t *testing.T) *FIPSProvider {
	t.Helper()
	p, err := NewFIPS(context.Background())
	if err != nil {
		t.Fatalf("NewFIPS: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func gcmAlgorithm(keyBits, ivBits uint32) *types.AlgorithmDetails {
	return &types.AlgorithmDetails{Algorithm: &types.AlgorithmDetails_AesGcm{
		AesGcm: &types.AesGcmParams{KeySizeBits: keyBits, IvSizeBits: ivBits, TagSizeBits: 128},
	}}
}

// TestAwsLcFipsAdvertisesOnlyApproved: SupportedAlgorithms is the catalogue
// entries a RequireApproved context supports, a subset of the binding's FIPS
// table, each proven under that context by VerifyCapabilities; neither
// ChaCha20-Poly1305 nor AES-192-GCM is in it, and ChaCha20-Poly1305 Encrypt is
// refused as not implemented with no ciphertext.
func TestAwsLcFipsAdvertisesOnlyApproved(t *testing.T) {
	ctx := context.Background()
	p := newFIPS(t)

	strict, err := awslc.NewContext(awslc.RequireApproved)
	if err != nil {
		t.Fatalf("NewContext(RequireApproved): %v", err)
	}
	defer strict.Close()

	var want []string
	for id, c := range fipsCatalog() {
		if strings.Contains(id, "prehashed") {
			continue // the RSA and ECDSA digest-signing templates are never advertised
		}
		if strict.Supports(c) == nil {
			want = append(want, id)
		}
	}
	slices.Sort(want)
	got := p.SupportedAlgorithms()
	t.Logf("aws-lc-fips advertises %d templates: %s", len(got), strings.Join(got, ", "))
	if !slices.Equal(got, want) {
		t.Errorf("SupportedAlgorithms() = %v, want %v", got, want)
	}
	if len(got) == 0 {
		t.Fatal("SupportedAlgorithms() is empty")
	}
	for _, id := range got {
		if !slices.Contains(bindingFIPSTable, id) {
			t.Errorf("%s is advertised but not in the binding's FIPS table", id)
		}
	}
	for _, id := range []string{"chacha20-poly1305", "aes-192-gcm-128-96"} {
		if slices.Contains(got, id) {
			t.Errorf("%s is advertised", id)
		}
	}

	if verr := p.VerifyCapabilities(ctx); verr != nil {
		t.Errorf("VerifyCapabilities: %v", verr)
	}

	chacha := &types.AlgorithmDetails{Algorithm: &types.AlgorithmDetails_Chacha20Poly1305{
		Chacha20Poly1305: &types.ChaCha20Poly1305Params{},
	}}
	resp, err := p.Encrypt(ctx, &providerpb.EncryptRequest{
		KeyMaterial: make([]byte, 32),
		Plaintext:   []byte("secret"),
		Algorithm:   chacha,
		ScopeParams: &providerpb.EncryptRequest_NoParams{NoParams: &types.NoParams{}},
	})
	if !errors.IsNotImplemented(err) {
		t.Errorf("Encrypt(chacha20-poly1305): error %v, want not implemented", err)
	}
	if resp != nil {
		t.Errorf("Encrypt(chacha20-poly1305): response %v, want nil", resp)
	}
}

// TestAwsLcFipsGCMNonceInAeadOutput: AES-128-GCM and AES-256-GCM encrypt
// through the module-generated nonce, and the nonce goes in the AeadOutput,
// not at the end of the ciphertext.
func TestAwsLcFipsGCMNonceInAeadOutput(t *testing.T) {
	ctx := context.Background()
	p := newFIPS(t)
	plaintext := []byte("aws-lc-fips random-nonce AES-GCM")

	for _, bits := range []uint32{128, 256} {
		t.Run(algorithmName(bits), func(t *testing.T) {
			checkGCMNonceInAeadOutput(t, ctx, p, gcmAlgorithm(bits, 96), int(bits/8), plaintext)
		})
	}
}

// checkGCMNonceInAeadOutput encrypts plaintext under a fresh key of algo and
// checks the response shape, then that Decrypt takes it back.
func checkGCMNonceInAeadOutput(t *testing.T, ctx context.Context, p *FIPSProvider, algo *types.AlgorithmDetails, keyBytes int, plaintext []byte) {
	t.Helper()
	gen, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: algo})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(gen.GetKeyMaterial()) != keyBytes {
		t.Fatalf("GenerateKey: %d-byte key, want %d", len(gen.GetKeyMaterial()), keyBytes)
	}
	enc, err := p.Encrypt(ctx, &providerpb.EncryptRequest{
		KeyMaterial: gen.GetKeyMaterial(),
		Plaintext:   plaintext,
		Algorithm:   algo,
		ScopeParams: &providerpb.EncryptRequest_AeadParams{AeadParams: &types.AeadEncryptParams{Aad: []byte("aad")}},
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	ct := enc.GetCiphertext()
	if len(ct) != len(plaintext)+16 {
		t.Errorf("ciphertext is %d bytes, want %d (plaintext + 16-byte tag)", len(ct), len(plaintext)+16)
	}
	aead := enc.GetOutput().GetAeadOutput()
	if aead == nil {
		t.Fatalf("Output = %v, want an AeadOutput", enc.GetOutput())
	}
	nonce := aead.GetNonce()
	if len(nonce) != 12 {
		t.Fatalf("AeadOutput nonce is %d bytes, want 12", len(nonce))
	}
	if aead.GetTagLengthBytes() != 16 {
		t.Errorf("AeadOutput tag length %d, want 16", aead.GetTagLengthBytes())
	}
	if bytes.HasSuffix(ct, nonce) {
		t.Error("the ciphertext ends with the module's nonce: the _randnonce suffix was not split off")
	}
	dec, err := p.Decrypt(ctx, &providerpb.DecryptRequest{
		KeyMaterial: gen.GetKeyMaterial(),
		Ciphertext:  ct,
		Algorithm:   algo,
		Output:      enc.GetOutput(),
		ScopeParams: &providerpb.DecryptRequest_AeadParams{AeadParams: &types.AeadEncryptParams{Aad: []byte("aad")}},
	})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(dec.GetPlaintext(), plaintext) {
		t.Errorf("Decrypt = %q, want %q", dec.GetPlaintext(), plaintext)
	}
}

func algorithmName(bits uint32) string {
	switch bits {
	case 128:
		return "aes-128-gcm"
	case 192:
		return "aes-192-gcm"
	default:
		return "aes-256-gcm"
	}
}

// TestAwsLcFipsOmitsAES192GCM: AES-192-GCM has no module-generated nonce, so
// it is neither advertised nor served.
func TestAwsLcFipsOmitsAES192GCM(t *testing.T) {
	ctx := context.Background()
	p := newFIPS(t)
	if slices.Contains(p.SupportedAlgorithms(), "aes-192-gcm-128-96") {
		t.Error("aes-192-gcm-128-96 is advertised")
	}
	resp, err := p.Encrypt(ctx, &providerpb.EncryptRequest{
		KeyMaterial: make([]byte, 24),
		Plaintext:   []byte("secret"),
		Algorithm:   gcmAlgorithm(192, 96),
		ScopeParams: &providerpb.EncryptRequest_NoParams{NoParams: &types.NoParams{}},
	})
	if !errors.IsNotImplemented(err) {
		t.Errorf("Encrypt(AES-192-GCM): error %v, want not implemented", err)
	}
	if resp != nil {
		t.Errorf("Encrypt(AES-192-GCM): response %v, want nil", resp)
	}
}

// TestAwsLcFipsRejectsNon96BitIV: no AES-GCM template with another IV size is
// advertised, and Encrypt with a 64- or 128-bit IV is not implemented.
func TestAwsLcFipsRejectsNon96BitIV(t *testing.T) {
	ctx := context.Background()
	p := newFIPS(t)
	for _, id := range p.SupportedAlgorithms() {
		if strings.Contains(id, "-gcm-") && !strings.HasSuffix(id, "-96") {
			t.Errorf("%s is advertised: an AES-GCM template with an IV other than 96 bits", id)
		}
	}
	for _, keyBits := range []uint32{128, 256} {
		for _, ivBits := range []uint32{64, 128} {
			resp, err := p.Encrypt(ctx, &providerpb.EncryptRequest{
				KeyMaterial: make([]byte, keyBits/8),
				Plaintext:   []byte("secret"),
				Algorithm:   gcmAlgorithm(keyBits, ivBits),
				ScopeParams: &providerpb.EncryptRequest_NoParams{NoParams: &types.NoParams{}},
			})
			if !errors.IsNotImplemented(err) {
				t.Errorf("Encrypt(AES-%d-GCM, %d-bit IV): error %v, want not implemented", keyBits, ivBits, err)
			}
			if resp != nil {
				t.Errorf("Encrypt(AES-%d-GCM, %d-bit IV): response %v, want nil", keyBits, ivBits, resp)
			}
		}
	}
}

// TestAwsLcFipsGCMInteropWithSoftware: the software provider decrypts
// aws-lc-fips's AES-GCM output with its AeadOutput, and the reverse.
func TestAwsLcFipsGCMInteropWithSoftware(t *testing.T) {
	ctx := context.Background()
	p := newFIPS(t)
	sw := software.New()
	plaintext := []byte("interop between aws-lc-fips and software")
	aad := []byte("interop-aad")

	for _, bits := range []uint32{128, 256} {
		algo := gcmAlgorithm(bits, 96)
		t.Run(algorithmName(bits), func(t *testing.T) {
			gen, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: algo})
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			key := gen.GetKeyMaterial()
			type cipher interface {
				provider.Backend
				provider.Cipher
			}
			for _, dir := range []struct {
				name     string
				enc, dec cipher
			}{
				{"aws-lc-fips to software", p, sw},
				{"software to aws-lc-fips", sw, p},
			} {
				enc, err := dir.enc.Encrypt(ctx, &providerpb.EncryptRequest{
					KeyMaterial: key, Plaintext: plaintext, Algorithm: algo,
					ScopeParams: &providerpb.EncryptRequest_AeadParams{AeadParams: &types.AeadEncryptParams{Aad: aad}},
				})
				if err != nil {
					t.Fatalf("%s: Encrypt: %v", dir.name, err)
				}
				dec, err := dir.dec.Decrypt(ctx, &providerpb.DecryptRequest{
					KeyMaterial: key, Ciphertext: enc.GetCiphertext(), Algorithm: algo,
					Output:      enc.GetOutput(),
					ScopeParams: &providerpb.DecryptRequest_AeadParams{AeadParams: &types.AeadEncryptParams{Aad: aad}},
				})
				if err != nil {
					t.Fatalf("%s: Decrypt: %v", dir.name, err)
				}
				if !bytes.Equal(dec.GetPlaintext(), plaintext) {
					t.Errorf("%s: Decrypt = %q, want %q", dir.name, dec.GetPlaintext(), plaintext)
				}
			}
		})
	}
}

// TestAwsLcFipsCertification: the FIPS 140 status aws-lc-fips reports is
// that of certificate 5596, and only when the linked module is AWS-LC FIPS 4.
func TestAwsLcFipsCertification(t *testing.T) {
	if v := awslc.Version(); !strings.HasPrefix(v, "AWS-LC FIPS 4.") {
		t.Fatalf("awslc.Version() = %q, want the AWS-LC FIPS 4 module", v)
	}
	p := newFIPS(t)
	want := &types.Fips140Certification{
		Certified:         true,
		Level:             types.Fips140Level_FIPS_140_LEVEL_1,
		CertificateNumber: "5596",
		ModuleName:        "AWS-LC 4 Cryptographic Module (static)",
	}
	if got := p.ImplementationProperties().GetFips_140(); !proto.Equal(got, want) {
		t.Errorf("ImplementationProperties().Fips_140 = %v, want %v", got, want)
	}
}

// TestAwsLcFipsProviderInfo: aws-lc-fips is its own provider type, a local
// software module, whose default implementation is its own properties.
func TestAwsLcFipsProviderInfo(t *testing.T) {
	p := newFIPS(t)
	if p.Name() != "aws-lc-fips" || p.Type() != "aws-lc-fips" {
		t.Errorf("Name() = %q, Type() = %q, want aws-lc-fips for both", p.Name(), p.Type())
	}
	info := provider.InfoOf(p)
	if info == nil {
		t.Fatal("InfoOf = nil")
	}
	if info.GetType() != "aws-lc-fips" {
		t.Errorf("type = %q, want aws-lc-fips", info.GetType())
	}
	if info.GetVersion() != awslc.Version() {
		t.Errorf("version = %q, want %q", info.GetVersion(), awslc.Version())
	}
	if info.GetName() == "" || info.GetDescription() == "" {
		t.Errorf("name %q, description %q: want both set", info.GetName(), info.GetDescription())
	}
	if info.GetProviderType() != types.ProviderType_PROVIDER_TYPE_SOFTWARE {
		t.Errorf("provider_type = %v, want PROVIDER_TYPE_SOFTWARE", info.GetProviderType())
	}
	impl := provider.ImplementationOf(p)
	if !proto.Equal(info.GetDefaultImplementation(), impl) {
		t.Errorf("default_implementation = %v, want %v", info.GetDefaultImplementation(), impl)
	}
	if info.GetDefaultImplementation().GetFips_140() == nil {
		t.Error("default_implementation carries no fips_140")
	}
}

// TestAwsLcFipsGCMProperty: for generated plaintexts and AADs (each 0 to
// 1 KiB), aws-lc-fips's AES-GCM output carries a 12-byte nonce and a 16-byte
// tag length in its AeadOutput, software (an independent implementation on
// Go's crypto/cipher) decrypts it with that metadata, aws-lc-fips decrypts
// software's output, and a changed AAD fails.
func TestAwsLcFipsGCMProperty(t *testing.T) {
	ctx := context.Background()
	p := newFIPS(t)
	sw := software.New()
	algo := gcmAlgorithm(256, 96)
	gen, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: algo})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	key := gen.GetKeyMaterial()
	aeadEnc := func(aad []byte) *providerpb.EncryptRequest_AeadParams {
		return &providerpb.EncryptRequest_AeadParams{AeadParams: &types.AeadEncryptParams{Aad: aad}}
	}
	aeadDec := func(aad []byte) *providerpb.DecryptRequest_AeadParams {
		return &providerpb.DecryptRequest_AeadParams{AeadParams: &types.AeadEncryptParams{Aad: aad}}
	}
	property := func(plaintext, aad []byte) bool {
		enc, err := p.Encrypt(ctx, &providerpb.EncryptRequest{KeyMaterial: key, Plaintext: plaintext, Algorithm: algo, ScopeParams: aeadEnc(aad)})
		if err != nil {
			t.Logf("Encrypt: %v", err)
			return false
		}
		out := enc.GetOutput().GetAeadOutput()
		if len(out.GetNonce()) != 12 || out.GetTagLengthBytes() != 16 || len(enc.GetCiphertext()) != len(plaintext)+16 {
			t.Logf("AeadOutput %v, ciphertext %d bytes for %d plaintext bytes", out, len(enc.GetCiphertext()), len(plaintext))
			return false
		}
		dec, err := sw.Decrypt(ctx, &providerpb.DecryptRequest{KeyMaterial: key, Ciphertext: enc.GetCiphertext(), Algorithm: algo, Output: enc.GetOutput(), ScopeParams: aeadDec(aad)})
		if err != nil || !bytes.Equal(dec.GetPlaintext(), plaintext) {
			t.Logf("software Decrypt of aws-lc-fips output: %v", err)
			return false
		}
		swEnc, err := sw.Encrypt(ctx, &providerpb.EncryptRequest{KeyMaterial: key, Plaintext: plaintext, Algorithm: algo, ScopeParams: aeadEnc(aad)})
		if err != nil {
			t.Logf("software Encrypt: %v", err)
			return false
		}
		back, err := p.Decrypt(ctx, &providerpb.DecryptRequest{KeyMaterial: key, Ciphertext: swEnc.GetCiphertext(), Algorithm: algo, Output: swEnc.GetOutput(), ScopeParams: aeadDec(aad)})
		if err != nil || !bytes.Equal(back.GetPlaintext(), plaintext) {
			t.Logf("aws-lc-fips Decrypt of software output: %v", err)
			return false
		}
		if _, err := p.Decrypt(ctx, &providerpb.DecryptRequest{KeyMaterial: key, Ciphertext: enc.GetCiphertext(), Algorithm: algo, Output: enc.GetOutput(), ScopeParams: aeadDec(append(bytes.Clone(aad), 1))}); err == nil {
			t.Log("aws-lc-fips Decrypt accepted a changed AAD")
			return false
		}
		return true
	}
	cfg := &quick.Config{MaxCount: 200, Rand: rand.New(rand.NewSource(36)), Values: func(v []reflect.Value, r *rand.Rand) {
		for i := range v {
			b := make([]byte, r.Intn(1025))
			r.Read(b)
			v[i] = reflect.ValueOf(b)
		}
	}}
	if err := quick.Check(property, cfg); err != nil {
		t.Error(err)
	}
}
