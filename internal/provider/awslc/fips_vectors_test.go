//go:build awslc_fips

package awslc_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	metapb "github.com/agile-crypto/citius-api-go/gen/go/messages"
	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"

	"github.com/agile-crypto/citius-server/internal/provider/awslc"
)

// update rewrites testdata/fips_gcm_vectors.json from fresh aws-lc-fips
// output: go test -tags awslc_fips -run TestWriteFIPSGCMVectors -update.
var update = flag.Bool("update", false, "rewrite testdata/fips_gcm_vectors.json from aws-lc-fips")

// fipsGCMVectorsFile is where the FIPS test build writes its AES-GCM output
// for the default build's openssl and software providers to decrypt
// (TestDecryptsAwsLcFipsGCMVectors): the FIPS module and ossl-go cannot
// share a process, so the check crosses processes through this file.
var fipsGCMVectorsFile = filepath.Join("testdata", "fips_gcm_vectors.json")

// gcmVector is one aws-lc-fips AES-GCM encryption, hex-encoded: the key,
// the plaintext and AAD, the ciphertext with its tag, and the nonce of the
// AeadOutput.
type gcmVector struct {
	Template   string `json:"template"`
	KeyBits    uint32 `json:"key_bits"`
	Key        string `json:"key"`
	Plaintext  string `json:"plaintext"`
	AAD        string `json:"aad"`
	Ciphertext string `json:"ciphertext"`
	Nonce      string `json:"nonce"`
}

// gcmVectorInputs are the encryptions the file holds: AES-128-GCM and
// AES-256-GCM, each with and without AAD.
var gcmVectorInputs = []struct {
	template       string
	keyBits        uint32
	plaintext, aad string
}{
	{"aes-128-gcm-128-96", 128, "aws-lc-fips AES-128-GCM vector", "aad-128"},
	{"aes-128-gcm-128-96", 128, "x", ""},
	{"aes-256-gcm-128-96", 256, "aws-lc-fips AES-256-GCM vector", "aad-256"},
	{"aes-256-gcm-128-96", 256, "no additional data", ""},
}

func vectorAlgorithm(keyBits uint32) *types.AlgorithmDetails {
	return &types.AlgorithmDetails{Algorithm: &types.AlgorithmDetails_AesGcm{
		AesGcm: &types.AesGcmParams{KeySizeBits: keyBits, IvSizeBits: 96, TagSizeBits: 128},
	}}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

// freshGCMVectors encrypts gcmVectorInputs under aws-lc-fips with keys it
// generates.
func freshGCMVectors(t *testing.T, p *awslc.FIPSProvider) []gcmVector {
	t.Helper()
	ctx := context.Background()
	var out []gcmVector
	for _, in := range gcmVectorInputs {
		algo := vectorAlgorithm(in.keyBits)
		gen, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: algo})
		if err != nil {
			t.Fatalf("%s: GenerateKey: %v", in.template, err)
		}
		enc, err := p.Encrypt(ctx, &providerpb.EncryptRequest{
			KeyMaterial: gen.GetKeyMaterial(),
			Plaintext:   []byte(in.plaintext),
			Algorithm:   algo,
			ScopeParams: &providerpb.EncryptRequest_AeadParams{AeadParams: &types.AeadEncryptParams{Aad: []byte(in.aad)}},
		})
		if err != nil {
			t.Fatalf("%s: Encrypt: %v", in.template, err)
		}
		out = append(out, gcmVector{
			Template:   in.template,
			KeyBits:    in.keyBits,
			Key:        hex.EncodeToString(gen.GetKeyMaterial()),
			Plaintext:  hex.EncodeToString([]byte(in.plaintext)),
			AAD:        hex.EncodeToString([]byte(in.aad)),
			Ciphertext: hex.EncodeToString(enc.GetCiphertext()),
			Nonce:      hex.EncodeToString(enc.GetOutput().GetAeadOutput().GetNonce()),
		})
	}
	return out
}

func readGCMVectors(t *testing.T) []gcmVector {
	t.Helper()
	data, err := os.ReadFile(fipsGCMVectorsFile)
	if err != nil {
		t.Fatalf("read %s: %v", fipsGCMVectorsFile, err)
	}
	var v []gcmVector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("parse %s: %v", fipsGCMVectorsFile, err)
	}
	if len(v) == 0 {
		t.Fatalf("%s holds no vectors", fipsGCMVectorsFile)
	}
	return v
}

// TestWriteFIPSGCMVectors encrypts the vector inputs under aws-lc-fips. With
// -update it writes them to the vectors file; without, it checks that the
// committed file has the shape fresh output has: the same templates, key,
// plaintext and AAD lengths, a ciphertext of plaintext + 16 bytes and a
// 12-byte nonce.
func TestWriteFIPSGCMVectors(t *testing.T) {
	p, err := awslc.NewFIPS(context.Background())
	if err != nil {
		t.Fatalf("NewFIPS: %v", err)
	}
	defer p.Close()
	fresh := freshGCMVectors(t, p)

	if *update {
		data, err := json.MarshalIndent(fresh, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fipsGCMVectorsFile, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %d vectors to %s", len(fresh), fipsGCMVectorsFile)
	}

	committed := readGCMVectors(t)
	if len(committed) != len(fresh) {
		t.Fatalf("%s holds %d vectors, fresh output %d", fipsGCMVectorsFile, len(committed), len(fresh))
	}
	for i, c := range committed {
		f := fresh[i]
		if c.Template != f.Template || c.KeyBits != f.KeyBits {
			t.Errorf("vector %d: %s/%d, fresh %s/%d", i, c.Template, c.KeyBits, f.Template, f.KeyBits)
		}
		for _, field := range []struct {
			name      string
			got, want string
		}{
			{"key", c.Key, f.Key},
			{"plaintext", c.Plaintext, f.Plaintext},
			{"aad", c.AAD, f.AAD},
			{"ciphertext", c.Ciphertext, f.Ciphertext},
			{"nonce", c.Nonce, f.Nonce},
		} {
			if len(field.got) != len(field.want) {
				t.Errorf("vector %d (%s): %s is %d hex digits, fresh %d", i, c.Template, field.name, len(field.got), len(field.want))
			}
		}
		if n := len(mustHex(t, c.Nonce)); n != 12 {
			t.Errorf("vector %d (%s): nonce is %d bytes, want 12", i, c.Template, n)
		}
		if got, want := len(mustHex(t, c.Ciphertext)), len(mustHex(t, c.Plaintext))+16; got != want {
			t.Errorf("vector %d (%s): ciphertext is %d bytes, want %d", i, c.Template, got, want)
		}
	}
}

// TestFIPSDecryptsCommittedGCMVectors: aws-lc-fips decrypts every committed
// vector to its plaintext, and rejects one whose ciphertext has a flipped bit.
func TestFIPSDecryptsCommittedGCMVectors(t *testing.T) {
	ctx := context.Background()
	p, err := awslc.NewFIPS(ctx)
	if err != nil {
		t.Fatalf("NewFIPS: %v", err)
	}
	defer p.Close()

	for i, v := range readGCMVectors(t) {
		ct := mustHex(t, v.Ciphertext)
		req := func(ct []byte) *providerpb.DecryptRequest {
			return &providerpb.DecryptRequest{
				KeyMaterial: mustHex(t, v.Key),
				Ciphertext:  ct,
				Algorithm:   vectorAlgorithm(v.KeyBits),
				Output: &metapb.ProviderOutput{AlgorithmOutput: &metapb.ProviderOutput_AeadOutput{
					AeadOutput: &metapb.AeadOutput{Nonce: mustHex(t, v.Nonce), TagLengthBytes: 16},
				}},
				ScopeParams: &providerpb.DecryptRequest_AeadParams{AeadParams: &types.AeadEncryptParams{Aad: mustHex(t, v.AAD)}},
			}
		}
		dec, err := p.Decrypt(ctx, req(ct))
		if err != nil {
			t.Errorf("vector %d (%s): Decrypt: %v", i, v.Template, err)
			continue
		}
		if !bytes.Equal(dec.GetPlaintext(), mustHex(t, v.Plaintext)) {
			t.Errorf("vector %d (%s): Decrypt = %x, want %s", i, v.Template, dec.GetPlaintext(), v.Plaintext)
		}
		bad := append([]byte(nil), ct...)
		bad[0] ^= 1
		if _, err := p.Decrypt(ctx, req(bad)); err == nil {
			t.Errorf("vector %d (%s): a flipped ciphertext bit decrypted", i, v.Template)
		}
	}
}
