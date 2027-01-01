//go:build !awslc_fips

package awslc_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	metapb "github.com/agile-crypto/citius-api-go/gen/go/messages"
	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/provider"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"

	"github.com/agile-crypto/citius-server/internal/provider/openssl"
	"github.com/agile-crypto/citius-server/internal/provider/software"
)

// fipsGCMVector is one entry of testdata/fips_gcm_vectors.json, which the
// FIPS test build writes (TestWriteFIPSGCMVectors in fips_vectors_test.go).
type fipsGCMVector struct {
	Template   string `json:"template"`
	KeyBits    uint32 `json:"key_bits"`
	Key        string `json:"key"`
	Plaintext  string `json:"plaintext"`
	AAD        string `json:"aad"`
	Ciphertext string `json:"ciphertext"`
	Nonce      string `json:"nonce"`
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

// TestDecryptsAwsLcFipsGCMVectors: the openssl and software providers decrypt
// every AES-GCM encryption aws-lc-fips wrote to testdata/fips_gcm_vectors.json,
// with the nonce of its AeadOutput. The FIPS module cannot share a process
// with ossl-go, so this is how aws-lc-fips's output is checked against
// OpenSSL here.
func TestDecryptsAwsLcFipsGCMVectors(t *testing.T) {
	ctx := context.Background()
	data, err := os.ReadFile(filepath.Join("testdata", "fips_gcm_vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vectors []fipsGCMVector
	if jerr := json.Unmarshal(data, &vectors); jerr != nil {
		t.Fatalf("parse vectors: %v", jerr)
	}
	seen := map[uint32]bool{}
	for _, v := range vectors {
		seen[v.KeyBits] = true
	}
	if !seen[128] || !seen[256] {
		t.Fatalf("vectors cover key sizes %v, want AES-128-GCM and AES-256-GCM", seen)
	}

	ossl, err := openssl.New(ctx)
	if err != nil {
		t.Fatalf("openssl.New: %v", err)
	}
	defer ossl.Close()
	type cipher interface {
		provider.Backend
		provider.Cipher
	}
	for _, c := range []cipher{ossl, software.New()} {
		t.Run(c.Name(), func(t *testing.T) {
			for i, v := range vectors {
				resp, err := c.Decrypt(ctx, &providerpb.DecryptRequest{
					KeyMaterial: decodeHex(t, v.Key),
					Ciphertext:  decodeHex(t, v.Ciphertext),
					Algorithm: &types.AlgorithmDetails{Algorithm: &types.AlgorithmDetails_AesGcm{
						AesGcm: &types.AesGcmParams{KeySizeBits: v.KeyBits, IvSizeBits: 96, TagSizeBits: 128},
					}},
					Output: &metapb.ProviderOutput{AlgorithmOutput: &metapb.ProviderOutput_AeadOutput{
						AeadOutput: &metapb.AeadOutput{Nonce: decodeHex(t, v.Nonce), TagLengthBytes: 16},
					}},
					ScopeParams: &providerpb.DecryptRequest_AeadParams{AeadParams: &types.AeadEncryptParams{Aad: decodeHex(t, v.AAD)}},
				})
				if err != nil {
					t.Errorf("vector %d (%s): Decrypt: %v", i, v.Template, err)
					continue
				}
				if !bytes.Equal(resp.GetPlaintext(), decodeHex(t, v.Plaintext)) {
					t.Errorf("vector %d (%s): Decrypt = %x, want %s", i, v.Template, resp.GetPlaintext(), v.Plaintext)
				}
			}
		})
	}
}
