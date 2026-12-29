//go:build !awslc_fips

package awslc_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/provider"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/agile-crypto/citius-server/internal/provider/awslc"
)

// standardCatalog loads the repository's standard algorithm catalogue.
func standardCatalog(t *testing.T) map[string]*types.TemplateInfo {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "proto", "standard_algorithms.json"))
	if err != nil {
		t.Fatalf("read catalog: %v", err)
	}
	catalog := &types.StandardAlgorithmCatalog{}
	if err := protojson.Unmarshal(data, catalog); err != nil {
		t.Fatalf("protojson.Unmarshal catalog: %v", err)
	}
	return catalog.GetTemplates()
}

// isRSAFamily reports whether alg is an RSA key's algorithm.
func isRSAFamily(alg *types.AlgorithmDetails) bool {
	switch alg.GetAlgorithm().(type) {
	case *types.AlgorithmDetails_RsaPss, *types.AlgorithmDetails_RsaPkcs1V15, *types.AlgorithmDetails_RsaOaep:
		return true
	default:
		return false
	}
}

// checkNotKEM fails if the catalogue template id offers a KEM scope.
func checkNotKEM(t *testing.T, templates map[string]*types.TemplateInfo, id string) {
	t.Helper()
	tmpl, ok := templates[id]
	if !ok {
		t.Errorf("%s: advertised but not in the standard catalogue", id)
		return
	}
	for _, sc := range tmpl.GetScopedCapabilities() {
		if sc.GetScope().GetKem() == nil {
			continue
		}
		if isRSAFamily(tmpl.GetAlgorithm()) {
			t.Errorf("%s: an RSA KEM template is advertised", id)
		} else {
			t.Errorf("%s: a KEM template is advertised, but aws-lc implements no key encapsulation", id)
		}
	}
}

// TestAwsLcDoesNotAdvertiseRSAKEM checks that aws-lc offers no RSA key
// encapsulation, which AWS-LC does not have: no advertised template is a KEM
// over an RSA key, no advertised template is a KEM at all, and an
// encapsulation request under RSA returns a not-implemented error and no
// output.
func TestAwsLcDoesNotAdvertiseRSAKEM(t *testing.T) {
	ctx := context.Background()
	p, err := awslc.New(ctx)
	if err != nil {
		t.Fatalf("awslc.New: %v", err)
	}
	defer p.Close()

	templates := standardCatalog(t)
	for _, id := range p.SupportedAlgorithms() {
		checkNotKEM(t, templates, id)
	}
	if provider.HasCapability(p, provider.CapabilityKeyEstablish) {
		t.Error("aws-lc reports the key-establishment capability")
	}

	rsaGen, err := p.GenerateKey(ctx, &providerpb.GenerateKeyRequest{Algorithm: rsaPssDetails(2048)})
	if err != nil {
		t.Fatalf("GenerateKey (RSA): %v", err)
	}
	for name, kem := range map[string]*types.AlgorithmDetails{
		"rsa-oaep": {Algorithm: &types.AlgorithmDetails_RsaOaep{RsaOaep: &types.RsaOaepParams{
			KeySizeBits: 2048, Hash: types.HashAlgorithm_HASH_ALGORITHM_SHA256,
		}}},
		"rsa-pss": rsaPssDetails(2048),
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := p.EncapsulateKey(ctx, &providerpb.EncapsulateKeyRequest{
				RecipientPublicKey: rsaGen.GetPublicKeyBytes(),
				KemAlgorithm:       kem,
			})
			if !errors.IsNotImplemented(err) {
				t.Errorf("EncapsulateKey under RSA: got error %v, want not-implemented", err)
			}
			if resp != nil {
				t.Errorf("EncapsulateKey under RSA: got response %v, want nil", resp)
			}
		})
	}
}
