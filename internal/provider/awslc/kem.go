package awslc

import (
	"context"
	"fmt"

	"github.com/agile-crypto/citius-core/errors"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"
)

// EncapsulateKey refuses every request. AWS-LC has no RSA key encapsulation
// (EVP_PKEY_encapsulate on an RSA key fails, and awslc-go returns
// ErrUnavailable for it), so aws-lc advertises no RSA KEM template and
// answers one with a not-implemented error and no output, where the openssl
// provider's library offers RSASVE. aws-lc implements no other KEM yet.
//
// The method exists so that a KEM request reaching aws-lc fails with that
// code here, rather than this provider silently lacking the method. It does
// not make the provider a provider.KeyEstablisher: that interface also
// needs WrapKey, UnwrapKey, DeriveKey and KeyAgreement, which aws-lc does
// not offer.
func (p *Provider) EncapsulateKey(ctx context.Context, req *providerpb.EncapsulateKeyRequest) (*providerpb.EncapsulateKeyResponse, error) {
	const op errors.Op = "awslc.(Provider).EncapsulateKey"
	return nil, errors.New(ctx, op, errors.CodeNotImplemented,
		fmt.Sprintf("unsupported algorithm for key encapsulation: %T", req.GetKemAlgorithm().GetAlgorithm()))
}

// DecapsulateKey refuses every request, for the reason EncapsulateKey does.
func (p *Provider) DecapsulateKey(ctx context.Context, req *providerpb.DecapsulateKeyRequest) (*providerpb.DecapsulateKeyResponse, error) {
	const op errors.Op = "awslc.(Provider).DecapsulateKey"
	return nil, errors.New(ctx, op, errors.CodeNotImplemented,
		fmt.Sprintf("unsupported algorithm for key decapsulation: %T", req.GetKemAlgorithm().GetAlgorithm()))
}
