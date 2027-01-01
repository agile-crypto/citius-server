//go:build awslc_fips

package awslc

import (
	"context"
	"fmt"
	"sort"

	"github.com/agile-crypto/awslc-go/awslc"
	"google.golang.org/protobuf/proto"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/provider"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"
)

// fipsProviderType is both the registry name and the provider type of the
// aws-lc-fips provider. It is its own provider type, with one instance, so
// its ProviderInfo's default implementation is that instance's, FIPS 140
// status included.
const fipsProviderType = "aws-lc-fips"

// gcmRandomNonceBytes is the nonce the module generates for AES-GCM
// (EVP_aead_aes_*_gcm_randnonce) and appends after the tag.
const gcmRandomNonceBytes = 12

// gcmTagBytes is the AES-GCM tag of every template aws-lc-fips serves.
const gcmTagBytes = 16

// FIPSProvider is the aws-lc-fips provider: the aws-lc provider of this
// package over the AWS-LC FIPS 4.0.0 module (build tag awslc_fips), with
// every operation run under a RequireApproved awslc Context. Under that
// context the binding refuses a service call the module's indicator does not
// approve, and lets key parse, marshal and export through, so GenerateKey and
// Sign work for every template it advertises.
//
// It differs from Provider where the module does: it advertises only what the
// strict context supports; it signs and verifies a caller-supplied digest
// only for Ed25519ph; AES-GCM encryption uses the module-generated nonce, for
// AES-128 and AES-256 with a 96-bit IV only; symmetric keys come from the
// module's DRBG; and it reports the module's FIPS 140 certificate.
//
// A FIPS binary links the unprefixed module, which cannot share a process with
// ossl-go, so citius-server reaches this provider in its own provider process.
type FIPSProvider struct {
	*Provider
}

// NewFIPS constructs the aws-lc-fips provider over a RequireApproved awslc
// Context. It fails if the module linked at run time is not the one this
// package was built against, or in a build without the FIPS module.
func NewFIPS(ctx context.Context) (*FIPSProvider, error) {
	const op errors.Op = "awslc.NewFIPS"

	if err := awslc.CheckVersion(); err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	libctx, err := awslc.NewContext(awslc.RequireApproved)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return &FIPSProvider{Provider: &Provider{
		name:   fipsProviderType,
		typ:    fipsProviderType,
		libctx: libctx,
		algs:   deriveAlgorithms(libctx, fipsCatalog()),
	}}, nil
}

// fipsCatalog is the catalogue aws-lc-fips filters with its strict context.
// It is catalog with the AES-GCM entries in their module-generated-nonce
// form, the only AES-GCM encryption the module approves; AES-192-GCM has no
// such form, so its entry is dropped. Like catalog, it has no RSA or ECDSA
// digest-signing template.
func fipsCatalog() map[string]awslc.Capability {
	out := make(map[string]awslc.Capability, len(catalog))
	for id, c := range catalog {
		out[id] = c
	}
	delete(out, "aes-192-gcm-128-96")
	out["aes-128-gcm-128-96"] = awslc.AEADCapability{Cipher: awslc.AES128GCM, RandomNonce: true}
	out["aes-256-gcm-128-96"] = awslc.AEADCapability{Cipher: awslc.AES256GCM, RandomNonce: true}
	return out
}

// VerifyCapabilities proves every advertised template by running it under
// the strict context, where each service call must be approved.
func (p *FIPSProvider) VerifyCapabilities(ctx context.Context) error {
	const op errors.Op = "awslc.(FIPSProvider).VerifyCapabilities"
	caps := fipsCatalog()
	ids := p.SupportedAlgorithms()
	sort.Strings(ids)
	for _, id := range ids {
		if err := p.libctx.VerifyCapability(caps[id]); err != nil {
			return errors.Wrap(ctx, op, err, errors.WithMessage("algorithm %q", id))
		}
	}
	return nil
}

// fips140Certification is the module's CMVP validation: certificate 5596,
// AWS-LC 4 Cryptographic Module (static), overall security level 1.
func fips140Certification() *types.Fips140Certification {
	return &types.Fips140Certification{
		Certified:         true,
		Level:             types.Fips140Level_FIPS_140_LEVEL_1,
		CertificateNumber: "5596",
		ModuleName:        "AWS-LC 4 Cryptographic Module (static)",
	}
}

// ImplementationProperties reports the module's properties: C, not
// memory-safe, with CPU dispatch to hardware AES and SHA instructions, and
// its FIPS 140 certificate.
func (p *FIPSProvider) ImplementationProperties() *types.ImplementationProperties {
	return &types.ImplementationProperties{
		ImplementationLanguage: "c",
		MemorySafeLanguage:     proto.Bool(false),
		HardwareAccelerated:    proto.Bool(true),
		Fips_140:               fips140Certification(),
	}
}

// ProviderInfo describes aws-lc-fips. It has one instance, so the
// provider-wide default implementation is that instance's. It reports
// PROVIDER_TYPE_SOFTWARE: a software module on the server's host that keeps
// no keys of its own, though the server reaches it in a provider process.
func (p *FIPSProvider) ProviderInfo() *providerpb.ProviderInfo {
	return &providerpb.ProviderInfo{
		Name:    "AWS-LC 4 Cryptographic Module (static)",
		Version: awslc.Version(),
		Type:    p.Type(),
		Description: "The AWS-LC FIPS 4.0.0 module (FIPS 140-3 certificate #5596), static, through awslc-go " +
			"under a RequireApproved context. citius-server reaches it in its own provider process.",
		ProviderType:          types.ProviderType_PROVIDER_TYPE_SOFTWARE,
		DefaultImplementation: p.ImplementationProperties(),
	}
}

// refuseDigestSigning returns the not-implemented error SignDigest and
// VerifyDigest give an RSA or EC key: the module approves an RSA or EC
// signature only when it hashes the message itself, so a caller-supplied
// digest is never signed or verified. It reports whether alg is such a key.
func refuseDigestSigning(ctx context.Context, op errors.Op, alg *types.AlgorithmDetails) (bool, error) {
	switch alg.GetAlgorithm().(type) {
	case *types.AlgorithmDetails_Ecdsa, *types.AlgorithmDetails_RsaPss, *types.AlgorithmDetails_RsaPkcs1V15:
		return true, errors.New(ctx, op, errors.CodeNotImplemented,
			fmt.Sprintf("%s does not sign or verify a caller-supplied digest for %T: the FIPS module approves only Ed25519ph", fipsProviderType, alg.GetAlgorithm()))
	default:
		return false, nil
	}
}

// SignDigest signs a pre-computed digest for an Ed25519ph key under the
// strict context, with Provider's checks (a SHA-512 digest). RSA and EC keys
// get a not-implemented error before any awslc call.
func (p *FIPSProvider) SignDigest(ctx context.Context, req *providerpb.SignDigestRequest) (*providerpb.SignDigestResponse, error) {
	const op errors.Op = "awslc.(FIPSProvider).SignDigest"
	if refused, err := refuseDigestSigning(ctx, op, req.GetAlgorithm()); refused {
		return nil, err
	}
	return p.Provider.SignDigest(ctx, req)
}

// VerifyDigest is SignDigest's verify side: Ed25519ph only.
func (p *FIPSProvider) VerifyDigest(ctx context.Context, req *providerpb.VerifyDigestRequest) (*providerpb.VerifyDigestResponse, error) {
	const op errors.Op = "awslc.(FIPSProvider).VerifyDigest"
	if refused, err := refuseDigestSigning(ctx, op, req.GetAlgorithm()); refused {
		return nil, err
	}
	return p.Provider.VerifyDigest(ctx, req)
}

// fipsGCMCipher returns the AES-GCM cipher aws-lc-fips serves for params, or
// a not-implemented error: AES-128 and AES-256 with a 96-bit IV and a
// 128-bit tag only, the forms with a module-generated nonce.
func fipsGCMCipher(ctx context.Context, op errors.Op, params *types.AesGcmParams) (awslc.CipherName, error) {
	var name awslc.CipherName
	switch params.GetKeySizeBits() {
	case 128:
		name = awslc.AES128GCM
	case 256:
		name = awslc.AES256GCM
	default:
		return 0, errors.New(ctx, op, errors.CodeNotImplemented,
			fmt.Sprintf("%s: AES-GCM with a %d-bit key is not served: the FIPS module approves AES-GCM encryption for AES-128 and AES-256 only", fipsProviderType, params.GetKeySizeBits()))
	}
	if params.GetIvSizeBits() != 8*gcmRandomNonceBytes || params.GetTagSizeBits() != 8*gcmTagBytes {
		return 0, errors.New(ctx, op, errors.CodeNotImplemented,
			fmt.Sprintf("%s: AES-GCM with a %d-bit IV and a %d-bit tag is not served: the module's nonce is 96 bits and its tag 128", fipsProviderType, params.GetIvSizeBits(), params.GetTagSizeBits()))
	}
	return name, nil
}

// refuseChaCha20 is the not-implemented error for ChaCha20-Poly1305, which
// the module does not approve.
func refuseChaCha20(ctx context.Context, op errors.Op) error {
	return errors.New(ctx, op, errors.CodeNotImplemented,
		fmt.Sprintf("%s: ChaCha20-Poly1305 is not approved by the FIPS module", fipsProviderType))
}

// GenerateKey generates symmetric keys from the module's DRBG and refuses
// ChaCha20-Poly1305; asymmetric keys are Provider's, under the strict context.
func (p *FIPSProvider) GenerateKey(ctx context.Context, req *providerpb.GenerateKeyRequest) (*providerpb.GenerateKeyResponse, error) {
	const op errors.Op = "awslc.(FIPSProvider).GenerateKey"

	var keySizeBits uint32
	switch alg := req.GetAlgorithm().GetAlgorithm().(type) {
	case *types.AlgorithmDetails_Chacha20Poly1305:
		return nil, refuseChaCha20(ctx, op)
	case *types.AlgorithmDetails_AesGcm:
		if _, err := fipsGCMCipher(ctx, op, alg.AesGcm); err != nil {
			return nil, err
		}
		keySizeBits = alg.AesGcm.GetKeySizeBits()
	case *types.AlgorithmDetails_AesCbc:
		keySizeBits = alg.AesCbc.GetKeySizeBits()
	case *types.AlgorithmDetails_AesCtr:
		keySizeBits = alg.AesCtr.GetKeySizeBits()
	default:
		return p.Provider.GenerateKey(ctx, req)
	}

	if err := validateRequest(ctx, op, req); err != nil {
		return nil, err
	}
	if err := checkAESKeySize(ctx, op, keySizeBits); err != nil {
		return nil, err
	}
	key, err := p.moduleRandom(int(keySizeBits / 8))
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return generatedKey(ctx, op, req.GetAlgorithm(), nil, key, providerpb.PublicKeyEncoding_PUBLIC_KEY_ENCODING_UNSPECIFIED)
}

// moduleRandom returns n bytes from the module's approved DRBG, drawn into a
// SecureBuffer under the strict context and copied out, because the key
// material is returned to the caller.
func (p *FIPSProvider) moduleRandom(n int) ([]byte, error) {
	sb, err := awslc.NewSecureBuffer(n)
	if err != nil {
		return nil, err
	}
	defer sb.Close()
	if err := p.libctx.GenerateKeyInto(sb); err != nil {
		return nil, err
	}
	return append([]byte(nil), sb.Bytes()...), nil
}

// Encrypt serves AES-GCM through the module-generated nonce: the response
// carries the ciphertext and tag, and the nonce in its AeadOutput.
// ChaCha20-Poly1305, AES-192-GCM and any IV other than 96 bits are refused as
// not implemented before any awslc call. AES-CBC and AES-CTR are Provider's,
// under the strict context.
func (p *FIPSProvider) Encrypt(ctx context.Context, req *providerpb.EncryptRequest) (*providerpb.EncryptResponse, error) {
	const op errors.Op = "awslc.(FIPSProvider).Encrypt"

	switch alg := req.GetAlgorithm().GetAlgorithm().(type) {
	case *types.AlgorithmDetails_Chacha20Poly1305:
		return nil, refuseChaCha20(ctx, op)
	case *types.AlgorithmDetails_AesGcm:
		name, err := fipsGCMCipher(ctx, op, alg.AesGcm)
		if err != nil {
			return nil, err
		}
		if verr := validateRequest(ctx, op, req); verr != nil {
			return nil, verr
		}
		aead, err := p.libctx.NewAEADRandomNonce(name, req.GetKeyMaterial())
		if err != nil {
			return nil, errors.Wrap(ctx, op, err)
		}
		defer aead.Close()
		sealed, err := aead.SealRandom(nil, req.GetPlaintext(), req.GetAeadParams().GetAad())
		if err != nil {
			return nil, errors.Wrap(ctx, op, err)
		}
		if len(sealed) != len(req.GetPlaintext())+gcmTagBytes+gcmRandomNonceBytes {
			return nil, errors.New(ctx, op, errors.CodeInternal, "AES-GCM output has an unexpected length")
		}
		split := len(sealed) - gcmRandomNonceBytes
		nonce := append([]byte(nil), sealed[split:]...)
		return &providerpb.EncryptResponse{
			Ciphertext: sealed[:split:split],
			Output:     provider.AeadOutput(nonce, gcmTagBytes, "raw"),
		}, nil
	default:
		return p.Provider.Encrypt(ctx, req)
	}
}

// Decrypt opens AES-GCM with the nonce of the request's AeadOutput, through
// the module's random-nonce AEAD (which reads the nonce after the tag), so it
// decrypts what any provider encrypted with a 96-bit IV. ChaCha20-Poly1305
// and the AES-GCM forms Encrypt refuses are refused here too.
func (p *FIPSProvider) Decrypt(ctx context.Context, req *providerpb.DecryptRequest) (*providerpb.DecryptResponse, error) {
	const op errors.Op = "awslc.(FIPSProvider).Decrypt"

	switch alg := req.GetAlgorithm().GetAlgorithm().(type) {
	case *types.AlgorithmDetails_Chacha20Poly1305:
		return nil, refuseChaCha20(ctx, op)
	case *types.AlgorithmDetails_AesGcm:
		name, err := fipsGCMCipher(ctx, op, alg.AesGcm)
		if err != nil {
			return nil, err
		}
		if verr := validateRequest(ctx, op, req); verr != nil {
			return nil, verr
		}
		nonce := req.GetOutput().GetAeadOutput().GetNonce()
		if len(nonce) != gcmRandomNonceBytes {
			return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
				"nonce is %d bytes, want %d bytes", len(nonce), gcmRandomNonceBytes)
		}
		aead, err := p.libctx.NewAEADRandomNonce(name, req.GetKeyMaterial())
		if err != nil {
			return nil, errors.Wrap(ctx, op, err)
		}
		defer aead.Close()
		in := make([]byte, 0, len(req.GetCiphertext())+len(nonce))
		in = append(append(in, req.GetCiphertext()...), nonce...)
		plaintext, err := aead.Open(nil, nil, in, req.GetAeadParams().GetAad())
		if err != nil {
			return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "AES-GCM authentication failed")
		}
		return &providerpb.DecryptResponse{Plaintext: plaintext, Output: provider.NoOutputUnencoded()}, nil
	default:
		return p.Provider.Decrypt(ctx, req)
	}
}

var (
	_ provider.Backend                     = (*FIPSProvider)(nil)
	_ provider.Signer                      = (*FIPSProvider)(nil)
	_ provider.Cipher                      = (*FIPSProvider)(nil)
	_ provider.AlgorithmCapabilityProvider = (*FIPSProvider)(nil)
	_ provider.ImplementationDescriber     = (*FIPSProvider)(nil)
	_ provider.Describer                   = (*FIPSProvider)(nil)
)
