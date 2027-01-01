package awslc

import (
	"context"
	"fmt"

	"github.com/agile-crypto/awslc-go/awslc"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
)

// keyAlgorithmFor maps an asymmetric AlgorithmDetails arm to the
// awslc.KeyAlgorithm (and, for EC, the awslc.Curve) that awslc.Context.GenerateKey
// needs.
//
// RsaPss and RsaPkcs1V15 both resolve to plain "RSA", not the scheme-locked
// "RSA-PSS" key type awslc-go also offers. "RSA-PSS" is more precise in
// isolation — that type structurally cannot produce a PKCS#1 v1.5 signature
// at all — but it costs real interop: a library marshals it under
// the rsassaPss OID (1.2.840.113549.1.1.10) in PKCS#8/SPKI, and Go's
// stdlib crypto/x509 does not implement parsing that OID at all, so
// software (which always emits plain "RSA" under rsaEncryption,
// 1.2.840.113549.1.1.1) could never read such a PSS key
// material — verified directly: x509.ParsePKCS8PrivateKey fails outright
// on it. Plain "RSA" is what software already generates for both schemes,
// with the scheme chosen only at Sign() time (SignOptions.Padding), so
// that is what this function uses too, for both arms.
//
// Symmetric arms (AES*, ChaCha20-Poly1305) have no awslc.Key at all — their
// key material is raw bytes generated without this function — so they are
// an unsupported-arm error here, not a silent zero value.
func keyAlgorithmFor(ctx context.Context, op errors.Op, alg *types.AlgorithmDetails) (awslc.KeyAlgorithm, awslc.Curve, error) {
	switch a := alg.GetAlgorithm().(type) {
	case *types.AlgorithmDetails_Ecdsa:
		curve, err := curveFor(ctx, op, a.Ecdsa.GetCurve())
		if err != nil {
			return 0, 0, err
		}
		return awslc.EC, curve, nil
	case *types.AlgorithmDetails_RsaPss, *types.AlgorithmDetails_RsaPkcs1V15:
		return awslc.RSA, 0, nil
	case *types.AlgorithmDetails_Ed25519:
		return awslc.Ed25519, 0, nil
	case *types.AlgorithmDetails_MlDsa:
		return mlDSAKeyAlgorithmFor(ctx, op, a.MlDsa.GetParameterSet())
	default:
		return 0, 0, errors.New(ctx, op, errors.CodeNotImplemented,
			fmt.Sprintf("unsupported algorithm for asymmetric key generation: %T", alg.GetAlgorithm()))
	}
}

// curveFor maps the typed EllipticCurve enum to awslc-go's Curve name.
//
// Only the NIST prime curves are implemented, matching the software
// provider's curveForAlgorithm scope. secp256k1, Curve25519/448 (used by
// Ed25519/X25519, not EcdsaParams), the Brainpool curves, and the binary
// K/B curves are valid per EcdsaParams.curve's proto constraint but are not
// supported here.
func curveFor(ctx context.Context, op errors.Op, curve types.EllipticCurve) (awslc.Curve, error) {
	switch curve {
	case types.EllipticCurve_ELLIPTIC_CURVE_P256:
		return awslc.P256, nil
	case types.EllipticCurve_ELLIPTIC_CURVE_P384:
		return awslc.P384, nil
	case types.EllipticCurve_ELLIPTIC_CURVE_P521:
		return awslc.P521, nil
	default:
		return 0, errors.New(ctx, op, errors.CodeNotImplemented,
			fmt.Sprintf("unsupported ECDSA curve: %s", curve))
	}
}

// mlDSAKeyAlgorithmFor maps the typed MlDsaParameterSet enum to awslc-go's
// per-parameter-set KeyAlgorithm name. awslc-go has no single "ML-DSA" key
// type plus a size option — the parameter set is baked into the name.
func mlDSAKeyAlgorithmFor(ctx context.Context, op errors.Op, ps types.MlDsaParameterSet) (awslc.KeyAlgorithm, awslc.Curve, error) {
	switch ps {
	case types.MlDsaParameterSet_ML_DSA_44:
		return awslc.MLDSA44, 0, nil
	case types.MlDsaParameterSet_ML_DSA_65:
		return awslc.MLDSA65, 0, nil
	case types.MlDsaParameterSet_ML_DSA_87:
		return awslc.MLDSA87, 0, nil
	default:
		return 0, 0, errors.New(ctx, op, errors.CodeNotImplemented,
			fmt.Sprintf("unsupported ML-DSA parameter set: %s", ps))
	}
}

// digestNameFor maps the typed HashAlgorithm enum to awslc-go's DigestName.
//
// UNSPECIFIED maps to "" deliberately, not an error: an empty
// awslc.SignOptions.Digest means "use the key-type default" in awslc-go's own
// API — Ed25519/ML-DSA hash internally and ignore it regardless, while
// ECDSA/RSA fall back to their own default digest. That is the same
// fallback contract HashAlgorithm's own proto doc declares for an unset
// hash, so leaving it empty here is a direct translation, not a guess.
func digestNameFor(ctx context.Context, op errors.Op, hash types.HashAlgorithm) (awslc.DigestName, error) {
	switch hash {
	case types.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED:
		return 0, nil
	case types.HashAlgorithm_HASH_ALGORITHM_SHA256:
		return awslc.SHA256, nil
	case types.HashAlgorithm_HASH_ALGORITHM_SHA384:
		return awslc.SHA384, nil
	case types.HashAlgorithm_HASH_ALGORITHM_SHA512:
		return awslc.SHA512, nil
	default:
		return 0, errors.New(ctx, op, errors.CodeNotImplemented,
			fmt.Sprintf("unsupported hash algorithm: %s", hash))
	}
}

// cipherNameFor maps a symmetric AlgorithmDetails arm to awslc-go's
// CipherName. Asymmetric arms are an unsupported-arm error here — the
// mirror image of keyAlgorithmFor.
func cipherNameFor(ctx context.Context, op errors.Op, alg *types.AlgorithmDetails) (awslc.CipherName, error) {
	switch a := alg.GetAlgorithm().(type) {
	case *types.AlgorithmDetails_AesGcm:
		return aesCipherNameFor(ctx, op, a.AesGcm.GetKeySizeBits(), aesGCMNames)
	case *types.AlgorithmDetails_AesCbc:
		return aesCipherNameFor(ctx, op, a.AesCbc.GetKeySizeBits(), aesCBCNames)
	case *types.AlgorithmDetails_AesCtr:
		return aesCipherNameFor(ctx, op, a.AesCtr.GetKeySizeBits(), aesCTRNames)
	case *types.AlgorithmDetails_Chacha20Poly1305:
		// XChaCha20-Poly1305 (the extended-nonce variant the software
		// provider calls "xchacha20-poly1305") has no awslc-go CipherName —
		// checked directly against the package's full constant list. A
		// request for it is an unsupported arm, not a silent fallback to
		// the IETF variant's different nonce semantics.
		if a.Chacha20Poly1305.GetExtendedNonce() {
			return 0, errors.New(ctx, op, errors.CodeNotImplemented,
				"XChaCha20-Poly1305 (extended nonce) is not supported: awslc-go has no cipher name for it")
		}
		return awslc.ChaCha20Poly1305, nil
	default:
		return 0, errors.New(ctx, op, errors.CodeNotImplemented,
			fmt.Sprintf("unsupported algorithm for cipher selection: %T", alg.GetAlgorithm()))
	}
}

var (
	aesGCMNames = map[uint32]awslc.CipherName{128: awslc.AES128GCM, 192: awslc.AES192GCM, 256: awslc.AES256GCM}
	aesCBCNames = map[uint32]awslc.CipherName{128: awslc.AES128CBC, 192: awslc.AES192CBC, 256: awslc.AES256CBC}
	aesCTRNames = map[uint32]awslc.CipherName{128: awslc.AES128CTR, 192: awslc.AES192CTR, 256: awslc.AES256CTR}
)

// aesCipherNameFor looks up the AES cipher name for keySizeBits in table,
// rejecting any size outside the three FIPS-197 options — the same
// defensive-allowlist convention the software provider applies via
// checkAESKeySize, since buf.validate does not run at this in-process layer.
func aesCipherNameFor(ctx context.Context, op errors.Op, keySizeBits uint32, table map[uint32]awslc.CipherName) (awslc.CipherName, error) {
	name, ok := table[keySizeBits]
	if !ok {
		return 0, errors.New(ctx, op, errors.CodeNotImplemented,
			fmt.Sprintf("unsupported AES key size: %d bits", keySizeBits))
	}
	return name, nil
}
