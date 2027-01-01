package awslc

import (
	"context"

	"github.com/agile-crypto/awslc-go/awslc"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"
)

// generateRSAKey generates an RSA key pair through libctx, returning
// PKCS#8-encoded private bytes and SPKI-encoded public bytes — the same
// encodings software.generateRSAKey emits, so material either provider
// generates parses under the other's parser (proven in
// rsa_test.go's cross-provider interop test).
//
// algorithm comes from the caller via keyAlgorithmFor, which resolves both
// RsaPss and RsaPkcs1V15 templates to plain "RSA" — see its doc comment for
// why the scheme-locked "RSA-PSS" key type is deliberately not used despite
// being available. This function only does what is genuinely shared
// between the two templates: applying the bit size and marshaling the
// result.
func generateRSAKey(ctx context.Context, libctx *awslc.Context, algorithm awslc.KeyAlgorithm, bits uint32) (pubDER, privDER []byte, _ error) {
	const op errors.Op = "awslc.generateRSAKey"

	key, err := libctx.GenerateKey(algorithm, awslc.WithRSABits(int(bits)))
	if err != nil {
		return nil, nil, errors.Wrap(ctx, op, err)
	}
	defer key.Close()

	pubDER, err = key.MarshalSPKI()
	if err != nil {
		return nil, nil, errors.Wrap(ctx, op, err)
	}
	privDER, err = key.MarshalPKCS8()
	if err != nil {
		return nil, nil, errors.Wrap(ctx, op, err)
	}
	return pubDER, privDER, nil
}

// generateRSAKeyForTemplate resolves the awslc-go key algorithm for details
// (via keyAlgorithmFor) and generates the key in one call
func generateRSAKeyForTemplate(ctx context.Context, libctx *awslc.Context, details *types.AlgorithmDetails, bits uint32) (pubDER, privDER []byte, _ error) {
	const op errors.Op = "awslc.generateRSAKeyForTemplate"

	algorithm, _, err := keyAlgorithmFor(ctx, op, details)
	if err != nil {
		return nil, nil, err
	}
	return generateRSAKey(ctx, libctx, algorithm, bits)
}

// checkRSAKeySize cross-checks a parsed key's actual modulus size against
// the size AlgorithmDetails declares — the RSA analogue of ecdsa.go's
// checkCurveMatches, catching a stored key that has drifted from its
// declaration. It checks the key's family first, as checkCurveMatches does:
// a PKCS#8 key of another family can report a size an RSA request may
// declare (awslc-go reports an ML-DSA-44 key as 10496 bits).
func checkRSAKeySize(ctx context.Context, op errors.Op, key *awslc.Key, declaredBits uint32) error {
	if err := checkKeyType(ctx, op, key, awslc.RSA); err != nil {
		return err
	}
	_, actual, err := keyInfo(ctx, op, key)
	if err != nil {
		return err
	}
	if actual != int(declaredBits) {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"key size %d bits does not match declared algorithm key size %d bits", actual, declaredBits)
	}
	return nil
}

// checkRSAPSSMGF validates the declared mask generation function and MGF
// hash — mirrors software's checkRSAPSSMGF's restriction even though
// awslc-go's SignOptions.MGF1Hash could, in principle, support an
// independent MGF hash: keeping the same restriction here means a given
// template behaves identically regardless of which provider serves it,
// rather than this provider silently accepting more than software (and
// therefore more than has ever been tested) does.
func checkRSAPSSMGF(ctx context.Context, op errors.Op, mgf types.MaskGenerationFunction, hash, mgfHash types.HashAlgorithm) error {
	if mgf != types.MaskGenerationFunction_MGF_UNSPECIFIED && mgf != types.MaskGenerationFunction_MGF_MGF1 {
		return errors.New(ctx, op, errors.CodeNotImplemented, "unsupported RSA-PSS mask generation function: %s", mgf)
	}
	if mgfHash != types.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED && mgfHash != hash {
		return errors.New(ctx, op, errors.CodeNotImplemented,
			"RSA-PSS with mgf_hash (%s) different from hash (%s) is not supported", mgfHash, hash)
	}
	return nil
}

// rsaPSSSaltLength maps RsaPssParams.salt_length_mode/salt_length_bytes to
// awslc.PSSSaltLength.
func rsaPSSSaltLength(ctx context.Context, op errors.Op, mode types.RsaPssParams_SaltLengthMode, explicitBytes uint32) (awslc.PSSSaltLength, error) {
	switch mode {
	case types.RsaPssParams_SALT_LENGTH_MODE_HASH_LENGTH:
		return awslc.PSSSaltLengthHash, nil
	case types.RsaPssParams_SALT_LENGTH_MODE_MAX:
		return awslc.PSSSaltLengthMax, nil
	case types.RsaPssParams_SALT_LENGTH_MODE_EXPLICIT:
		if explicitBytes == 0 {
			return 0, errors.New(ctx, op, errors.CodeInvalidArgument, "SALT_LENGTH_MODE_EXPLICIT requires salt_length_bytes > 0")
		}
		return awslc.PSSSaltLength(explicitBytes), nil
	default:
		return 0, errors.New(ctx, op, errors.CodeNotImplemented, "unsupported RSA-PSS salt length mode: %s", mode)
	}
}

// rsaHashName resolves the typed HashAlgorithm to awslc.DigestName,
// restricted to exactly what RsaPssParams.hash's proto constraint allows,
// with an explicit SHA-256 default rather than relying on awslc-go's own
// RSA default digest (unverified here to be SHA-256), matching the proto's
// documented default ("Hash algorithm. Default: SHA-256") exactly.
func rsaHashName(ctx context.Context, op errors.Op, hash types.HashAlgorithm) (awslc.DigestName, error) {
	switch hash {
	case types.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, types.HashAlgorithm_HASH_ALGORITHM_SHA256:
		return awslc.SHA256, nil
	case types.HashAlgorithm_HASH_ALGORITHM_SHA384:
		return awslc.SHA384, nil
	case types.HashAlgorithm_HASH_ALGORITHM_SHA512:
		return awslc.SHA512, nil
	default:
		return 0, errors.New(ctx, op, errors.CodeNotImplemented, "unsupported RSA hash algorithm: %s", hash)
	}
}

// signRSAPSS signs payload with the RSA-PSS private key in privDER. Key.Sign
// hashes payload internally under digest — unlike software, there is no
// separate pre-hashing step here.
func signRSAPSS(ctx context.Context, libctx *awslc.Context, alg *types.AlgorithmDetails, privDER, payload []byte, keyEncoding providerpb.PrivateKeyEncoding, params *types.RsaPssParams) ([]byte, error) {
	const op errors.Op = "awslc.signRSAPSS"

	key, err := parsePrivateKey(ctx, op, libctx, alg, privDER, keyEncoding)
	if err != nil {
		return nil, err
	}
	defer key.Close()

	if err = checkRSAKeySize(ctx, op, key, params.GetKeySizeBits()); err != nil {
		return nil, err
	}
	if err = checkRSAPSSMGF(ctx, op, params.GetMgf(), params.GetHash(), params.GetMgfHash()); err != nil {
		return nil, err
	}
	digest, err := rsaHashName(ctx, op, params.GetHash())
	if err != nil {
		return nil, err
	}
	saltLen, err := rsaPSSSaltLength(ctx, op, params.GetSaltLengthMode(), params.GetSaltLengthBytes())
	if err != nil {
		return nil, err
	}

	sig, err := key.Sign(payload, &awslc.SignOptions{Digest: digest, Padding: awslc.RSAPSS, PSSSaltLen: saltLen})
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return sig, nil
}

// signRSAPKCS1v15 signs payload with the RSA private key in privDER using
// PKCS#1 v1.5 padding. Padding must be set explicitly — awslc-go defaults to
// PSS deliberately (see SignOptions.Padding's doc comment), so leaving it
// unset here would silently sign under the wrong scheme.
func signRSAPKCS1v15(ctx context.Context, libctx *awslc.Context, alg *types.AlgorithmDetails, privDER, payload []byte, keyEncoding providerpb.PrivateKeyEncoding, params *types.RsaPkcs1V15Params) ([]byte, error) {
	const op errors.Op = "awslc.signRSAPKCS1v15"

	key, err := parsePrivateKey(ctx, op, libctx, alg, privDER, keyEncoding)
	if err != nil {
		return nil, err
	}
	defer key.Close()

	if err = checkRSAKeySize(ctx, op, key, params.GetKeySizeBits()); err != nil {
		return nil, err
	}
	digest, err := rsaHashName(ctx, op, params.GetHash())
	if err != nil {
		return nil, err
	}

	sig, err := key.Sign(payload, &awslc.SignOptions{Digest: digest, Padding: awslc.RSAPKCS1v15})
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return sig, nil
}

// signRSAPSSDigest signs a pre-computed digest directly, without hashing.
// Used by SignDigest, where the caller has already hashed the message.
//
// Unlike signRSAPSS, the hash algorithm comes from hashAlg (the request's
// declared digest origin, SignDigestRequest.hash_algorithm) rather than
// params.GetHash(): the prehashed catalog templates (rsa-pss-*-prehashed)
// leave RsaPssParams.hash unset, since a single prehashed template accepts
// digests produced under any hash the caller declares — the digest bytes
// alone cannot say which hash produced them. Mirrors software's
// signRSAPSSDigest exactly.
func signRSAPSSDigest(ctx context.Context, libctx *awslc.Context, alg *types.AlgorithmDetails, privDER, digest []byte, keyEncoding providerpb.PrivateKeyEncoding, hashAlg types.HashAlgorithm, params *types.RsaPssParams) ([]byte, error) {
	const op errors.Op = "awslc.signRSAPSSDigest"

	key, err := parsePrivateKey(ctx, op, libctx, alg, privDER, keyEncoding)
	if err != nil {
		return nil, err
	}
	defer key.Close()

	if err = checkRSAKeySize(ctx, op, key, params.GetKeySizeBits()); err != nil {
		return nil, err
	}
	if err = checkRSAPSSMGF(ctx, op, params.GetMgf(), hashAlg, params.GetMgfHash()); err != nil {
		return nil, err
	}
	digestName, err := rsaHashName(ctx, op, hashAlg)
	if err != nil {
		return nil, err
	}
	saltLen, err := rsaPSSSaltLength(ctx, op, params.GetSaltLengthMode(), params.GetSaltLengthBytes())
	if err != nil {
		return nil, err
	}

	sig, err := key.SignDigest(digest, &awslc.SignOptions{Digest: digestName, Padding: awslc.RSAPSS, PSSSaltLen: saltLen})
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return sig, nil
}

// signRSAPKCS1v15Digest signs a pre-computed digest directly, without
// hashing. See signRSAPSSDigest for why hashAlg, not params.GetHash(),
// selects the hash algorithm for prehashed operations.
func signRSAPKCS1v15Digest(ctx context.Context, libctx *awslc.Context, alg *types.AlgorithmDetails, privDER, digest []byte, keyEncoding providerpb.PrivateKeyEncoding, hashAlg types.HashAlgorithm, params *types.RsaPkcs1V15Params) ([]byte, error) {
	const op errors.Op = "awslc.signRSAPKCS1v15Digest"

	key, err := parsePrivateKey(ctx, op, libctx, alg, privDER, keyEncoding)
	if err != nil {
		return nil, err
	}
	defer key.Close()

	if err = checkRSAKeySize(ctx, op, key, params.GetKeySizeBits()); err != nil {
		return nil, err
	}
	digestName, err := rsaHashName(ctx, op, hashAlg)
	if err != nil {
		return nil, err
	}

	sig, err := key.SignDigest(digest, &awslc.SignOptions{Digest: digestName, Padding: awslc.RSAPKCS1v15})
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return sig, nil
}

// verifyRSAPSS verifies signature over payload with the RSA-PSS public key
// in pubDER.
func verifyRSAPSS(ctx context.Context, libctx *awslc.Context, alg *types.AlgorithmDetails, pubDER, payload, signature []byte, keyEncoding providerpb.PublicKeyEncoding, params *types.RsaPssParams) (bool, error) {
	const op errors.Op = "awslc.verifyRSAPSS"

	key, err := parsePublicKey(ctx, op, libctx, alg, pubDER, keyEncoding)
	if err != nil {
		return false, err
	}
	defer key.Close()

	if err = checkRSAKeySize(ctx, op, key, params.GetKeySizeBits()); err != nil {
		return false, err
	}
	if err = checkRSAPSSMGF(ctx, op, params.GetMgf(), params.GetHash(), params.GetMgfHash()); err != nil {
		return false, err
	}
	digest, err := rsaHashName(ctx, op, params.GetHash())
	if err != nil {
		return false, err
	}
	saltLen, err := rsaPSSSaltLength(ctx, op, params.GetSaltLengthMode(), params.GetSaltLengthBytes())
	if err != nil {
		return false, err
	}

	return verifyOutcome(ctx, op, key.Verify(payload, signature, &awslc.SignOptions{Digest: digest, Padding: awslc.RSAPSS, PSSSaltLen: saltLen}))
}

// verifyRSAPKCS1v15 verifies signature over payload with the RSA public key
// in pubDER using PKCS#1 v1.5 padding. Padding must be set explicitly for
// the same reason it must on the sign side — see signRSAPKCS1v15.
func verifyRSAPKCS1v15(ctx context.Context, libctx *awslc.Context, alg *types.AlgorithmDetails, pubDER, payload, signature []byte, keyEncoding providerpb.PublicKeyEncoding, params *types.RsaPkcs1V15Params) (bool, error) {
	const op errors.Op = "awslc.verifyRSAPKCS1v15"

	key, err := parsePublicKey(ctx, op, libctx, alg, pubDER, keyEncoding)
	if err != nil {
		return false, err
	}
	defer key.Close()

	if err = checkRSAKeySize(ctx, op, key, params.GetKeySizeBits()); err != nil {
		return false, err
	}
	digest, err := rsaHashName(ctx, op, params.GetHash())
	if err != nil {
		return false, err
	}

	return verifyOutcome(ctx, op, key.Verify(payload, signature, &awslc.SignOptions{Digest: digest, Padding: awslc.RSAPKCS1v15}))
}

// verifyRSAPSSDigest verifies a signature over a pre-computed digest
// directly, without hashing. See signRSAPSSDigest for why hashAlg, not
// params.GetHash(), selects the hash algorithm for prehashed operations.
func verifyRSAPSSDigest(ctx context.Context, libctx *awslc.Context, alg *types.AlgorithmDetails, pubDER, digest, signature []byte, keyEncoding providerpb.PublicKeyEncoding, hashAlg types.HashAlgorithm, params *types.RsaPssParams) (bool, error) {
	const op errors.Op = "awslc.verifyRSAPSSDigest"

	key, err := parsePublicKey(ctx, op, libctx, alg, pubDER, keyEncoding)
	if err != nil {
		return false, err
	}
	defer key.Close()

	if err = checkRSAKeySize(ctx, op, key, params.GetKeySizeBits()); err != nil {
		return false, err
	}
	if err = checkRSAPSSMGF(ctx, op, params.GetMgf(), hashAlg, params.GetMgfHash()); err != nil {
		return false, err
	}
	digestName, err := rsaHashName(ctx, op, hashAlg)
	if err != nil {
		return false, err
	}
	saltLen, err := rsaPSSSaltLength(ctx, op, params.GetSaltLengthMode(), params.GetSaltLengthBytes())
	if err != nil {
		return false, err
	}

	return verifyOutcome(ctx, op, key.VerifyDigest(digest, signature, &awslc.SignOptions{Digest: digestName, Padding: awslc.RSAPSS, PSSSaltLen: saltLen}))
}

// verifyRSAPKCS1v15Digest verifies a signature over a pre-computed digest
// directly, without hashing. See signRSAPSSDigest for why hashAlg, not
// params.GetHash(), selects the hash algorithm for prehashed operations.
func verifyRSAPKCS1v15Digest(ctx context.Context, libctx *awslc.Context, alg *types.AlgorithmDetails, pubDER, digest, signature []byte, keyEncoding providerpb.PublicKeyEncoding, hashAlg types.HashAlgorithm, params *types.RsaPkcs1V15Params) (bool, error) {
	const op errors.Op = "awslc.verifyRSAPKCS1v15Digest"

	key, err := parsePublicKey(ctx, op, libctx, alg, pubDER, keyEncoding)
	if err != nil {
		return false, err
	}
	defer key.Close()

	if err = checkRSAKeySize(ctx, op, key, params.GetKeySizeBits()); err != nil {
		return false, err
	}
	digestName, err := rsaHashName(ctx, op, hashAlg)
	if err != nil {
		return false, err
	}

	return verifyOutcome(ctx, op, key.VerifyDigest(digest, signature, &awslc.SignOptions{Digest: digestName, Padding: awslc.RSAPKCS1v15}))
}
