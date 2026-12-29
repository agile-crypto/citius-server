package awslc

import (
	"context"
	stderrors "errors"

	"github.com/agile-crypto/awslc-go/awslc"

	types "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/agile-crypto/citius-core/errors"
	providerpb "github.com/agile-crypto/citius-provider-go/gen/provider"
)

// parsePrivateKey parses privDER as an asymmetric private key of alg's
// family through libctx.
//
// A request whose encoding is UNSPECIFIED is read with the encoding this
// provider's own GenerateKey emits for alg (privateKeyEncoding): SEC1 for
// ECDSA, PKCS#8 for RSA, Ed25519 and ML-DSA. The provider proto says a
// consumer falls back to its algorithm-appropriate default rather than
// rejecting UNSPECIFIED; the openssl provider this package was ported from
// rejects it, and this port does not copy that.
//
// A declared encoding the algorithm's keys are never stored in (SEC1 for an
// RSA key, say) is an invalid-argument error. AWS-LC's parsers are strict:
// its PKCS#8 parser rejects SEC1 bytes and its SEC1 parser PKCS#8 bytes, so
// a payload whose label does not match its bytes fails here too.
func parsePrivateKey(ctx context.Context, op errors.Op, libctx *awslc.Context, alg *types.AlgorithmDetails, privDER []byte, encoding providerpb.PrivateKeyEncoding) (*awslc.Key, error) {
	native := privateKeyEncoding(alg)
	if encoding == providerpb.PrivateKeyEncoding_PRIVATE_KEY_ENCODING_UNSPECIFIED {
		encoding = native
	}
	if encoding != native {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
			"private key encoding %s is not the encoding of this algorithm's keys (%s)", encoding, native)
	}
	switch encoding {
	case providerpb.PrivateKeyEncoding_PRIVATE_KEY_ENCODING_SEC1:
		key, err := libctx.ParseSEC1PrivateKey(privDER)
		if err != nil {
			return nil, errors.Wrap(ctx, op, err)
		}
		return key, nil
	case providerpb.PrivateKeyEncoding_PRIVATE_KEY_ENCODING_PKCS8:
		key, err := libctx.ParsePKCS8PrivateKey(privDER)
		if err != nil {
			return nil, errors.Wrap(ctx, op, err)
		}
		return key, nil
	default:
		return nil, errors.New(ctx, op, errors.CodeNotImplemented,
			"unsupported private key encoding: %s", encoding)
	}
}

// publicKeyEncoding returns the encoding of the public key GenerateKey emits
// for alg's algorithm family: SPKI for ECDSA, RSA and Ed25519, RAW for
// ML-DSA, and UNSPECIFIED for a family with no public key.
func publicKeyEncoding(alg *types.AlgorithmDetails) providerpb.PublicKeyEncoding {
	switch alg.GetAlgorithm().(type) {
	case *types.AlgorithmDetails_Ecdsa, *types.AlgorithmDetails_RsaPss, *types.AlgorithmDetails_RsaPkcs1V15,
		*types.AlgorithmDetails_Ed25519:
		return providerpb.PublicKeyEncoding_PUBLIC_KEY_ENCODING_SPKI
	case *types.AlgorithmDetails_MlDsa:
		return providerpb.PublicKeyEncoding_PUBLIC_KEY_ENCODING_RAW
	default:
		return providerpb.PublicKeyEncoding_PUBLIC_KEY_ENCODING_UNSPECIFIED
	}
}

// parsePublicKey parses pubDER as an SPKI public key of alg's family through
// libctx. UNSPECIFIED is read as the encoding GenerateKey emits for alg
// (publicKeyEncoding): SPKI for ECDSA, RSA and Ed25519. Any other declared
// encoding is an invalid-argument error.
//
// ML-DSA's RAW public key is not read here: RAW carries no algorithm
// identifier, so verifyMLDSA parses it with the algorithm
// mlDSAKeyAlgorithmFor resolves.
func parsePublicKey(ctx context.Context, op errors.Op, libctx *awslc.Context, alg *types.AlgorithmDetails, pubDER []byte, encoding providerpb.PublicKeyEncoding) (*awslc.Key, error) {
	native := publicKeyEncoding(alg)
	if encoding == providerpb.PublicKeyEncoding_PUBLIC_KEY_ENCODING_UNSPECIFIED {
		encoding = native
	}
	if encoding != native || encoding != providerpb.PublicKeyEncoding_PUBLIC_KEY_ENCODING_SPKI {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
			"public key encoding %s is not the encoding of this algorithm's public keys (%s)", encoding, native)
	}
	key, err := libctx.ParseSPKIPublicKey(pubDER)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return key, nil
}

// keyInfo returns a parsed key's algorithm and size. awslc's accessors return
// ErrClosed only on a closed key, and every caller holds the key open.
func keyInfo(ctx context.Context, op errors.Op, key *awslc.Key) (awslc.KeyAlgorithm, int, error) {
	alg, err := key.Type()
	if err != nil {
		return 0, 0, errors.Wrap(ctx, op, err)
	}
	bits, err := key.Bits()
	if err != nil {
		return 0, 0, errors.Wrap(ctx, op, err)
	}
	return alg, bits, nil
}

// checkKeyType rejects a parsed key whose algorithm is not want: the stored
// key and the request's declared algorithm have drifted apart.
func checkKeyType(ctx context.Context, op errors.Op, key *awslc.Key, want awslc.KeyAlgorithm) error {
	alg, _, err := keyInfo(ctx, op, key)
	if err != nil {
		return err
	}
	if alg != want {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"key type %s does not match declared algorithm %s", alg, want)
	}
	return nil
}

// verifyOutcome translates awslc.Key.Verify's three-way result (nil = valid,
// ErrVerification = well-formed but wrong, any other error = the call itself
// failed) into the (valid bool, error) shape every verifyXxx function
// returns: a bad signature is never an error, only a failed call is.
// awslc-go reports malformed signature bytes as ErrVerification too.
func verifyOutcome(ctx context.Context, op errors.Op, err error) (bool, error) {
	if err == nil {
		return true, nil
	}
	if stderrors.Is(err, awslc.ErrVerification) {
		return false, nil
	}
	return false, errors.Wrap(ctx, op, err)
}
