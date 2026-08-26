package wrapping

import (
	"context"

	messages "github.com/agile-crypto/citius-server/gen/go/api/messages"
)

type CiphertextBlob struct {
	// Ciphertext is the AEAD ciphertext, including the authentication tag if any, and
	// encoded according to the ProviderOutput.Encoding field.
	Ciphertext []byte
	// KeyName is the name of the key used to encrypt the payload.
	KeyName string
	// KeyVersion is the version of the key used to encrypt the payload.
	KeyVersion uint32
	// AlgorithmName is the name of the AEAD algorithm used to encrypt the payload.
	AlgorithmName string
	// ProviderOutput is the provider-specific output of the encryption operation.
	//
	// A pointer, not a value: a proto message embeds a protoimpl.MessageState
	// holding a sync.Mutex, so a by-value field would make every copy of a
	// CiphertextBlob a go vet copylocks violation.
	ProviderOutput *messages.ProviderOutput
}

// AEADWrapper is an interface for wrapping and unwrapping data using AEAD encryption.
type AEADWrapper interface {
	// Encrypt encrypts the given plaintext with the provided additional authenticated data (AAD)
	// using the specified key name. It returns a ciphertext blob, containing the ciphertext and the
	// associated metadata, and any error encountered. The ciphertext blob must be used
	// as is for decryption.
	//
	// Returns [errors.CodeInvalidArgument] if the key does not exist, and [errors.CodeWrapping] if encryption fails.
	Encrypt(ctx context.Context, keyName string, plaintext []byte, aad []byte) (*CiphertextBlob, error)
	// Decrypt decrypts given ciphertext blob with the provided additional authenticated data (AAD) using the key name and version
	// contained in the ciphertext blob. It returns the decrypted plaintext and any error encountered.
	//
	// Returns [errors.CodeUnwrapping] if decryption fails.
	Decrypt(ctx context.Context, ciphertextBlob *CiphertextBlob, aad []byte) ([]byte, error)
}

type HashBlob struct {
	// Hash is the computed hash of the data.
	Hash []byte
	// AlgorithmName is the name of the hash algorithm used to compute the hash.
	AlgorithmName string
}

// Hasher is an interface for computing hashes of data. It abstracts the choice of algorithm and
// provider.
type Hasher interface {
	// Hash computes the hash of the given data.
	Hash(ctx context.Context, data []byte) (*HashBlob, error)
	// Verify checks if the given hash blob matches the hash of the provided data.
	// Returns [errors.CodeDataLoss] if the hash does not match, or
	// [errors.CodeTemplateNotFound] if the hash algorithm is not supported.
	Verify(ctx context.Context, hashBlob *HashBlob, data []byte) error
}
