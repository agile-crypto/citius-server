package key

import (
	"context"
	"fmt"

	types "github.com/agile-crypto/citius-server/gen/go/api/types"
	storepb "github.com/agile-crypto/citius-server/gen/go/server/store"
	"github.com/agile-crypto/citius-server/internal/core"
	"github.com/agile-crypto/citius-server/internal/errors"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/hashicorp/go-kms-wrapping/v2/extras/structwrapping"
	"google.golang.org/protobuf/proto"
)

// Version is the domain representation of one version of a Key's material.
// It belongs to the Key aggregate: key.Orchestrator creates and reads versions;
// external callers access material only through KeyOrchestrator.GetKeyWithMaterial.
type Version struct {
	*storepb.KeyVersion
}

func defaultKeyVersionID(keyID string, version uint32) string {
	return fmt.Sprintf("%s%s%d", keyID, versionSep, version)
}

// NewVersion creates a new [Version] with the given parameters.
//
// Available options:
//   - WithState: sets the State field (defaults to [types.KeyVersionLifecycleState_PRE_ACTIVE] if not provided)
//   - WithWrappingKeyID: sets the WrappingKeyId field (defaults to empty string if not provided)
func NewVersion(ctx context.Context, publicID, keyID, templateID, providerID string, version uint32, keyMaterial []byte, opt ...Option) (*Version, error) {
	const op = "key.newKeyVersion"
	opts := getOpts(opt...)
	if len(keyMaterial) == 0 {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "key material is required")
	}
	if providerID == "" {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "provider ID is required")
	}
	if templateID == "" {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "template ID is required")
	}
	if keyID == "" {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "key ID is required")
	}
	if opts.withState == types.KeyLifecycleState_KEY_LIFECYCLE_STATE_UNSPECIFIED {
		// if no state is provided, default to PRE_ACTIVE
		opts.withState = types.KeyLifecycleState_KEY_LIFECYCLE_STATE_PRE_ACTIVE
	}
	kv := &storepb.KeyVersion{
		PublicId:      publicID,
		KeyId:         keyID,
		Version:       version,
		ProviderId:    providerID,
		TemplateId:    templateID,
		KeyMaterial:   keyMaterial,
		WrappingKeyId: opts.withWrappingKeyID,
		State:         opts.withState,
	}
	return &Version{KeyVersion: kv}, nil

}

// Callers should use Clone() before mutating.
func (v *Version) Clone() *Version {
	return &Version{KeyVersion: proto.Clone(v.KeyVersion).(*storepb.KeyVersion)}
}

// VetForWrite validates the KeyVersion for the given storage operation.
func (v *Version) VetForWrite(ctx context.Context, op core.WriteOp) error {
	const opVet errors.Op = "key.(Version).VetForWrite"
	if op == core.OpCreate {
		if v.GetPublicId() == "" {
			return errors.New(ctx, opVet, errors.CodeInvalidArgument, "version_id is required")
		}
		if v.GetKeyId() == "" {
			return errors.New(ctx, opVet, errors.CodeInvalidArgument, "key_id is required")
		}
		if v.GetProviderId() == "" {
			return errors.New(ctx, opVet, errors.CodeInvalidArgument, "provider_id is required")
		}
	}
	return nil
}

func (v *Version) encrypt(ctx context.Context, wrapper wrapping.Wrapper) error {
	const op = "key.(Version).encrypt"
	if !v.requireEncryption() {
		// for Cloud KMS and HSM, we skip encryption and just set the WrappingKeyId to the provider's key ID
		v.CtKeyMaterial = v.GetKeyMaterial()
		v.WrappingKeyId = ""
		return nil
	}
	// for other provider types, we encrypt the key material with the wrapper
	// structwrapping does not support embedding --> must wrap the storage-layer struct (see HashiCorp boundary)
	if err := structwrapping.WrapStruct(ctx, wrapper, v.KeyVersion, nil); err != nil {
		return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeWrapping))
	}
	keyID, err := wrapper.KeyId(ctx)
	if err != nil {
		return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeWrapping), errors.WithMessage("failed to get key id"))
	}
	v.WrappingKeyId = keyID
	return nil
}

func (v *Version) decrypt(ctx context.Context, wrapper wrapping.Wrapper) error {
	const op = "key.(Version).decrypt"
	if v.requireEncryption() {
		if err := structwrapping.UnwrapStruct(ctx, wrapper, v.KeyVersion, nil); err != nil {
			return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeUnwrapping))
		}
	} else if v.GetWrappingKeyId() != "" {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "unexpected wrapping key ID for provider type; material should not be encrypted")
	}
	return nil
}

func (v *Version) requireEncryption() bool {
	return v.GetProviderType() != types.ProviderType_PROVIDER_TYPE_CLOUD_KMS.String() &&
		v.GetProviderType() != types.ProviderType_PROVIDER_TYPE_HSM.String()
}

// Compile-time assertion.
var _ core.VetForWriter = (*Version)(nil)
