package key

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"reflect"
	"testing"

	types "github.com/agile-crypto/citius-server/gen/go/api/types"
	storepb "github.com/agile-crypto/citius-server/gen/go/server/store"
	"github.com/agile-crypto/citius-server/internal/core"
	"github.com/agile-crypto/citius-server/internal/key"
	"github.com/hashicorp/go-kms-wrapping/v2/aead"
	"github.com/stretchr/testify/require"
)

func TestKeyVersion_NewVersion(t *testing.T) {
	tc := []struct {
		name          string
		withOpts      bool
		state         types.KeyLifecycleState
		wrappingKeyID string
	}{
		{name: "without options", withOpts: false},
		{name: "with options", withOpts: true, state: types.KeyLifecycleState_KEY_LIFECYCLE_STATE_ACTIVE, wrappingKeyID: "wrapping-key-01"},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			opts := []key.Option{}
			if tt.withOpts {
				opts = append(opts, key.WithState(tt.state), key.WithWrappingKeyID(tt.wrappingKeyID))
			}
			v, err := key.NewVersion(ctx, "ver_01HXYZ", "key_01HXYZ", "template_01", "software", 1, []byte("key-material"), opts...)
			require.NoError(t, err)
			require.Equal(t, "ver_01HXYZ", v.PublicId)
			require.Equal(t, "key_01HXYZ", v.KeyId)
			require.Equal(t, "template_01", v.TemplateId)
			require.Equal(t, "software", v.ProviderId)
			require.Equal(t, uint32(1), v.Version)
			require.Equal(t, []byte("key-material"), v.KeyMaterial)
			if tt.withOpts {
				require.Equal(t, tt.state, v.State)
				require.Equal(t, tt.wrappingKeyID, v.WrappingKeyId)
			} else {
				require.Equal(t, types.KeyLifecycleState_KEY_LIFECYCLE_STATE_PRE_ACTIVE, v.State)
				require.Equal(t, "", v.WrappingKeyId)
			}
		})
	}
}
func TestKeyVersion_VetForWrite_Create_happyPath(t *testing.T) {
	v := &Version{KeyVersion: &storepb.KeyVersion{
		PublicId:   "ver_01HXYZ",
		KeyId:      "key_01HXYZ",
		Version:    1,
		ProviderId: "software",
		Digest:     []byte("mac"),
	}}
	if err := v.VetForWrite(context.Background(), core.OpCreate); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestKeyVersion_VetForWrite_Create_missingKeyId(t *testing.T) {
	v := &Version{KeyVersion: &storepb.KeyVersion{
		PublicId:   "ver_01HXYZ",
		ProviderId: "software",
		Digest:     []byte("mac"),
	}}
	err := v.VetForWrite(context.Background(), core.OpCreate)
	if err == nil {
		t.Fatal("expected error for missing KeyId")
	}
}

func TestKeyVersion_VetForWrite_Create_missingProviderId(t *testing.T) {
	v := &Version{KeyVersion: &storepb.KeyVersion{
		PublicId: "ver_01HXYZ",
		KeyId:    "key_01HXYZ",
		Digest:   []byte("mac"),
	}}
	err := v.VetForWrite(context.Background(), core.OpCreate)
	if err == nil {
		t.Fatal("expected error for missing ProviderId")
	}
}

func TestKeyVersion_Clone_independent(t *testing.T) {
	original := &Version{KeyVersion: &storepb.KeyVersion{
		PublicId: "ver_01HXYZ",
		KeyId:    "key_01HXYZ",
	}}
	cloned := original.Clone()
	if original.KeyId != cloned.KeyId || original.PublicId != cloned.PublicId {
		t.Error("Clone() did not produce an independent copy — mutations alias the original")
	}
}

func TestKeyVersion_Version_accessor(t *testing.T) {
	v := &Version{KeyVersion: &storepb.KeyVersion{Version: 3}}
	if v.Version != 3 {
		t.Errorf("Version(): got %d want 3", v.GetVersion())
	}
}

func TestKeyVersion_HasWrappingTags(t *testing.T) {
	typ := reflect.TypeOf(Version{})

	tests := []struct {
		fieldName string
		wantTag   string
	}{
		{"CtKeyMaterial", "ct,key_material"},
		{"KeyMaterial", "pt,key_material"},
	}

	for _, tt := range tests {
		field, ok := typ.FieldByName(tt.fieldName)
		if !ok {
			t.Fatalf("field %s not found", tt.fieldName)
		}
		got := field.Tag.Get("wrapping")
		if got != tt.wantTag {
			t.Errorf("field %s: wrapping tag = %q, want %q", tt.fieldName, got, tt.wantTag)
		}
	}
}

func TestKeyVersion_encrypt(t *testing.T) {
	wrapper := aead.NewWrapper()
	key := make([]byte, 32) // 32 bytes = AES-256
	n, err := rand.Read(key)
	require.NoError(t, err)
	require.Equal(t, 32, n, "expected to read 32 bytes for AES-256 key")
	aes, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(aes)
	require.NoError(t, err)
	wrapper.SetAead(gcm)
	ctx := context.Background()
	kv, err := NewVersion(ctx, "ver_01HXYZ", "key_01HXYZ", "template_01HXYZ", "software", 1, []byte("secret"))
	require.NoError(t, err)
	err = kv.encrypt(ctx, wrapper)
	require.NoError(t, err)
	require.NotEmpty(t, kv.CtKeyMaterial, "CtKeyMaterial should be encrypted and non-empty after encrypt()")

	kv.KeyMaterial = nil // clear plaintext key material
	err = kv.decrypt(ctx, wrapper)
	require.NoError(t, err)
	require.Equal(t, []byte("secret"), kv.KeyMaterial, "decrypted key material should match original plaintext")
}
