// Copyright (c) 2026 Probo Inc <hello@probo.com>.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package cipher_test

import (
	"bytes"
	"context"
	"crypto/aes"
	stdcipher "crypto/cipher"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.probo.inc/probo/pkg/crypto/cipher"
)

type recordingBackend struct {
	cipher.Backend
	purposes []string
}

func (b *recordingBackend) Decrypt(_ context.Context, purpose string, data []byte) ([]byte, error) {
	b.purposes = append(b.purposes, purpose)
	return data, nil
}

func TestValidKeyID(t *testing.T) {
	t.Parallel()

	for _, id := range []string{"a", "AZaz09_.-", strings.Repeat("x", 64)} {
		assert.True(t, cipher.ValidKeyID(id), "%q", id)
	}

	for _, id := range []string{"", "a/b", "a:b", "a b", "a\n", "a\x00", "é", strings.Repeat("x", 65)} {
		assert.False(t, cipher.ValidKeyID(id), "%q", id)
	}
}

func TestNewKeyring_InvalidConfiguration(t *testing.T) {
	t.Parallel()

	local := cipher.EncryptionKey{1}

	keys := map[string]cipher.Backend{"one": local}
	for _, tc := range []struct {
		name      string
		keys      map[string]cipher.Backend
		write     string
		legacy    string
		legacyKMS string
	}{
		{"no keys", nil, "one", "", ""},
		{"missing writer", keys, "", "", ""},
		{"unknown writer", keys, "two", "", ""},
		{"unknown legacy", keys, "one", "two", ""},
		{"unknown legacy kms", keys, "one", "", "two"},
		{"invalid reader id", map[string]cipher.Backend{"one": local, "a:b": local}, "one", "", ""},
		{"nil backend", map[string]cipher.Backend{"one": local, "two": nil}, "one", "", ""},
		{"nil pointer", map[string]cipher.Backend{"one": (*cipher.KMS)(nil)}, "one", "", ""},
		{"local as legacy kms", keys, "one", "", "one"},
		{"kms as legacy local", map[string]cipher.Backend{"one": &cipher.KMS{}}, "one", "one", ""},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				ring, err := cipher.NewKeyring(tc.keys, tc.write, tc.legacy, tc.legacyKMS)
				require.Error(t, err)
				assert.Nil(t, ring)
			},
		)
	}
}

func TestKeyring_LocalRotation(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	keys := map[string]cipher.Backend{"key": cipher.EncryptionKey{1}, "key-2": cipher.EncryptionKey{2}}
	before, err := cipher.NewKeyring(keys, "key", "", "")
	require.NoError(t, err)
	after, err := cipher.NewKeyring(keys, "key-2", "", "")
	require.NoError(t, err)
	clear(keys)
	assert.Equal(t, "key-2", after.WriteKey())

	for _, plain := range [][]byte{{}, []byte("secret")} {
		old, err := before.Encrypt(ctx, "field", plain)
		require.NoError(t, err)
		assert.True(t, before.IsCurrent(old))
		assert.False(t, after.IsCurrent(old))
		got, err := after.Decrypt(ctx, "field", old)
		require.NoError(t, err)
		assert.True(t, bytes.Equal(plain, got))

		current, err := after.Encrypt(ctx, "field", got)
		require.NoError(t, err)
		assert.True(t, after.IsCurrent(current))
		assert.False(t, before.IsCurrent(current))
		got, err = before.Decrypt(ctx, "field", current)
		require.NoError(t, err)
		assert.True(t, bytes.Equal(plain, got))
	}
}

func TestKeyring_FixedWidthHeader(t *testing.T) {
	t.Parallel()

	for _, id := range []string{"v", "v1", strings.Repeat("x", 64)} {
		t.Run(
			id,
			func(t *testing.T) {
				t.Parallel()

				local := cipher.EncryptionKey{1}
				ring, err := cipher.NewKeyring(map[string]cipher.Backend{id: local}, id, "", "")
				require.NoError(t, err)
				assert.Equal(t, id, ring.WriteKey())

				for _, plain := range [][]byte{{}, []byte("secret")} {
					sealed, err := ring.Encrypt(t.Context(), "field", plain)
					require.NoError(t, err)
					require.Len(t, sealed, 78+12+len(plain)+16)

					header := make([]byte, 78)
					copy(header, "ProboKeyring\x01\x01"+id)
					assert.Equal(t, header, sealed[:78])
					assert.True(t, ring.IsCurrent(sealed))

					got, err := ring.Decrypt(t.Context(), "field", sealed)
					require.NoError(t, err)
					assert.True(t, bytes.Equal(plain, got))
				}
			},
		)
	}
}

func TestKeyring_AuthenticateLocalHeaderAndField(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	local := cipher.EncryptionKey{1}
	keys := map[string]cipher.Backend{"one": local, "two": &local}
	ring, err := cipher.NewKeyring(keys, "one", "one", "")
	require.NoError(t, err)

	_, err = ring.Encrypt(ctx, "", []byte("secret"))
	require.Error(t, err)
	sealed, err := ring.Encrypt(ctx, "field", []byte("secret"))
	require.NoError(t, err)

	header := make([]byte, 78)
	copy(header, "ProboKeyring\x01\x01one")
	body, ok := bytes.CutPrefix(sealed, header)
	require.True(t, ok)

	block, err := aes.NewCipher(local[:])
	require.NoError(t, err)
	gcm, err := stdcipher.NewGCM(block)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(body), gcm.NonceSize())
	got, err := gcm.Open(nil, body[:gcm.NonceSize()], body[gcm.NonceSize():], append(header, "field"...))
	require.NoError(t, err)
	assert.Equal(t, []byte("secret"), got)

	_, err = ring.Decrypt(ctx, "other", sealed)
	require.Error(t, err)
	_, err = cipher.Decrypt(body, local)
	require.Error(t, err)
	legacy, err := cipher.Encrypt([]byte("secret"), local)
	require.NoError(t, err)

	for _, invalid := range [][]byte{
		bytes.Replace(sealed, []byte("one"), []byte("two"), 1),
		append(header, legacy...),
		sealed[:len(sealed)-1],
	} {
		got, err := ring.Decrypt(ctx, "field", invalid)
		require.Error(t, err)
		assert.Nil(t, got)
	}
}

func TestKeyring_RejectInvalidTagsWithoutFallback(t *testing.T) {
	t.Parallel()

	backend := &recordingBackend{}
	ring, err := cipher.NewKeyring(map[string]cipher.Backend{"one": backend}, "one", "one", "one")
	require.NoError(t, err)

	header := make([]byte, 78)
	copy(header, "ProboKeyring\x01\x02one")
	valid := append(header, "payload"...)
	invalid := [][]byte{append([]byte("ProboKeyring:1:one:"), make([]byte, 80)...)}

	for n := len("ProboKeyring"); n <= len(header); n++ {
		invalid = append(invalid, valid[:n])
	}

	for _, index := range []int{12, 13, 14, 15, 17, 77} {
		corrupt := bytes.Clone(valid)
		corrupt[index] ^= 0xff
		invalid = append(invalid, corrupt)
	}

	for _, data := range invalid {
		assert.False(t, ring.IsCurrent(data))
		got, err := ring.Decrypt(t.Context(), "field", data)
		require.Error(t, err)
		assert.Nil(t, got)
	}

	assert.Empty(t, backend.purposes)

	got, err := ring.Decrypt(t.Context(), "field", valid)
	require.NoError(t, err)
	assert.Equal(t, []byte("payload"), got)
	assert.Equal(t, []string{hex.EncodeToString(header) + ":field"}, backend.purposes)
}

func TestKeyring_LegacyRouting(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	local, remote := &recordingBackend{}, &recordingBackend{}
	keys := map[string]cipher.Backend{"local": local, "remote": remote, "current": cipher.EncryptionKey{1}}
	ring, err := cipher.NewKeyring(keys, "current", "local", "remote")
	require.NoError(t, err)

	raw := []byte("raw local")
	kms := []byte("ProboKMS\x01legacy")
	got, err := ring.Decrypt(ctx, "first", raw)
	require.NoError(t, err)
	assert.Equal(t, raw, got)
	got, err = ring.Decrypt(ctx, "second", kms)
	require.NoError(t, err)
	assert.Equal(t, kms, got)

	sealed, err := ring.Encrypt(ctx, "field", []byte("secret"))
	require.NoError(t, err)
	_, err = ring.Decrypt(ctx, "other", sealed)
	require.Error(t, err)

	localOnly, err := cipher.NewKeyring(keys, "current", "local", "")
	require.NoError(t, err)
	_, err = localOnly.Decrypt(ctx, "second", kms)
	require.Error(t, err)
	remoteOnly, err := cipher.NewKeyring(keys, "current", "", "remote")
	require.NoError(t, err)
	_, err = remoteOnly.Decrypt(ctx, "first", raw)
	require.Error(t, err)

	assert.Equal(t, []string{"first"}, local.purposes)
	assert.Equal(t, []string{"second"}, remote.purposes)
}

func TestKeyring_LegacyLocalCompatibility(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	local := cipher.EncryptionKey{1}
	plain := []byte("legacy secret")
	sealed, err := local.Encrypt(ctx, "unused", plain)
	require.NoError(t, err)
	got, err := cipher.Decrypt(sealed, local)
	require.NoError(t, err)
	assert.Equal(t, plain, got)

	keys := map[string]cipher.Backend{"current": local, "wrong": cipher.EncryptionKey{2}}
	ring, err := cipher.NewKeyring(keys, "current", "wrong", "")
	require.NoError(t, err)
	got, err = ring.Decrypt(ctx, "field", sealed)
	require.Error(t, err)
	assert.Nil(t, got)

	ring, err = cipher.NewKeyring(keys, "current", "current", "")
	require.NoError(t, err)
	assert.False(t, ring.IsCurrent(sealed))
	got, err = ring.Decrypt(ctx, "field", sealed)
	require.NoError(t, err)
	assert.Equal(t, plain, got)
}

func TestKeyring_ReleasedAESFormat(t *testing.T) {
	t.Parallel()

	// Fixed AES-256-GCM vector in the released nonce || ciphertext || tag format.
	data, err := hex.DecodeString("000000000000000000000000cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
	require.NoError(t, err)

	key := cipher.EncryptionKey{}
	ring, err := cipher.NewKeyring(map[string]cipher.Backend{"v1": key}, "v1", "v1", "")
	require.NoError(t, err)
	assert.False(t, ring.IsCurrent(data))
	got, err := ring.Decrypt(t.Context(), "field", data)
	require.NoError(t, err)
	assert.Equal(t, make([]byte, 16), got)
}
