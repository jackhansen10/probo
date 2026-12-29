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

package cipher

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testARN = "arn:aws:kms:eu-west-1:123456789012:key/12345678-1234-1234-1234-123456789012"

type (
	kmsRequest struct {
		KeyID             string `json:"KeyId"`
		EncryptionContext map[string]string
		Plaintext         []byte
		CiphertextBlob    []byte
	}
	kmsStub struct {
		t        *testing.T
		mu       sync.Mutex
		records  map[string]kmsRequest
		decrypts int
		deny     bool
	}
)

func (s *kmsStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req kmsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		// Rejecting one chunk cancels sibling requests, even mid-upload.
		if r.Context().Err() == nil {
			s.t.Errorf("cannot decode KMS request: %v", err)
		}

		return
	}

	assert.Equal(s.t, testARN, req.KeyID)
	assert.Equal(s.t, "probod-data", req.EncryptionContext["purpose"])

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.deny {
		http.Error(w, `{"__type":"AccessDeniedException","message":"private-value"}`, http.StatusBadRequest)
		return
	}

	switch r.Header.Get("X-Amz-Target") {
	case "TrentService.Encrypt":
		assert.NotEmpty(s.t, req.Plaintext)
		assert.LessOrEqual(s.t, len(req.Plaintext), 4096)
		id := fmt.Sprintf("%08d", len(s.records))
		s.records[id] = req
		_ = json.NewEncoder(w).Encode(kmsRequest{KeyID: testARN, CiphertextBlob: []byte(id)})
	case "TrentService.Decrypt":
		s.decrypts++

		stored, ok := s.records[string(req.CiphertextBlob)]
		if !ok || !maps.Equal(stored.EncryptionContext, req.EncryptionContext) {
			http.Error(w, `{"__type":"InvalidCiphertextException"}`, http.StatusBadRequest)
			return
		}

		_ = json.NewEncoder(w).Encode(kmsRequest{KeyID: testARN, Plaintext: stored.Plaintext})
	default:
		s.t.Errorf("unexpected KMS operation %q", r.Header.Get("X-Amz-Target"))
		w.WriteHeader(http.StatusBadRequest)
	}
}

func newTestKMS(t *testing.T) (*KMS, *kmsStub) {
	t.Helper()
	stub := &kmsStub{t: t, records: make(map[string]kmsRequest)}
	server := httptest.NewServer(stub)
	t.Cleanup(server.Close)
	client := kms.New(
		kms.Options{
			Region:           "eu-west-1",
			BaseEndpoint:     &server.URL,
			Credentials:      credentials.NewStaticCredentialsProvider("test", "test", ""),
			RetryMaxAttempts: 1,
		},
	)

	return &KMS{client: client, keyARN: testARN}, stub
}

func TestKMS_DirectEncryption(t *testing.T) {
	t.Parallel()

	for _, size := range []int{0, 1, 4096, 4097, 8192, 1 << 20} {
		t.Run(
			fmt.Sprint(size),
			func(t *testing.T) {
				t.Parallel()
				backend, stub := newTestKMS(t)
				data := bytes.Repeat([]byte("0123456789"), size/10+1)[:size]
				sealed, err := backend.Encrypt(t.Context(), "test", data)
				require.NoError(t, err)
				assert.True(t, IsKMS(sealed))
				plain, err := backend.Decrypt(t.Context(), "test", sealed)
				require.NoError(t, err)
				assert.Equal(t, data, plain)
				stub.mu.Lock()
				defer stub.mu.Unlock()

				assert.Len(t, stub.records, max(1, (size+4095)/4096))
				assert.Equal(t, len(stub.records), stub.decrypts)

				if size > 0 && size <= 4096 {
					assert.Equal(t, data, stub.records["00000000"].Plaintext)
				}
			},
		)
	}
}

func TestKMS_RejectTampering(t *testing.T) {
	t.Parallel()
	backend, _ := newTestKMS(t)
	data := bytes.Repeat([]byte("ab"), 4096)
	sealed, err := backend.Encrypt(t.Context(), "a", data)
	require.NoError(t, err)
	other, err := backend.Encrypt(t.Context(), "a", data)
	require.NoError(t, err)
	_, err = backend.Decrypt(t.Context(), "b", sealed)
	require.Error(t, err)

	spliced := bytes.Clone(sealed)
	copy(spliced[len(sealed)-8:], other[len(other)-8:])
	duplicated := bytes.Clone(sealed)
	copy(duplicated[len(sealed)-8:], sealed[len(sealed)-18:len(sealed)-10])

	for _, invalid := range [][]byte{nil, sealed[:6], sealed[:len(sealed)-10], append(bytes.Clone(sealed), 0), spliced, duplicated} {
		plain, err := backend.Decrypt(t.Context(), "a", invalid)
		require.Error(t, err)
		assert.Nil(t, plain)
	}
}

func TestKeyring_MigrateAndRollBack(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	local := EncryptionKey{1, 2, 3}
	remote, stub := newTestKMS(t)
	keys := map[string]Backend{"local": local, "remote": remote}
	stage, err := NewKeyring(keys, "local", "local", "remote")
	require.NoError(t, err)
	cutover, err := NewKeyring(keys, "remote", "local", "remote")
	require.NoError(t, err)
	taggedOnly, err := NewKeyring(keys, "remote", "", "")
	require.NoError(t, err)

	plain := []byte("persisted secret")
	old, err := Encrypt(plain, local)
	require.NoError(t, err)
	oldKMS, err := remote.Encrypt(ctx, "test", plain)
	require.NoError(t, err)

	for _, legacy := range [][]byte{old, oldKMS} {
		for _, ring := range []*Keyring{stage, cutover} {
			assert.False(t, ring.IsCurrent(legacy))
			got, err := ring.Decrypt(ctx, "test", legacy)
			require.NoError(t, err)
			assert.Equal(t, plain, got)
		}

		_, err = taggedOnly.Decrypt(ctx, "test", legacy)
		require.Error(t, err)
	}

	_, err = remote.Decrypt(ctx, "test", old)
	require.Error(t, err)
	current, err := cutover.Encrypt(ctx, "test", plain)
	require.NoError(t, err)
	assert.True(t, cutover.IsCurrent(current))
	assert.False(t, stage.IsCurrent(current))

	for _, backend := range []Backend{stage, cutover, taggedOnly} {
		got, err := backend.Decrypt(ctx, "test", current)
		require.NoError(t, err)
		assert.Equal(t, plain, got)
	}

	restored, err := stage.Encrypt(ctx, "test", plain)
	require.NoError(t, err)
	assert.True(t, stage.IsCurrent(restored))
	got, err := cutover.Decrypt(ctx, "test", restored)
	require.NoError(t, err)
	assert.Equal(t, plain, got)

	stub.mu.Lock()
	stub.deny = true
	stub.mu.Unlock()

	got, err = cutover.Encrypt(ctx, "test", plain)
	require.Error(t, err)
	assert.Nil(t, got)
	assert.NotContains(t, err.Error(), "private-value")
	got, err = stage.Decrypt(ctx, "test", current)
	require.Error(t, err)
	assert.Nil(t, got)
	assert.NotContains(t, err.Error(), "private-value")

	canceled, cancel := context.WithCancel(ctx)
	cancel()

	_, err = cutover.Encrypt(canceled, "test", plain)
	assert.ErrorIs(t, err, context.Canceled)
	_, err = cutover.Encrypt(canceled, "test", make([]byte, 4097))
	assert.ErrorIs(t, err, context.Canceled)
}

func TestKeyring_KMSRotation(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	remote, stub := newTestKMS(t)
	keys := map[string]Backend{"one": remote, "two": remote}
	before, err := NewKeyring(keys, "one", "", "one")
	require.NoError(t, err)
	after, err := NewKeyring(keys, "two", "", "one")
	require.NoError(t, err)

	plain := bytes.Repeat([]byte("x"), 4097)
	sealed, err := before.Encrypt(ctx, "field", plain)
	require.NoError(t, err)

	header := make([]byte, 78)
	copy(header, "ProboKeyring\x01\x02one")
	body, ok := bytes.CutPrefix(sealed, header)
	require.True(t, ok)
	require.Len(t, body, 29+2*(2+8))
	assert.Equal(t, "ProboKMS\x01", string(body[:9]))
	assert.Equal(t, uint32(len(plain)), binary.BigEndian.Uint32(body[25:29]))
	assert.Equal(t, uint16(8), binary.BigEndian.Uint16(body[29:31]))
	assert.Equal(t, uint16(8), binary.BigEndian.Uint16(body[39:41]))
	assert.False(t, after.IsCurrent(sealed))
	got, err := after.Decrypt(ctx, "field", sealed)
	require.NoError(t, err)
	assert.Equal(t, plain, got)

	stub.mu.Lock()
	for _, req := range stub.records {
		assert.Equal(t, hex.EncodeToString(header)+":field", req.EncryptionContext["field"])
		assert.Equal(t, hex.EncodeToString(body[:29]), req.EncryptionContext["header"])
	}

	stub.mu.Unlock()

	current, err := after.Encrypt(ctx, "field", got)
	require.NoError(t, err)
	assert.True(t, after.IsCurrent(current))
	got, err = before.Decrypt(ctx, "field", current)
	require.NoError(t, err)
	assert.Equal(t, plain, got)

	_, err = after.Decrypt(ctx, "other", sealed)
	require.Error(t, err)
	_, err = after.Decrypt(ctx, "field", bytes.Replace(sealed, []byte("one"), []byte("two"), 1))
	require.Error(t, err)

	require.True(t, IsKMS(body))
	_, err = after.Decrypt(ctx, "field", body)
	require.Error(t, err)
}
