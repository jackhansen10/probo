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

package coredata

import (
	"bytes"
	"context"
	"errors"

	"github.com/fxamacker/cbor/v2"
	"go.probo.inc/probo/pkg/crypto/cipher"
	"go.probo.inc/probo/pkg/gid"
)

// Secret is a model's serialized record. The byte slice also represents the
// unwrapped value stored by released single-key installations.
type Secret interface {
	secretBytes() *[]byte
}

func EncryptSecret(ctx context.Context, key cipher.Backend, tenant gid.TenantID, record Secret) ([]byte, error) {
	if *record.secretBytes() == nil {
		return nil, errors.New("missing secret value")
	}

	if cipher.LegacyFormat(key, nil) {
		return key.Encrypt(ctx, tenant, *record.secretBytes())
	}

	data, err := cbor.Marshal(record)
	if err != nil {
		return nil, errors.New("cannot serialize secret")
	}
	defer clear(data)

	return key.Encrypt(ctx, tenant, data)
}

// DecryptSecret checks the expected record before returning its raw bytes.
// Only authenticated legacy AES can bypass deserialization.
func DecryptSecret(
	ctx context.Context,
	key cipher.Backend,
	tenant gid.TenantID,
	ciphertext []byte,
	record Secret,
) ([]byte, error) {
	data, err := key.Decrypt(ctx, tenant, ciphertext)
	if err != nil {
		return nil, err
	}

	value := record.secretBytes()

	if cipher.LegacyFormat(key, ciphertext) {
		// GCM can return nil for a successfully decrypted empty value.
		if data == nil {
			data = []byte{}
		}

		*value = data

		return data, nil
	}

	defer clear(data)

	// CBOR ignores unknown properties by default. A single byte-string
	// property has a unique encoding; reject extra, duplicate or absent keys.
	*value = nil
	if cbor.Unmarshal(data, record) == nil && *value != nil {
		canonical, err := cbor.Marshal(record)
		defer clear(canonical)

		if err == nil && bytes.Equal(canonical, data) {
			return *value, nil
		}
	}

	clear(*value)
	*value = nil

	return nil, errors.New("invalid encrypted secret record")
}
