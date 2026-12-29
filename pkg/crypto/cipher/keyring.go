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
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"unicode/utf8"
)

const (
	keyringMagic    = "ProboKeyring"
	keyringVersion  = 0x01
	keyringAESGCM   = 0x01
	keyringKMS      = 0x02
	keyringIDOffset = len(keyringMagic) + 2
	keyringIDSize   = 64
)

var (
	keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	// Only the local v1 entry corresponds to the original single-key format.
	originalLocalHeader = newKeyringHeader("v1", EncryptionKey{})
)

// ValidKeyID reports whether id can appear in a keyring ciphertext header.
func ValidKeyID(id string) bool {
	return len(id) <= keyringIDSize && keyIDPattern.MatchString(id)
}

type (
	// Binary format: [12B magic][1B version][1B algorithm][64B zero-padded key ID][ciphertext].
	// The marker distinguishes named values from the random nonce of legacy AES-GCM.
	keyringHeader [keyringIDOffset + keyringIDSize]byte

	// Keyring indexes readers by the entire canonical header. Unknown versions,
	// mismatched algorithms and nonzero padding cannot match a configured key.
	Keyring struct {
		keys   map[keyringHeader]Backend
		writer keyringHeader
	}
)

func newKeyringHeader(id string, backend Backend) keyringHeader {
	var header keyringHeader
	copy(header[:], keyringMagic)
	header[len(keyringMagic)] = keyringVersion

	if _, local := backend.(EncryptionKey); local {
		header[len(keyringMagic)+1] = keyringAESGCM
	} else {
		header[len(keyringMagic)+1] = keyringKMS
	}

	copy(header[keyringIDOffset:], id)

	return header
}

// KMS encryption context values are text, so encode the complete binary header.
func (h keyringHeader) kmsField(fieldID FieldID) FieldID {
	return FieldID(hex.EncodeToString(h[:])+":") + fieldID
}

// NewKeyring snapshots keys. Backends other than EncryptionKey must authenticate the field ID.
func NewKeyring(keys map[string]Backend, writeKey string) (*Keyring, error) {
	k := &Keyring{keys: make(map[keyringHeader]Backend, len(keys))}
	for id, backend := range keys {
		if !ValidKeyID(id) {
			return nil, errors.New("invalid key ID")
		}

		v := reflect.ValueOf(backend)
		if backend == nil || (v.Kind() == reflect.Pointer && v.IsNil()) {
			return nil, fmt.Errorf("missing backend for key %q", id)
		}

		if local, ok := backend.(*EncryptionKey); ok {
			backend = *local
		}

		header := newKeyringHeader(id, backend)
		k.keys[header] = backend

		if id == writeKey {
			k.writer = header
		}
	}

	if k.keys[k.writer] == nil {
		return nil, errors.New("unknown write key")
	}

	return k, nil
}

// WriteKey returns the ID used for new values.
func (k *Keyring) WriteKey() string {
	return string(bytes.TrimRight(k.writer[keyringIDOffset:], "\x00"))
}

// IsCurrent checks only the header for migration. Decrypt authenticates it.
func (k *Keyring) IsCurrent(data []byte) bool {
	return len(data) > len(k.writer) && bytes.HasPrefix(data, k.writer[:])
}

func (k *Keyring) Encrypt(ctx context.Context, fieldID FieldID, data []byte) ([]byte, error) {
	if fieldID == "" || !utf8.ValidString(string(fieldID)) {
		return nil, errors.New("invalid keyring field ID")
	}

	backend := k.keys[k.writer]

	var (
		sealed []byte
		err    error
	)
	if local, ok := backend.(EncryptionKey); ok {
		sealed, err = encrypt(data, local, append(k.writer[:], fieldID...))
	} else {
		sealed, err = backend.Encrypt(ctx, k.writer.kmsField(fieldID), data)
	}

	if err != nil {
		return nil, fmt.Errorf("cannot encrypt keyring value: %w", err)
	}

	return append(k.writer[:], sealed...), nil
}

func (k *Keyring) Decrypt(ctx context.Context, fieldID FieldID, data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte(keyringMagic)) {
		local, ok := k.keys[originalLocalHeader].(EncryptionKey)
		if !ok {
			return nil, errors.New("untagged ciphertext requires a local v1 key")
		}

		return Decrypt(data, local)
	}

	if len(data) <= len(k.writer) || fieldID == "" || !utf8.ValidString(string(fieldID)) {
		return nil, errors.New("invalid keyring header or field ID")
	}

	header := keyringHeader(data)

	backend := k.keys[header]
	if backend == nil {
		return nil, errors.New("unknown keyring key or invalid header")
	}

	sealed := data[len(header):]
	if local, ok := backend.(EncryptionKey); ok {
		return decrypt(sealed, local, append(header[:], fieldID...))
	}

	return backend.Decrypt(ctx, header.kmsField(fieldID), sealed)
}
