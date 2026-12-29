// Copyright (c) 2025-2026 Probo Inc <hello@probo.com>.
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
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
)

type (
	// Backend encrypts and decrypts application values. The purpose must be
	// stable across the write, read and any migration of a given field.
	Backend interface {
		Encrypt(ctx context.Context, purpose string, plaintext []byte) ([]byte, error)
		Decrypt(ctx context.Context, purpose string, ciphertext []byte) ([]byte, error)
	}

	EncryptionKey [32]byte
)

var (
	_ Backend = EncryptionKey{}
	_ Backend = (*KMS)(nil)
	_ Backend = (*Keyring)(nil)
)

func (k EncryptionKey) Encrypt(_ context.Context, _ string, data []byte) ([]byte, error) {
	return Encrypt(data, k)
}

func (k EncryptionKey) Decrypt(ctx context.Context, purpose string, data []byte) ([]byte, error) {
	// Upgraded replicas still configured with PROBOD_ENCRYPTION_KEY write
	// the old format, but must read named v1 writes during reader rollout.
	if bytes.HasPrefix(data, []byte(keyringMagic)) {
		reader := Keyring{keys: map[keyringHeader]Backend{newKeyringHeader("v1", k): k}}
		return reader.Decrypt(ctx, purpose, data)
	}

	return Decrypt(data, k)
}

func (k EncryptionKey) Bytes() []byte {
	return k[:]
}

func (k *EncryptionKey) UnmarshalJSON(data []byte) error {
	var key string
	if err := json.Unmarshal(data, &key); err != nil {
		return err
	}

	return k.UnmarshalText([]byte(key))
}

func (k *EncryptionKey) UnmarshalText(text []byte) error {
	decoded, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil {
		return fmt.Errorf("cannot decode base64 key: %w", err)
	}

	if len(decoded) != 32 {
		return fmt.Errorf("key must be 32 bytes for AES-256, got %d bytes after base64 decoding", len(decoded))
	}

	copy(k[:], decoded)

	return nil
}

func (k EncryptionKey) MarshalJSON() ([]byte, error) {
	return json.Marshal(base64.StdEncoding.EncodeToString(k[:]))
}

func Encrypt(data []byte, key EncryptionKey) ([]byte, error) {
	return encrypt(data, key, nil)
}

func encrypt(data []byte, key EncryptionKey, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key.Bytes())
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	ciphertext := aesgcm.Seal(nonce, nonce, data, aad)

	return ciphertext, nil
}

func Decrypt(data []byte, key EncryptionKey) ([]byte, error) {
	return decrypt(data, key, nil)
}

func decrypt(data []byte, key EncryptionKey, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key.Bytes())
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	if len(data) < 12 {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := data[:12], data[12:]

	plaintext, err := aesgcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt: %w", err)
	}

	return plaintext, nil
}
