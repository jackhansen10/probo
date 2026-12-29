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
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.probo.inc/probo/pkg/crypto/cipher"
	"go.probo.inc/probo/pkg/gid"
)

func TestSlackbotInstallation_CredentialRecords(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	ring, err := cipher.NewKeyring(map[string]cipher.Backend{"v1": cipher.EncryptionKey{1}}, "v1")
	require.NoError(t, err)

	want := SlackbotInstallationCredentials{AccessToken: "access", RefreshToken: new("refresh")}
	tenant := gid.NewTenantID()
	scope := NewScope(tenant, gid.Nil)
	installation := NewSlackbotInstallation(scope, gid.New(tenant, OrganizationEntityType))
	access, refresh, err := installation.encryptCredentials(ctx, scope, ring, want)
	require.NoError(t, err)

	for _, tc := range []struct {
		sealed []byte
		want   map[string][]byte
	}{
		{access, map[string][]byte{"access_token": []byte(want.AccessToken)}},
		{refresh, map[string][]byte{"refresh_token": []byte(*want.RefreshToken)}},
	} {
		plain, err := ring.Decrypt(ctx, tenant, tc.sealed)
		require.NoError(t, err)

		var record map[string][]byte
		require.NoError(t, cbor.Unmarshal(plain, &record))
		assert.Equal(t, tc.want, record)
	}

	installation.EncryptedAccessToken = access
	installation.EncryptedRefreshToken = refresh
	got, err := installation.DecryptCredentials(ctx, scope, ring)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	other := gid.NewTenantID()
	for _, invalid := range []Scoper{nil, (*Scope)(nil), NewNoScope(), NewScope(gid.NilTenant, gid.Nil), NewScope(other, gid.Nil)} {
		_, err = installation.DecryptCredentials(ctx, invalid, ring)
		assert.Error(t, err)
		_, _, err = installation.encryptCredentials(ctx, invalid, ring, want)
		assert.Error(t, err)
	}

	foreign := NewSlackbotInstallation(NewScope(other, gid.Nil), gid.New(other, OrganizationEntityType))
	foreign.EncryptedAccessToken = access
	_, err = foreign.DecryptCredentials(ctx, NewScope(other, gid.Nil), ring)
	assert.Error(t, err)

	invalidOwner := *installation
	invalidOwner.TenantID = other
	_, err = invalidOwner.DecryptCredentials(ctx, scope, ring)
	assert.Error(t, err)

	invalidOwner = *installation
	invalidOwner.OrganizationID = foreign.OrganizationID
	_, _, err = invalidOwner.encryptCredentials(ctx, scope, ring, want)
	assert.Error(t, err)

	installation.EncryptedAccessToken = refresh
	_, err = installation.DecryptCredentials(ctx, scope, ring)
	assert.Error(t, err)

	// A valid tenant-bound ciphertext must never be read as a legacy token.
	mixed, err := cbor.Marshal(map[string][]byte{"access_token": []byte("one"), "refresh_token": []byte("two")})
	require.NoError(t, err)

	for _, raw := range [][]byte{[]byte("untyped"), mixed, {0xa0}, {0xf6}} {
		installation.EncryptedAccessToken, err = ring.Encrypt(ctx, tenant, raw)
		require.NoError(t, err)
		got, err := installation.DecryptCredentials(ctx, scope, ring)
		assert.Error(t, err)
		assert.Empty(t, got)
	}
}

func TestSlackbotInstallation_RollingCredentialUpgrade(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	tenant := gid.NewTenantID()
	scope := NewScope(tenant, gid.Nil)
	installation := NewSlackbotInstallation(scope, gid.New(tenant, OrganizationEntityType))
	key := cipher.EncryptionKey{1}
	ring, err := cipher.NewKeyring(map[string]cipher.Backend{"v1": key}, "v1")
	require.NoError(t, err)

	// The original format must preserve even bytes resembling typed records.
	raw, err := cbor.Marshal(map[string][]byte{"refresh_token": []byte("opaque")})
	require.NoError(t, err)

	want := SlackbotInstallationCredentials{AccessToken: string(raw), RefreshToken: new("refresh")}
	access, refresh, err := installation.encryptCredentials(ctx, scope, key, want)
	require.NoError(t, err)
	plain, err := cipher.Decrypt(access, key)
	require.NoError(t, err)
	assert.Equal(t, raw, plain)

	installation.EncryptedAccessToken = access
	installation.EncryptedRefreshToken = refresh
	got, err := installation.DecryptCredentials(ctx, scope, ring)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	access, refresh, err = installation.encryptCredentials(ctx, scope, ring, got)
	require.NoError(t, err)

	installation.EncryptedAccessToken = access
	installation.EncryptedRefreshToken = refresh
	got, err = installation.DecryptCredentials(ctx, scope, key)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	installation.EncryptedRefreshToken = access
	_, err = installation.DecryptCredentials(ctx, scope, key)
	assert.Error(t, err)
}
