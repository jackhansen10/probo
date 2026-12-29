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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.probo.inc/probo/pkg/crypto/cipher"
)

func TestSlackbotInstallation_CredentialFields(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	ring, err := cipher.NewKeyring(map[string]cipher.Backend{"v1": cipher.EncryptionKey{1}}, "v1")
	require.NoError(t, err)

	want := SlackbotInstallationCredentials{AccessToken: "access", RefreshToken: new("refresh")}
	access, refresh, err := encryptSlackbotInstallationCredentials(ctx, ring, want)
	require.NoError(t, err)

	plain, err := ring.Decrypt(ctx, "slack.installation.access_token", access)
	require.NoError(t, err)
	assert.Equal(t, want.AccessToken, string(plain))
	plain, err = ring.Decrypt(ctx, "slack.installation.refresh_token", refresh)
	require.NoError(t, err)
	assert.Equal(t, *want.RefreshToken, string(plain))

	installation := SlackbotInstallation{EncryptedAccessToken: access, EncryptedRefreshToken: refresh}
	got, err := installation.DecryptCredentials(ctx, ring)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	installation.EncryptedAccessToken = refresh
	_, err = installation.DecryptCredentials(ctx, ring)
	assert.Error(t, err)
}
