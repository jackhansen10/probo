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

package probod

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.probo.inc/probo/pkg/statelesstoken"
)

func TestCalendarFeedKey_RequiresCookieSecret(t *testing.T) {
	t.Parallel()

	auth := New().cfg.Auth
	_, err := calendarFeedKey(auth)
	require.ErrorContains(t, err, "cookie secret")

	auth.Cookie.Secret = "too-short"
	_, err = calendarFeedKey(auth)
	assert.ErrorContains(t, err, "cookie secret")
}

func TestCalendarFeedKey_ReplicasAndRotation(t *testing.T) {
	t.Parallel()

	// The decoded cookie secret is the byte sequence 0..31.
	auth := AuthConfig{Cookie: CookieConfig{Secret: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}}
	key, err := calendarFeedKey(auth)
	require.NoError(t, err)
	assert.Equal(t, "gY9kWvsaX4cNXOJjHTcTTQTqR05u_J8QB8-SVYPErDM", key)

	const kind = "audit_program_calendar_feed"

	token, err := statelesstoken.NewToken(key, kind, time.Hour, "program")
	require.NoError(t, err)

	replica, err := calendarFeedKey(auth)
	require.NoError(t, err)
	payload, err := statelesstoken.ValidateToken[string](replica, kind, token)
	require.NoError(t, err)
	assert.Equal(t, "program", payload.Data)

	_, err = statelesstoken.ValidateToken[string](auth.Cookie.Secret, kind, token)
	assert.Error(t, err)

	auth.Cookie.Secret = strings.Repeat("x-", 16)
	rotated, err := calendarFeedKey(auth)
	require.NoError(t, err)
	_, err = statelesstoken.ValidateToken[string](rotated, kind, token)
	assert.Error(t, err)
}
