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

package slack

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.gearno.de/kit/log"
	"go.gearno.de/kit/pg"
	"go.probo.inc/probo/pkg/coredata"
	"go.probo.inc/probo/pkg/crypto/cipher"
	"go.probo.inc/probo/pkg/gid"
)

const bindTestURL = "https://hooks.slack.com/commands/T-BIND/1/token"

type (
	storedBindCallback struct {
		tenantID       *string
		organizationID *string
		ciphertext     []byte
		createdAt      time.Time
		expiresAt      time.Time
	}

	bindTestBackend struct {
		cipher.Backend
		onEncrypt func()
		onDecrypt func()
	}
)

func (b bindTestBackend) Encrypt(ctx context.Context, tenant gid.TenantID, data []byte) ([]byte, error) {
	b.onEncrypt()

	return b.Backend.Encrypt(ctx, tenant, data)
}

func (b bindTestBackend) Decrypt(ctx context.Context, tenant gid.TenantID, data []byte) ([]byte, error) {
	b.onDecrypt()

	return b.Backend.Decrypt(ctx, tenant, data)
}

func bindPromptDatabase(t *testing.T) (*pg.Client, gid.GID, string) {
	t.Helper()

	client, orgID, teamID := executionAdapterDatabase(t)
	t.Cleanup(
		func() {
			require.NoError(
				t,
				client.WithConn(
					context.Background(),
					func(ctx context.Context, conn pg.Querier) error {
						_, err := conn.Exec(ctx, `DELETE FROM slackbot_bind_callbacks WHERE team_id = $1`, teamID)

						return err
					},
				),
			)
		},
	)

	return client, orgID, teamID
}

// Inspect raw rows, including legacy and stale owners invisible to production reads.
func readBindCallback(t *testing.T, client *pg.Client, teamID, userID string) *storedBindCallback {
	t.Helper()

	var row storedBindCallback

	err := client.WithConn(
		t.Context(),
		func(ctx context.Context, conn pg.Querier) error {
			return conn.QueryRow(
				ctx,
				`SELECT tenant_id, organization_id, encrypted_response_url, created_at, expires_at
				 FROM slackbot_bind_callbacks WHERE team_id = $1 AND user_id = $2`,
				teamID,
				userID,
			).Scan(&row.tenantID, &row.organizationID, &row.ciphertext, &row.createdAt, &row.expiresAt)
		},
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}

	require.NoError(t, err)

	return &row
}

func execBindTest(t *testing.T, client *pg.Client, query string, args ...any) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	require.NoError(
		t,
		client.WithConn(
			ctx,
			func(ctx context.Context, conn pg.Querier) error {
				tag, err := conn.Exec(ctx, query, args...)
				if err == nil {
					assert.Equal(t, int64(1), tag.RowsAffected())
				}

				return err
			},
		),
	)
}

func bindTestKeyring(t *testing.T) *cipher.Keyring {
	t.Helper()

	ring, err := cipher.NewKeyring(map[string]cipher.Backend{"v1": testEncryptionKey()}, "v1")
	require.NoError(t, err)

	return ring
}

func TestNormalizeSlackResponseURL(t *testing.T) {
	t.Parallel()

	t.Run(
		"accepts slack command response urls",
		func(t *testing.T) {
			t.Parallel()

			got, err := normalizeSlackResponseURL(
				" https://hooks.slack.com/commands/T123/1/abc ",
			)
			require.NoError(t, err)
			assert.Equal(t, "https://hooks.slack.com/commands/T123/1/abc", got)
		},
	)

	t.Run(
		"rejects non-slack hosts",
		func(t *testing.T) {
			t.Parallel()

			_, err := normalizeSlackResponseURL("https://example.com/commands/T123/1/abc")
			require.Error(t, err)
		},
	)
}

func TestBindPromptService_BindingConfirmedReplacesEphemeral(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	client, orgID, teamID := bindPromptDatabase(t)
	service := NewBindPromptService(client, bindTestKeyring(t), log.NewLogger())
	subject := IdentitySubject(teamID, "U-BIND")

	var (
		posts      int
		postedURL  string
		postedBody map[string]any
	)

	service.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			posts++
			postedURL = req.URL.String()

			defer func() { _ = req.Body.Close() }()

			body, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}

			if err := json.Unmarshal(body, &postedBody); err != nil {
				return nil, err
			}

			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       http.NoBody,
				Header:     make(http.Header),
			}, nil
		}),
	}

	require.NoError(t, service.RememberResponseURL(ctx, orgID, teamID, "U-BIND", bindTestURL+"-old"))
	require.NoError(t, service.RememberResponseURL(ctx, orgID, teamID, "U-BIND", bindTestURL))
	require.NoError(t, service.BindingConfirmed(ctx, IdentitySubject(teamID, "U-other")))
	require.NoError(t, service.BindingConfirmed(ctx, IdentitySubject(uniqueSlackTeamID(t), "U-BIND")))
	assert.Zero(t, posts)
	require.NoError(t, service.BindingConfirmed(ctx, subject))
	require.NoError(t, service.BindingConfirmed(ctx, subject))

	assert.Nil(t, readBindCallback(t, client, teamID, "U-BIND"))
	assert.Equal(t, 1, posts)
	assert.Equal(t, bindTestURL, postedURL)
	assert.Equal(t, true, postedBody["replace_original"])
	assert.Equal(t, SlashResponseTypeEphemeral, postedBody["response_type"])
	assert.Equal(t, bindSlashLinkedText, postedBody["text"])
}

func TestBindPromptService_LegacyWriterAndNamedReader(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	client, orgID, teamID := bindPromptDatabase(t)
	service := NewBindPromptService(client, testEncryptionKey(), log.NewLogger())
	require.NoError(t, service.RememberResponseURL(ctx, orgID, teamID, "U", bindTestURL))
	row := readBindCallback(t, client, teamID, "U")
	require.NotNil(t, row)
	raw, err := cipher.Decrypt(row.ciphertext, testEncryptionKey())
	require.NoError(t, err)
	assert.Equal(t, bindTestURL, string(raw))

	service.encryptionKey = bindTestKeyring(t)

	var posted bool

	service.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			posted = true

			assert.Equal(t, bindTestURL, req.URL.String())

			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}),
	}
	require.NoError(t, service.BindingConfirmed(ctx, IdentitySubject(teamID, "U")))
	assert.True(t, posted)
}

func TestBindPromptService_RejectsInvalidOwnerBeforeEncryption(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	client, orgID, teamID := bindPromptDatabase(t)
	key := bindTestBackend{onEncrypt: func() { t.Fatal("encrypted without a verified owner") }}
	service := NewBindPromptService(client, key, log.NewLogger())
	wrongOrg := gid.New(orgID.TenantID(), coredata.OrganizationEntityType)
	foreignOrg := gid.New(gid.NewTenantID(), coredata.OrganizationEntityType)

	require.Error(t, service.RememberResponseURL(ctx, gid.Nil, teamID, "U", bindTestURL))
	require.Error(t, service.RememberResponseURL(ctx, wrongOrg, teamID, "U", bindTestURL))
	require.Error(t, service.RememberResponseURL(ctx, foreignOrg, teamID, "U", bindTestURL))
	require.Error(t, service.RememberResponseURL(ctx, orgID, uniqueSlackTeamID(t), "U", bindTestURL))
	execBindTest(t, client, `UPDATE slackbot_installations SET tenant_id = $2 WHERE team_id = $1`, teamID, foreignOrg.TenantID())
	require.Error(t, service.RememberResponseURL(ctx, orgID, teamID, "U", bindTestURL))
	assert.Nil(t, readBindCallback(t, client, teamID, "U"))
}

func TestBindPromptService_PreservesUnownedAndReassignedCallbacks(t *testing.T) {
	t.Parallel()

	for _, scenario := range []string{"legacy without owner", "wrong tenant", "disabled", "same tenant", "different tenant"} {
		t.Run(
			scenario,
			func(t *testing.T) {
				t.Parallel()

				ctx := t.Context()
				client, orgID, teamID := bindPromptDatabase(t)
				service := NewBindPromptService(client, testEncryptionKey(), log.NewLogger())

				if scenario == "legacy without owner" || scenario == "wrong tenant" {
					encrypted, err := cipher.Encrypt([]byte(bindTestURL), testEncryptionKey())
					require.NoError(t, err)

					var tenant, organization *string

					if scenario == "wrong tenant" {
						tenant = new(gid.NewTenantID().String())
						organization = new(orgID.String())
					}

					execBindTest(
						t,
						client,
						`INSERT INTO slackbot_bind_callbacks
						 (team_id, user_id, encrypted_response_url, created_at, expires_at, tenant_id, organization_id)
						 VALUES ($1, 'U', $2, NOW(), NOW() + INTERVAL '30 minutes', $3, $4)`,
						teamID,
						encrypted,
						tenant,
						organization,
					)
				} else {
					require.NoError(t, service.RememberResponseURL(ctx, orgID, teamID, "U", bindTestURL))
				}

				before := readBindCallback(t, client, teamID, "U")
				require.NotNil(t, before)

				switch scenario {
				case "disabled":
					execBindTest(t, client, `UPDATE slackbot_installations SET status = 'DISABLED' WHERE team_id = $1`, teamID)
				case "same tenant", "different tenant":
					tenant := orgID.TenantID()
					if scenario == "different tenant" {
						tenant = gid.NewTenantID()
					}

					_, _, orgID = newQueueTestOrganizationInTenant(t, tenant)
					execBindTest(t, client, `DELETE FROM slackbot_installations WHERE team_id = $1`, teamID)
					insertActiveInstallation(t, client, orgID, teamID, "UBOT")
				}

				service.encryptionKey = bindTestBackend{
					Backend:   bindTestKeyring(t),
					onEncrypt: func() {},
					onDecrypt: func() { t.Fatal("decrypted an unowned callback") },
				}
				require.NoError(t, service.BindingConfirmed(ctx, IdentitySubject(teamID, "U")))
				require.Error(t, service.RememberResponseURL(ctx, orgID, teamID, "U", bindTestURL+"-new"))
				assert.Equal(t, before, readBindCallback(t, client, teamID, "U"))

				if scenario != "disabled" {
					installations := newTestInstallationService(t, client, "")
					require.NoError(t, installations.DisableByTeamID(ctx, teamID, nil, []string{"UBOT"}))
					require.NoError(t, installations.Uninstall(ctx, coredata.NewScopeFromObjectID(orgID), orgID))
					assert.Equal(t, before, readBindCallback(t, client, teamID, "U"))
				}
			},
		)
	}
}

func TestBindPromptService_RejectsOwnerChangeDuringEncryption(t *testing.T) {
	t.Parallel()

	client, orgID, teamID := bindPromptDatabase(t)
	key := bindTestBackend{
		Backend: bindTestKeyring(t),
		onEncrypt: func() {
			execBindTest(t, client, `DELETE FROM slackbot_installations WHERE team_id = $1`, teamID)
		},
	}
	service := NewBindPromptService(client, key, log.NewLogger())
	require.Error(t, service.RememberResponseURL(t.Context(), orgID, teamID, "U", bindTestURL))
	assert.Nil(t, readBindCallback(t, client, teamID, "U"))
}

func TestBindPromptService_ConsumesOnlyVerifiedSnapshot(t *testing.T) {
	t.Parallel()

	for _, scenario := range []string{"expiry", "decryption failure", "ciphertext migration", "owner changed"} {
		t.Run(
			scenario,
			func(t *testing.T) {
				t.Parallel()

				ctx := t.Context()
				client, orgID, teamID := bindPromptDatabase(t)
				ring := bindTestKeyring(t)
				service := NewBindPromptService(client, ring, log.NewLogger())
				service.httpClient = &http.Client{
					Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
						t.Fatal("posted a stale callback")

						return nil, nil
					}),
				}
				require.NoError(t, service.RememberResponseURL(ctx, orgID, teamID, "U", bindTestURL))
				row := readBindCallback(t, client, teamID, "U")
				require.NotNil(t, row)
				assert.Equal(t, 30*time.Minute, row.expiresAt.Sub(row.createdAt))

				switch scenario {
				case "expiry":
					now := row.expiresAt.Add(time.Second)
					service.now = func() time.Time { return now }
					service.encryptionKey = bindTestBackend{onDecrypt: func() { t.Fatal("decrypted after expiry") }}
					row = nil
				case "decryption failure":
					service.encryptionKey = cipher.EncryptionKey{9}
				case "ciphertext migration":
					resealed, err := coredata.EncryptSecret(
						ctx,
						ring,
						orgID.TenantID(),
						&coredata.SlackBindResponse{ResponseURL: []byte(bindTestURL)},
					)
					require.NoError(t, err)

					row.ciphertext = resealed
					service.encryptionKey = bindTestBackend{
						Backend: ring,
						onDecrypt: func() {
							execBindTest(
								t,
								client,
								`UPDATE slackbot_bind_callbacks SET encrypted_response_url = $2 WHERE team_id = $1`,
								teamID,
								resealed,
							)
						},
					}
				case "owner changed":
					service.encryptionKey = bindTestBackend{
						Backend: ring,
						onDecrypt: func() {
							execBindTest(t, client, `DELETE FROM slackbot_installations WHERE team_id = $1`, teamID)
						},
					}
				}

				err := service.BindingConfirmed(ctx, IdentitySubject(teamID, "U"))
				if scenario == "decryption failure" {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}

				assert.Equal(t, row, readBindCallback(t, client, teamID, "U"))
			},
		)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
