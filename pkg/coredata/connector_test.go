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

package coredata_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.gearno.de/kit/pg"
	"go.probo.inc/probo/internal/test"
	"go.probo.inc/probo/pkg/connectorprotocol"
	"go.probo.inc/probo/pkg/coredata"
	"go.probo.inc/probo/pkg/crypto/cipher"
	"go.probo.inc/probo/pkg/gid"
)

func TestConnector_RejectsInvalidOwnerBeforeCrypto(t *testing.T) {
	t.Parallel()

	tenant := gid.NewTenantID()
	scope := coredata.NewScope(tenant, gid.Nil)
	id := gid.New(tenant, coredata.ConnectorEntityType)
	org := gid.New(tenant, coredata.OrganizationEntityType)

	for _, tc := range []struct {
		name  string
		scope coredata.Scoper
		id    gid.GID
		org   gid.GID
	}{
		{"missing scope", nil, id, org},
		{"unscoped", coredata.NewNoScope(), id, org},
		{"missing tenant", coredata.NewScope(gid.NilTenant, gid.Nil), gid.Nil, gid.Nil},
		{"other scope", coredata.NewScope(gid.NewTenantID(), gid.Nil), id, org},
		{"other connector tenant", scope, gid.New(gid.NewTenantID(), coredata.ConnectorEntityType), org},
		{"other organization tenant", scope, id, gid.New(gid.NewTenantID(), coredata.OrganizationEntityType)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := coredata.Connector{
				ID:                  tc.id,
				OrganizationID:      tc.org,
				Connection:          &connectorprotocol.OAuth2Connection{AccessToken: "token"},
				EncryptedConnection: []byte("sealed"),
			}

			// None of these calls should reach the backend or the database.
			assert.Error(t, c.Insert(t.Context(), nil, tc.scope, nil))
			assert.Error(t, c.Update(t.Context(), nil, tc.scope, nil))
			assert.Error(t, c.UpdateConnection(t.Context(), nil, tc.scope, nil))
			assert.Error(t, c.DecryptConnection(t.Context(), tc.scope, nil))
		})
	}
}

func TestConnector_ConnectionBoundToTenant(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	db := test.PGClient(t)
	scope, org := seedConnectorOrg(t, ctx, db)
	otherScope := coredata.NewScope(gid.NewTenantID(), gid.Nil)
	ring, err := cipher.NewKeyring(map[string]cipher.Backend{"v2": cipher.EncryptionKey{1}}, "v2")
	require.NoError(t, err)

	now := time.Now()
	c := coredata.Connector{
		ID:             gid.New(scope.GetTenantID(), coredata.ConnectorEntityType),
		OrganizationID: org,
		Provider:       coredata.ConnectorProviderAsana,
		Protocol:       coredata.ConnectorProtocolOAuth2,
		Connection:     &connectorprotocol.OAuth2Connection{AccessToken: "token"},
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	require.NoError(t, db.WithTx(ctx, func(ctx context.Context, tx pg.Tx) error {
		if err := c.Insert(ctx, tx, scope, ring); err != nil {
			return err
		}

		var loaded coredata.Connector
		if err := loaded.LoadByID(ctx, tx, scope, c.ID, ring); err != nil {
			return err
		}

		assert.Equal(t, c.Connection, loaded.Connection)

		var invalid coredata.Connector
		assert.Error(t, invalid.LoadByID(ctx, tx, coredata.NewNoScope(), c.ID, nil))

		// A different connector in this tenant can receive the ciphertext.
		loaded.ID = gid.New(scope.GetTenantID(), coredata.ConnectorEntityType)
		loaded.Connection = nil

		if err := loaded.DecryptConnection(ctx, scope, ring); err != nil {
			return err
		}

		assert.Equal(t, c.Connection, loaded.Connection)

		loaded.ID = gid.New(otherScope.GetTenantID(), coredata.ConnectorEntityType)
		loaded.OrganizationID = gid.New(otherScope.GetTenantID(), coredata.OrganizationEntityType)
		loaded.Connection = nil
		assert.Error(t, loaded.DecryptConnection(ctx, otherScope, ring))
		assert.Nil(t, loaded.Connection)

		wrongOrg := c
		wrongOrg.OrganizationID = gid.New(scope.GetTenantID(), coredata.OrganizationEntityType)
		assert.ErrorIs(t, wrongOrg.Update(ctx, tx, scope, nil), coredata.ErrResourceNotFound)
		assert.ErrorIs(t, wrongOrg.UpdateConnection(ctx, tx, scope, nil), coredata.ErrResourceNotFound)

		_, err := tx.Exec(ctx, `UPDATE connectors SET tenant_id = $1 WHERE id = $2`, otherScope.GetTenantID(), c.ID)
		if err != nil {
			return err
		}

		assert.Error(t, invalid.LoadByID(ctx, tx, scope, c.ID, nil))
		assert.Error(t, invalid.LoadByID(ctx, tx, otherScope, c.ID, nil))
		assert.Error(t, c.Update(ctx, tx, scope, nil))
		assert.Error(t, c.UpdateConnection(ctx, tx, scope, nil))

		return c.Delete(ctx, tx, otherScope)
	}))
}

func TestConnector_UpdateConnection(t *testing.T) {
	t.Parallel()

	client := test.PGClient(t)
	ctx := context.Background()
	scope, organizationID := seedConnectorOrg(t, ctx, client)

	var key cipher.EncryptionKey

	now := time.Now().UTC()
	cnnctr := &coredata.Connector{
		ID:             gid.New(scope.GetTenantID(), coredata.ConnectorEntityType),
		OrganizationID: organizationID,
		Provider:       coredata.ConnectorProviderPlanetScale,
		Protocol:       coredata.ConnectorProtocolOAuth2,
		Name:           "Acme PlanetScale",
		Connection: &connectorprotocol.OAuth2Connection{
			AccessToken:  "old-token",
			RefreshToken: "old-refresh",
			TokenType:    "Bearer",
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, cnnctr.SetSettings(coredata.PlanetScaleConnectorSettings{Organization: "acme"}))

	require.NoError(t, client.WithTx(ctx, func(ctx context.Context, tx pg.Tx) error {
		return cnnctr.Insert(ctx, tx, scope, key)
	}))

	cnnctr.Name = "stale name"
	require.NoError(t, cnnctr.SetSettings(coredata.PlanetScaleConnectorSettings{Organization: "stale"}))
	cnnctr.Connection = &connectorprotocol.OAuth2Connection{
		AccessToken:  "new-token",
		RefreshToken: "new-refresh",
		TokenType:    "Bearer",
	}
	cnnctr.UpdatedAt = now.Add(time.Minute)

	require.NoError(t, client.WithTx(ctx, func(ctx context.Context, tx pg.Tx) error {
		return cnnctr.UpdateConnection(ctx, tx, scope, key)
	}))

	loaded := &coredata.Connector{}

	require.NoError(t, client.WithConn(ctx, func(ctx context.Context, conn pg.Querier) error {
		return loaded.LoadByID(ctx, conn, scope, cnnctr.ID, key)
	}))

	conn, ok := loaded.Connection.(*connectorprotocol.OAuth2Connection)
	require.True(t, ok)
	assert.Equal(t, "new-token", conn.AccessToken)
	assert.Equal(t, "new-refresh", conn.RefreshToken)
	assert.Equal(t, "Acme PlanetScale", loaded.Name)

	settings, err := coredata.ConnectorSettings[coredata.PlanetScaleConnectorSettings](loaded)
	require.NoError(t, err)
	assert.Equal(t, "acme", settings.Organization)

	missing := &coredata.Connector{
		ID:             gid.New(scope.GetTenantID(), coredata.ConnectorEntityType),
		OrganizationID: organizationID,
		Connection:     cnnctr.Connection,
	}
	err = client.WithTx(ctx, func(ctx context.Context, tx pg.Tx) error {
		return missing.UpdateConnection(ctx, tx, scope, key)
	})
	require.ErrorIs(t, err, coredata.ErrResourceNotFound)
}
