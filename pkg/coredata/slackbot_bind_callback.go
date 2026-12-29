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
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"go.gearno.de/kit/pg"
	"go.probo.inc/probo/pkg/gid"
)

type (
	SlackBindResponse struct {
		ResponseURL []byte `cbor:"response_url"`
	}

	// SlackbotBindCallback is an owned callback. InstallationID comes from
	// the live installation, not from the callback or the Slack subject.
	SlackbotBindCallback struct {
		InstallationID       gid.GID      `db:"installation_id"`
		TenantID             gid.TenantID `db:"tenant_id"`
		OrganizationID       gid.GID      `db:"organization_id"`
		TeamID               string       `db:"team_id"`
		UserID               string       `db:"user_id"`
		EncryptedResponseURL []byte       `db:"encrypted_response_url"`
		ExpiresAt            time.Time    `db:"expires_at"`
		CreatedAt            time.Time    `db:"created_at"`
	}
)

func (s *SlackBindResponse) secretBytes() *[]byte { return &s.ResponseURL }

func (c *SlackbotBindCallback) validateOwner() error {
	if c.TeamID == "" || c.UserID == "" ||
		c.InstallationID.EntityType() != SlackbotInstallationEntityType ||
		c.OrganizationID.EntityType() != OrganizationEntityType {
		return errors.New("invalid Slack bind callback owner")
	}

	_, err := EncryptionTenant(NewScope(c.TenantID, gid.Nil), c.InstallationID, c.OrganizationID)

	return err
}

// Lock the installation only for the mutation, after the encryption backend
// has returned. A concurrent disable or uninstall must serialize with it.
const slackBindOwnerQuery = `
WITH owner AS (
	SELECT team_id, tenant_id, organization_id
	FROM slackbot_installations
	WHERE id = @installation_id
		AND team_id = @team_id
		AND tenant_id = @tenant_id
		AND organization_id = @organization_id
		AND status = @active
	FOR SHARE
)
`

func (c *SlackbotBindCallback) snapshotArgs() pgx.StrictNamedArgs {
	return pgx.StrictNamedArgs{
		"active":                 SlackbotInstallationStatusActive,
		"installation_id":        c.InstallationID,
		"tenant_id":              c.TenantID,
		"organization_id":        c.OrganizationID,
		"team_id":                c.TeamID,
		"user_id":                c.UserID,
		"encrypted_response_url": c.EncryptedResponseURL,
		"expires_at":             c.ExpiresAt,
		"created_at":             c.CreatedAt,
	}
}

func (c *SlackbotBindCallback) Upsert(ctx context.Context, conn pg.Querier) error {
	if err := c.validateOwner(); err != nil {
		return err
	}

	q := slackBindOwnerQuery + `
INSERT INTO slackbot_bind_callbacks (
	tenant_id,
	organization_id,
	team_id,
	user_id,
	encrypted_response_url,
	expires_at,
	created_at
)
SELECT
	tenant_id,
	organization_id,
	team_id,
	@user_id,
	@encrypted_response_url,
	@expires_at,
	@created_at
FROM owner
ON CONFLICT (team_id, user_id) DO UPDATE
SET
	tenant_id = EXCLUDED.tenant_id,
	organization_id = EXCLUDED.organization_id,
	encrypted_response_url = EXCLUDED.encrypted_response_url,
	expires_at = EXCLUDED.expires_at,
	created_at = EXCLUDED.created_at
WHERE slackbot_bind_callbacks.tenant_id = EXCLUDED.tenant_id
	AND slackbot_bind_callbacks.organization_id = EXCLUDED.organization_id
`

	tag, err := conn.Exec(ctx, q, c.snapshotArgs())
	if err != nil {
		return fmt.Errorf("cannot upsert Slackbot bind callback: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return ErrResourceNotFound
	}

	return nil
}

func (c *SlackbotBindCallback) LoadByTeamAndUser(
	ctx context.Context,
	conn pg.Querier,
	teamID string,
	userID string,
) error {
	q := `
SELECT
	i.id AS installation_id,
	i.tenant_id,
	i.organization_id,
	c.team_id,
	c.user_id,
	c.encrypted_response_url,
	c.expires_at,
	c.created_at
FROM slackbot_bind_callbacks c
JOIN slackbot_installations i
	ON i.team_id = c.team_id
	AND i.tenant_id = c.tenant_id
	AND i.organization_id = c.organization_id
WHERE c.team_id = @team_id
	AND c.user_id = @user_id
	AND i.status = @active
`

	rows, err := conn.Query(
		ctx,
		q,
		pgx.StrictNamedArgs{
			"active":  SlackbotInstallationStatusActive,
			"team_id": teamID,
			"user_id": userID,
		},
	)
	if err != nil {
		return fmt.Errorf("cannot query Slackbot bind callback: %w", err)
	}

	callback, err := pgx.CollectExactlyOneRow(
		rows,
		pgx.RowToStructByName[SlackbotBindCallback],
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrResourceNotFound
		}

		return fmt.Errorf("cannot collect Slackbot bind callback: %w", err)
	}

	if err := callback.validateOwner(); err != nil {
		return err
	}

	*c = callback

	return nil
}

// Consume succeeds once, and only if neither a newer prompt nor a ciphertext
// migration replaced the snapshot while it was being decrypted.
func (c *SlackbotBindCallback) Consume(ctx context.Context, conn pg.Querier) (bool, error) {
	if err := c.validateOwner(); err != nil {
		return false, err
	}

	q := slackBindOwnerQuery + `
DELETE FROM slackbot_bind_callbacks c
USING owner
WHERE c.team_id = owner.team_id
	AND c.tenant_id = owner.tenant_id
	AND c.organization_id = owner.organization_id
	AND c.user_id = @user_id
	AND c.encrypted_response_url = @encrypted_response_url
	AND c.expires_at = @expires_at
	AND c.created_at = @created_at
`

	tag, err := conn.Exec(ctx, q, c.snapshotArgs())
	if err != nil {
		return false, fmt.Errorf("cannot consume Slackbot bind callback: %w", err)
	}

	return tag.RowsAffected() == 1, nil
}

// Uninstall and workspace replacement lock the old installation before
// cleanup. It can be disabled, but must still own every callback we remove.
func DeleteSlackbotBindCallbacksByTeamID(
	ctx context.Context,
	conn pg.Querier,
	teamID string,
) error {
	_, err := conn.Exec(
		ctx,
		`
DELETE FROM slackbot_bind_callbacks c
USING slackbot_installations i
WHERE i.team_id = @team_id
	AND c.team_id = i.team_id
	AND c.tenant_id = i.tenant_id
	AND c.organization_id = i.organization_id
`,
		pgx.StrictNamedArgs{"team_id": teamID},
	)
	if err != nil {
		return fmt.Errorf("cannot delete Slackbot bind callbacks: %w", err)
	}

	return nil
}
