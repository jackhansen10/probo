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

// Package encryptionmigration moves stored application ciphertext between backends.
package encryptionmigration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"go.gearno.de/kit/pg"
	"go.probo.inc/probo/pkg/crypto/cipher"
)

const batchSize = 8

type (
	// Keyring identifies the writer without exposing the underlying providers.
	Keyring interface {
		cipher.Backend
		WriteKey() string
		IsCurrent([]byte) bool
	}

	// Stats counts individual ciphertexts, not rows. Conflicts count skipped
	// conditional writes.
	Stats struct {
		Scanned, Migrated, Conflicts int
	}

	source struct {
		name       string
		fieldID    cipher.FieldID
		selectSQL  string
		updateSQL  string
		jsonSecret bool
		allowEmpty bool
	}

	record struct {
		ID   string
		Sub  string
		Data []byte
	}

	migration struct {
		db     *pg.Client
		target Keyring
		claim  *claim
		stats  Stats
	}
)

func column(table, key, subkey, columnName string, fieldID cipher.FieldID, allowEmpty bool) source {
	if subkey == "" {
		subkey = "''::text"
	}

	return source{
		name:       table + "." + columnName,
		fieldID:    fieldID,
		allowEmpty: allowEmpty,
		selectSQL: fmt.Sprintf(
			`SELECT %s AS id, %s AS sub, %s AS data FROM %s`,
			key,
			subkey,
			columnName,
			table,
		),
		updateSQL: fmt.Sprintf(
			`UPDATE %[1]s SET %[2]s = @new WHERE (%[3]s, %[4]s) = (@id, @sub) AND %[2]s = @old`,
			table,
			columnName,
			key,
			subkey,
		),
	}
}

var sources = []source{
	column("connectors", "id", "", "encrypted_connection", cipher.FieldConnectorConnection, true),
	column("certificates", "id", "", "encrypted_ssl_private_key", cipher.FieldCertificatePrivateKey, true),
	column("webhook_subscriptions", "id", "", "encrypted_signing_secret", cipher.FieldWebhookSigningSecret, false),
	column("slackbot_installations", "id", "", "encrypted_access_token", cipher.FieldSlackAccessToken, false),
	column("slackbot_installations", "id", "", "encrypted_refresh_token", cipher.FieldSlackRefreshToken, true),
	column("slackbot_bind_callbacks", "team_id", "user_id", "encrypted_response_url", cipher.FieldSlackBindResponseURL, false),
	column("slackbot_interactive_commands", "id", "", "encrypted_payload", cipher.FieldSlackInteractivePayload, false),
	column("asana_webhook_handshakes", "nonce", "", "secret_ciphertext", cipher.FieldAsanaWebhookSecret, true),
	{
		name:       "connectors.settings.webhooks.secret",
		fieldID:    cipher.FieldAsanaWebhookSecret,
		jsonSecret: true,
		selectSQL: `
SELECT id, hook.key AS sub, hook.value -> 'secret' AS data
FROM connectors
CROSS JOIN LATERAL jsonb_each(NULLIF(settings -> 'webhooks', 'null'::jsonb)) AS hook
WHERE provider = 'ASANA' AND hook.value ->> 'secret' <> ''`,
		updateSQL: `
UPDATE connectors
SET settings = jsonb_set(settings, ARRAY['webhooks', @sub::text, 'secret'], @new::jsonb, false)
WHERE id = @id AND provider = 'ASANA'
    AND settings #> ARRAY['webhooks', @sub::text, 'secret'] = @old::jsonb`,
	},
	column("audit_program_calendar_feeds", "token_hash", "", "encrypted_token", cipher.FieldAuditProgramCalendarFeedToken, false),
}

func (m *migration) page(ctx context.Context, src source) (bool, error) {
	query := fmt.Sprintf(
		`SELECT id, sub, data FROM (%s) AS secrets
WHERE (id, sub) >= (@id, @sub) AND (@first OR (id, sub) <> (@id, @sub))
ORDER BY id, sub LIMIT @limit`,
		src.selectSQL,
	)

	args := pgx.StrictNamedArgs{"id": "", "sub": "", "first": m.claim.id == nil, "limit": batchSize}
	if m.claim.id != nil {
		args["id"], args["sub"] = m.claim.id, m.claim.sub
	}

	var batch []record

	err := m.db.WithConn(
		ctx,
		func(ctx context.Context, conn pg.Querier) error {
			rows, err := conn.Query(ctx, query, args)
			if err != nil {
				return err
			}

			batch, err = pgx.CollectRows(rows, pgx.RowToStructByPos[record])

			return err
		},
	)
	if err != nil {
		return false, errors.New("cannot read ciphertext batch")
	}

	for _, row := range batch {
		if len(row.Data) == 0 && src.allowEmpty {
			continue
		}

		m.stats.Scanned++
		if err := m.process(ctx, src, row); err != nil {
			return false, fmt.Errorf("cannot process ciphertext %d: %w", m.stats.Scanned, err)
		}
	}

	if len(batch) < batchSize {
		return false, nil
	}

	last := batch[len(batch)-1]
	m.claim.id, m.claim.sub = &last.ID, &last.Sub

	return true, nil
}

func (m *migration) process(ctx context.Context, src source, row record) error {
	data := row.Data

	if src.jsonSecret {
		// Keep the original JSON string for the compare-and-swap, even for
		// non-canonical base64 encodings.
		var decoded []byte
		if len(data) == 0 || data[0] != '"' || json.Unmarshal(data, &decoded) != nil || len(decoded) == 0 {
			return errors.New("cannot decode webhook secret")
		}

		data = decoded
	}

	if m.target.IsCurrent(data) {
		return nil
	}

	plain, err := m.target.Decrypt(ctx, src.fieldID, data)
	if err != nil {
		return errors.New("cannot decrypt stored value")
	}
	defer clear(plain)

	next, err := m.target.Encrypt(ctx, src.fieldID, plain)
	if err != nil {
		return errors.New("cannot encrypt replacement")
	}

	if len(next) == 0 || !m.target.IsCurrent(next) {
		return errors.New("cannot migrate to unexpected ciphertext format")
	}

	verified, err := m.target.Decrypt(ctx, src.fieldID, next)
	defer clear(verified)

	if err != nil || !bytes.Equal(plain, verified) {
		return errors.New("cannot verify replacement plaintext")
	}

	if src.jsonSecret {
		next, err = json.Marshal(next)
		if err != nil {
			return errors.New("cannot encode webhook secret")
		}
	}

	return m.replace(ctx, src, row, next)
}

func (m *migration) replace(ctx context.Context, src source, row record, next []byte) error {
	args := pgx.StrictNamedArgs{"id": row.ID, "sub": row.Sub, "old": row.Data, "new": next}

	var updated bool

	err := m.db.WithTx(
		ctx,
		func(ctx context.Context, tx pg.Tx) error {
			if err := m.claim.lock(ctx, tx, m.target.WriteKey()); err != nil {
				return err
			}

			result, err := tx.Exec(ctx, src.updateSQL, args)
			updated = result.RowsAffected() == 1

			return err
		},
	)
	if err != nil {
		return errors.New("cannot write replacement")
	}

	if updated {
		m.stats.Migrated++
	} else {
		m.stats.Conflicts++
	}

	return nil
}
