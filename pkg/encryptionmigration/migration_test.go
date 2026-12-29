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

package encryptionmigration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.gearno.de/kit/pg"
	"go.gearno.de/kit/worker"
	"go.probo.inc/probo/pkg/coredata"
	"go.probo.inc/probo/pkg/crypto/cipher"
)

const nextPrefix = "v2:"

type backend struct {
	writer    string
	wrongKey  bool
	onEncrypt func(cipher.FieldID)
	corrupt   string
	decrypts  int
}

func (b *backend) WriteKey() string { return b.writer }

func (b *backend) IsCurrent(data []byte) bool {
	return bytes.HasPrefix(data, []byte(nextPrefix)) == (b.writer == "v2")
}

func (b *backend) Encrypt(_ context.Context, fieldID cipher.FieldID, data []byte) ([]byte, error) {
	if b.onEncrypt != nil {
		b.onEncrypt(fieldID)
	}

	value := string(data)
	if value == b.corrupt {
		value = "wrong plaintext"
	}

	result := string(fieldID) + ":" + value
	if (b.writer == "v2") != b.wrongKey {
		result = nextPrefix + result
	}

	return []byte(result), nil
}

func (b *backend) Decrypt(_ context.Context, fieldID cipher.FieldID, data []byte) ([]byte, error) {
	b.decrypts++

	value, ok := bytes.CutPrefix(bytes.TrimPrefix(data, []byte(nextPrefix)), []byte(fieldID+":"))
	if !ok {
		return nil, fmt.Errorf("private error: %s", data)
	}

	return value, nil
}

// Give each test a private session and temporary tables
// so it cannot migrate another test's fixtures. The pool also detects nested acquires.
func database(t *testing.T) *pg.Client {
	t.Helper()

	dsn := os.Getenv("PROBO_TEST_PG_URL")
	if dsn == "" {
		dsn = "postgres://probod:probod@localhost:5432/probod_test"
	}

	cfg, err := pgx.ParseConfig(dsn)
	require.NoError(t, err)
	db, err := pg.NewClient(
		pg.WithAddr(net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port))),
		pg.WithDatabase(cfg.Database),
		pg.WithUser(cfg.User),
		pg.WithPassword(cfg.Password),
		pg.WithRegisterer(prometheus.NewRegistry()),
		pg.WithPoolSize(1),
	)
	require.NoError(t, err)
	t.Cleanup(db.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	err = db.WithConn(
		ctx,
		func(ctx context.Context, conn pg.Querier) error {
			_, err := conn.Exec(ctx, "SET search_path TO pg_temp")
			return err
		},
	)
	if err != nil && os.Getenv("PROBO_TEST_PG_URL") == "" {
		t.Skipf("local test database unavailable: %v", err)
	}

	require.NoError(t, err)
	exec(
		t,
		db,
		`
CREATE TEMP TABLE connectors (id text PRIMARY KEY, provider text, encrypted_connection bytea NOT NULL, settings jsonb);
CREATE TEMP TABLE certificates (id text PRIMARY KEY, encrypted_ssl_private_key bytea);
CREATE TEMP TABLE cached_certificates (domain text PRIMARY KEY, private_key_pem text NOT NULL);
INSERT INTO cached_certificates VALUES ('old.example.org', 'legacy cache fixture');
CREATE TEMP TABLE webhook_subscriptions (id text PRIMARY KEY, encrypted_signing_secret bytea NOT NULL);
CREATE TEMP TABLE slackbot_installations (id text PRIMARY KEY, encrypted_access_token bytea NOT NULL, encrypted_refresh_token bytea);
CREATE TEMP TABLE slackbot_bind_callbacks (team_id text, user_id text, encrypted_response_url bytea NOT NULL, PRIMARY KEY (team_id, user_id));
CREATE TEMP TABLE slackbot_interactive_commands (id text PRIMARY KEY, encrypted_payload bytea NOT NULL);
CREATE TEMP TABLE asana_webhook_handshakes (nonce text PRIMARY KEY, secret_ciphertext bytea NOT NULL);
CREATE TEMP TABLE audit_programs (id text PRIMARY KEY);
INSERT INTO audit_programs VALUES ('program');`,
	)

	for _, path := range []string{"migrations/20261229T163646Z.sql", "migrations/20261229T164523Z.sql"} {
		schema, err := coredata.Migrations.ReadFile(path)
		require.NoError(t, err)
		exec(t, db, strings.ReplaceAll(string(schema), "CREATE TABLE", "CREATE TEMP TABLE"))
	}

	check(t, db, `SELECT NOT EXISTS (SELECT FROM cached_certificates)`)

	return db
}

func exec(t *testing.T, db *pg.Client, query string, args ...any) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	err := db.WithConn(
		ctx,
		func(ctx context.Context, conn pg.Querier) error {
			_, err := conn.Exec(ctx, query, args...)
			return err
		},
	)
	require.NoError(t, err)
}

func check(t *testing.T, db *pg.Client, query string, args ...any) {
	t.Helper()

	var ok bool

	err := db.WithConn(
		t.Context(),
		func(ctx context.Context, conn pg.Querier) error {
			return conn.QueryRow(ctx, query, args...).Scan(&ok)
		},
	)
	require.NoError(t, err)
	assert.True(t, ok, query)
}

func encoded(value string) string {
	return base64.StdEncoding.EncodeToString([]byte("asana.webhook.secret:" + value))
}

func startMigration(t *testing.T, db *pg.Client, target string) {
	t.Helper()
	exec(t, db, `INSERT INTO encryption_migration (target) VALUES ($1)`, target)
}

// Advance the database clock between claims rather than sleeping. Recreate
// the handler for each page to exercise restart and replica handoff.
func runPass(t *testing.T, db *pg.Client, target Keyring) (Stats, error) {
	t.Helper()

	var total Stats

	for range 200 {
		exec(t, db, `UPDATE encryption_migration SET available_at = '-infinity'`)
		h := handler{db: db, target: target}
		task, err := h.Claim(t.Context())
		require.NoError(t, err)

		stats, done, err := h.process(t.Context(), task)
		total.Scanned += stats.Scanned
		total.Migrated += stats.Migrated

		total.Conflicts += stats.Conflicts
		if done || err != nil {
			return total, err
		}
	}

	t.Fatal("pass did not finish")

	return total, nil
}

func TestWorker_RequiresMatchingRequest(t *testing.T) {
	t.Parallel()
	db := database(t)
	ctx := t.Context()
	h := handler{db: db, target: &backend{writer: "v2"}}

	check(t, db, `SELECT NOT EXISTS (SELECT FROM encryption_migration)`)

	_, err := h.Claim(ctx)
	require.ErrorIs(t, err, worker.ErrNoTask)

	startMigration(t, db, "v1")
	exec(t, db, `UPDATE encryption_migration SET available_at = '-infinity', updated_at = '-infinity'`)

	_, err = h.Claim(ctx)
	require.ErrorIs(t, err, worker.ErrNoTask)
	check(t, db, `SELECT target = 'v1' AND updated_at = '-infinity' FROM encryption_migration`)

	err = db.WithConn(ctx, func(ctx context.Context, conn pg.Querier) error {
		_, err := conn.Exec(ctx, `INSERT INTO encryption_migration (target) VALUES ('v2')`)
		return err
	})

	var duplicate *pgconn.PgError

	require.ErrorAs(t, err, &duplicate)
	assert.Equal(t, "23505", duplicate.Code)

	exec(t, db, `DELETE FROM encryption_migration WHERE target = 'v1'`)
	startMigration(t, db, "v2")
	check(t, db, `SELECT source_index IS NULL AND updated_at IS NULL FROM encryption_migration`)

	task, err := h.Claim(ctx)
	require.NoError(t, err)
	check(t, db, `SELECT lease_id IS NOT NULL AND available_at > now() FROM encryption_migration`)
	require.NoError(t, h.Process(ctx, task))
	check(t, db, `SELECT target = 'v2' AND source_index = 1 AND lease_id IS NULL AND last_pass_at IS NULL FROM encryption_migration`)
}

func TestWorker_DeleteAndReinsertFencesClaims(t *testing.T) {
	t.Parallel()
	db := database(t)
	ctx := t.Context()
	h := handler{db: db, target: &backend{writer: "v2"}}
	exec(t, db, `INSERT INTO connectors VALUES ('a', 'ASANA', 'connector.connection:token', NULL)`)
	startMigration(t, db, "v2")

	stale, err := h.Claim(ctx)
	require.NoError(t, err)

	exec(t, db, `DELETE FROM encryption_migration WHERE target = 'v2'`)
	require.Error(t, h.Process(ctx, stale))
	_, err = h.Claim(ctx)
	require.ErrorIs(t, err, worker.ErrNoTask)

	startMigration(t, db, "v2")

	current, err := h.Claim(ctx)
	require.NoError(t, err)
	require.Error(t, h.Process(ctx, stale))
	check(t, db, `SELECT encrypted_connection = 'connector.connection:token' FROM connectors`)
	require.NoError(t, h.Process(ctx, current))
	check(t, db, `SELECT encrypted_connection = 'v2:connector.connection:token' FROM connectors`)
}

func TestWorker_StopFencesPurgeAndCheckpoint(t *testing.T) {
	t.Parallel()
	db := database(t)
	ctx := t.Context()
	h := handler{db: db, target: &backend{writer: "v2"}}
	exec(t, db, `INSERT INTO cached_certificates VALUES ('example.org', 'sensitive')`)
	exec(t, db, `INSERT INTO encryption_migration (target, source_index) VALUES ('v2', $1)`, len(sources))

	stale, err := h.Claim(ctx)
	require.NoError(t, err)
	exec(t, db, `DELETE FROM encryption_migration WHERE target = 'v2'`)
	startMigration(t, db, "v1")
	other := handler{db: db, target: &backend{writer: "v1"}}
	current, err := other.Claim(ctx)
	require.NoError(t, err)
	assert.Zero(t, current.source)
	require.Error(t, h.Process(ctx, stale))
	check(t, db, `SELECT COUNT(*) = 1 FROM cached_certificates`)
	require.NoError(t, other.Process(ctx, current))
	check(t, db, `SELECT target = 'v1' AND source_index = 1 FROM encryption_migration`)
}

func TestWorker_LeaseFencesExpiredClaims(t *testing.T) {
	t.Parallel()
	db := database(t)
	startMigration(t, db, "v2")
	ctx := t.Context()
	exec(t, db, `INSERT INTO connectors VALUES ('a', 'ASANA', 'connector.connection:token', NULL)`)
	h := handler{db: db, target: &backend{writer: "v2"}}
	stale, err := h.Claim(ctx)
	require.NoError(t, err)
	_, err = h.Claim(ctx)
	require.ErrorIs(t, err, worker.ErrNoTask)
	exec(t, db, `UPDATE encryption_migration SET available_at = '-infinity'`)
	other := handler{db: db, target: &backend{writer: "v1"}}
	_, err = other.Claim(ctx)
	require.ErrorIs(t, err, worker.ErrNoTask)
	current, err := h.Claim(ctx)
	require.NoError(t, err)
	require.Error(t, h.Process(ctx, stale))
	check(t, db, `SELECT encrypted_connection = 'connector.connection:token' FROM connectors`)
	require.NoError(t, h.Process(ctx, current))
	check(t, db, `SELECT encrypted_connection = 'v2:connector.connection:token' FROM connectors`)

	_, err = h.Claim(ctx)
	assert.ErrorIs(t, err, worker.ErrNoTask)
}

func TestWorker_BoundsAndResumes(t *testing.T) {
	t.Parallel()
	db := database(t)
	startMigration(t, db, "v2")
	exec(t, db, `INSERT INTO connectors SELECT i::text, 'ASANA', 'connector.connection:token', NULL FROM generate_series(1, 100) i`)
	h := handler{db: db, target: &backend{writer: "v2"}}
	task, err := h.Claim(t.Context())
	require.NoError(t, err)
	require.NoError(t, h.Process(t.Context(), task))
	check(t, db, `SELECT count(*) = $1 FROM connectors WHERE encrypted_connection = 'v2:connector.connection:token'`, batchSize)
	stats, err := runPass(t, db, h.target)
	require.NoError(t, err)
	assert.Equal(t, 100-batchSize, stats.Scanned)
	assert.Equal(t, stats.Scanned, stats.Migrated)
}

func TestWorker_RotateAndRetireKeys(t *testing.T) {
	t.Parallel()

	type request struct {
		KeyID             string `json:"KeyId"`
		EncryptionContext map[string]string
		CiphertextBlob    []byte
		Plaintext         []byte
	}

	var mu sync.Mutex

	records := make(map[string]request)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input request
		if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&input)) {
			return
		}

		mu.Lock()
		defer mu.Unlock()

		output := request{KeyID: input.KeyID}

		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.Encrypt":
			assert.LessOrEqual(t, len(input.Plaintext), 4096)
			key := fmt.Sprint(len(records))
			records[key] = input
			output.CiphertextBlob = []byte(key)
		case "TrentService.Decrypt":
			original := records[string(input.CiphertextBlob)]
			if input.KeyID != original.KeyID || !maps.Equal(input.EncryptionContext, original.EncryptionContext) {
				http.Error(w, "unexpected key or context", http.StatusBadRequest)
				return
			}

			output.Plaintext = original.Plaintext
		default:
			t.Errorf("unexpected KMS operation")
		}

		assert.NoError(t, json.NewEncoder(w).Encode(output))
	}))
	t.Cleanup(server.Close)
	client := kms.New(kms.Options{
		Region: "eu-west-1", BaseEndpoint: &server.URL,
		Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""), RetryMaxAttempts: 1,
	})

	const prefix = "arn:aws:kms:eu-west-1:123456789012:key/"

	old := cipher.EncryptionKey{1}
	keys := map[string]cipher.Backend{
		"v1": old,
		"v2": cipher.NewKMS(client, prefix+"12345678-1234-1234-1234-123456789012"),
		"v3": cipher.NewKMS(client, prefix+"12345678-1234-1234-1234-123456789013"),
		"v4": cipher.EncryptionKey{4},
	}
	db := database(t)
	ctx := t.Context()
	plain := bytes.Repeat([]byte("fixture"), 2000)
	legacy, err := cipher.Encrypt(plain, old)
	require.NoError(t, err)
	exec(t, db, `INSERT INTO slackbot_interactive_commands VALUES ('payload', $1)`, legacy)

	token := []byte("calendar-feed-token")
	tokenHash := fmt.Sprintf("%x", sha256.Sum256(token))
	createdAt := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	expiresAt := createdAt.AddDate(1, 0, 0)
	// The standalone calendar implementation writes untagged local AES.
	encryptedToken, err := cipher.Encrypt(token, old)
	require.NoError(t, err)
	exec(
		t,
		db,
		`INSERT INTO audit_program_calendar_feeds (token_hash, audit_program_id, encrypted_token, expires_at, created_at)
VALUES ($1, 'program', $2, $3, $4)`,
		tokenHash,
		encryptedToken,
		expiresAt,
		createdAt,
	)

	// Both remote and local keys can rotate independently. Only the current
	// key must be necessary after each successful pass, including reversal.
	for _, writer := range []string{"v2", "v3", "v4", "v1"} {
		ring, err := cipher.NewKeyring(keys, writer)
		require.NoError(t, err)
		startMigration(t, db, writer)
		stats, err := runPass(t, db, ring)
		require.NoError(t, err)
		exec(t, db, `DELETE FROM encryption_migration WHERE target = $1`, writer)
		assert.Equal(t, Stats{Scanned: 2, Migrated: 2}, stats)

		only, err := cipher.NewKeyring(map[string]cipher.Backend{writer: keys[writer]}, writer)
		require.NoError(t, err)

		var sealed []byte

		require.NoError(t, db.WithConn(ctx, func(ctx context.Context, conn pg.Querier) error {
			return conn.QueryRow(ctx, `SELECT encrypted_payload FROM slackbot_interactive_commands`).Scan(&sealed)
		}))
		assert.True(t, only.IsCurrent(sealed))
		got, err := only.Decrypt(ctx, cipher.FieldSlackInteractivePayload, sealed)
		require.NoError(t, err)
		assert.Equal(t, plain, got)

		err = db.WithConn(
			ctx,
			func(ctx context.Context, conn pg.Querier) error {
				return conn.QueryRow(
					ctx,
					`SELECT encrypted_token FROM audit_program_calendar_feeds
WHERE token_hash = $1 AND audit_program_id = 'program' AND expires_at = $2 AND created_at = $3`,
					tokenHash,
					expiresAt,
					createdAt,
				).Scan(&encryptedToken)
			},
		)
		require.NoError(t, err)
		assert.True(t, only.IsCurrent(encryptedToken))
		got, err = only.Decrypt(ctx, cipher.FieldAuditProgramCalendarFeedToken, encryptedToken)
		require.NoError(t, err)
		assert.Equal(t, token, got)
	}
}

func TestWorker_PurgesLegacyPlaintextCacheInBatches(t *testing.T) {
	t.Parallel()
	db := database(t)
	exec(t, db, `INSERT INTO cached_certificates SELECT i::text, 'sensitive' FROM generate_series(1, $1::int) i`, batchSize+1)

	target := &backend{writer: "v2"}

	check(t, db, `SELECT COUNT(*) = $1 FROM cached_certificates`, batchSize+1)
	exec(t, db, `INSERT INTO encryption_migration (target, source_index) VALUES ('v2', $1)`, len(sources)-1)
	h := handler{db: db, target: target}
	task, err := h.Claim(t.Context())
	require.NoError(t, err)
	require.NoError(t, h.Process(t.Context(), task))
	check(t, db, `SELECT COUNT(*) = 1 FROM cached_certificates`)
	check(t, db, `SELECT last_pass_at IS NULL FROM encryption_migration`)

	_, err = runPass(t, db, target)
	require.NoError(t, err)
	check(t, db, `SELECT COUNT(*) = 0 FROM cached_certificates`)
	check(t, db, `SELECT source_index = 0 AND last_pass_at IS NOT NULL AND available_at > now() FROM encryption_migration`)
}

func TestSources_FieldIDs(t *testing.T) {
	t.Parallel()

	// The cursor persists the source index. Field IDs authenticate the data
	// independently of the SQL names, including both copies of Asana secrets.
	want := []struct{ name, fieldID string }{
		{"connectors.encrypted_connection", "connector.connection"},
		{"certificates.encrypted_ssl_private_key", "certificate.private_key"},
		{"webhook_subscriptions.encrypted_signing_secret", "webhook.signing_secret"},
		{"slackbot_installations.encrypted_access_token", "slack.installation.access_token"},
		{"slackbot_installations.encrypted_refresh_token", "slack.installation.refresh_token"},
		{"slackbot_bind_callbacks.encrypted_response_url", "slack.bind.response_url"},
		{"slackbot_interactive_commands.encrypted_payload", "slack.interactive_command.payload"},
		{"asana_webhook_handshakes.secret_ciphertext", "asana.webhook.secret"},
		{"connectors.settings.webhooks.secret", "asana.webhook.secret"},
		{"audit_program_calendar_feeds.encrypted_token", "audit_program.calendar_feed.token"},
	}
	require.Len(t, sources, len(want))

	for i, src := range sources {
		assert.Equal(t, want[i].name, src.name)
		assert.Equal(t, want[i].fieldID, string(src.fieldID), src.name)
	}
}

func TestWorker_MigrateAndRollBack(t *testing.T) {
	t.Parallel()
	db := database(t)
	startMigration(t, db, "v2")
	exec(
		t,
		db,
		`
INSERT INTO connectors VALUES ('other', 'SLACK', '', '{"webhooks":{"42":{"secret":"not base64"}}}');
INSERT INTO certificates VALUES ('a', NULL), ('b', 'certificate.private_key:key');
INSERT INTO webhook_subscriptions VALUES ('a', 'webhook.signing_secret:signature');
INSERT INTO slackbot_installations VALUES ('a', 'slack.installation.access_token:first', NULL), ('b', 'slack.installation.access_token:second', 'slack.installation.refresh_token:refresh');
INSERT INTO slackbot_bind_callbacks SELECT 'team', i::text, 'slack.bind.response_url:url' FROM generate_series(1, 257) AS i;
INSERT INTO slackbot_bind_callbacks VALUES ('team2', '1', 'slack.bind.response_url:another');
INSERT INTO slackbot_interactive_commands VALUES ('a', 'slack.interactive_command.payload:payload');
INSERT INTO asana_webhook_handshakes VALUES ('reserved', ''), ('active', 'asana.webhook.secret:handshake');`,
	)

	settings := fmt.Sprintf(
		`{"future":9007199254740993,"webhooks":{"1":{"secret":"%s","nonce":"n","new":[1,2]},"2":{"secret":"%s"},"3":{"secret":""}}}`,
		encoded("one"),
		encoded("two"),
	)
	exec(t, db, `INSERT INTO connectors VALUES ('a', 'ASANA', 'connector.connection:token', $1)`, settings)

	const count = 268

	target := &backend{writer: "v2"}
	stats, err := runPass(t, db, target)
	require.NoError(t, err)
	assert.Equal(t, Stats{Scanned: count, Migrated: count}, stats)
	assert.Equal(t, 2*count, target.decrypts, "decrypt each original and its replacement")

	stats, err = runPass(t, db, target)
	require.NoError(t, err)
	assert.Equal(t, Stats{Scanned: count}, stats)
	assert.Equal(t, 2*count, target.decrypts, "skip values already marked with the writer")

	exec(t, db, `DELETE FROM encryption_migration WHERE target = 'v2'`)
	startMigration(t, db, "v1")
	stats, err = runPass(t, db, &backend{writer: "v1"})
	require.NoError(t, err)
	assert.Equal(t, Stats{Scanned: count, Migrated: count}, stats)
	check(t, db, `SELECT settings = $1::jsonb AND encrypted_connection = 'connector.connection:token' FROM connectors WHERE id='a'`, settings)
	check(t, db, `SELECT encrypted_refresh_token IS NULL FROM slackbot_installations WHERE id='a'`)
	check(t, db, `SELECT secret_ciphertext = '' FROM asana_webhook_handshakes WHERE nonce='reserved'`)
	check(t, db, `SELECT encrypted_response_url = 'slack.bind.response_url:another' FROM slackbot_bind_callbacks WHERE team_id='team2'`)
}

func TestRun_ConcurrentUpdates(t *testing.T) {
	t.Parallel()
	db := database(t)
	startMigration(t, db, "v2")
	exec(
		t,
		db,
		`INSERT INTO connectors VALUES ('a', 'ASANA', 'connector.connection:old', $1)`,
		fmt.Sprintf(`{"webhooks":{"1":{"secret":"%s"},"2":{"secret":"%s"}}}`, encoded("old"), encoded("unchanged")),
	)

	target := &backend{
		writer: "v2",
		onEncrypt: func(fieldID cipher.FieldID) {
			switch fieldID {
			case cipher.FieldConnectorConnection:
				exec(t, db, `UPDATE connectors SET encrypted_connection = 'connector.connection:new'`)
			case cipher.FieldAsanaWebhookSecret:
				exec(
					t,
					db,
					`UPDATE connectors SET settings = jsonb_set(settings, '{webhooks,1,secret}', to_jsonb($1::text)) || '{"concurrent":true}'`,
					encoded("new"),
				)
			}
		},
	}
	stats, err := runPass(t, db, target)
	require.NoError(t, err)
	assert.Equal(t, Stats{Scanned: 3, Migrated: 1, Conflicts: 2}, stats)
	check(
		t,
		db,
		`SELECT encrypted_connection = 'connector.connection:new' AND settings->>'concurrent' = 'true' AND settings#>>'{webhooks,1,secret}' = $1 FROM connectors`,
		encoded("new"),
	)

	target.onEncrypt = nil
	stats, err = runPass(t, db, target)
	require.NoError(t, err)
	assert.Equal(t, Stats{Scanned: 3, Migrated: 2}, stats)
	check(t, db, `SELECT encrypted_connection = 'v2:connector.connection:new' FROM connectors`)
}

func TestRun_RejectCorruptReplacementAndResume(t *testing.T) {
	t.Parallel()
	db := database(t)
	startMigration(t, db, "v2")
	exec(t, db, `INSERT INTO certificates VALUES ('a', 'certificate.private_key:first'), ('b', 'certificate.private_key:sensitive')`)

	target := &backend{writer: "v2", corrupt: "sensitive"}
	stats, err := runPass(t, db, target)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "sensitive")
	assert.Equal(t, Stats{Scanned: 2, Migrated: 1}, stats)
	check(t, db, `SELECT encrypted_ssl_private_key = 'certificate.private_key:sensitive' FROM certificates WHERE id='b'`)

	target.corrupt = ""
	stats, err = runPass(t, db, target)
	require.NoError(t, err)
	assert.Equal(t, Stats{Scanned: 2, Migrated: 1}, stats)
}

func TestRun_RejectWrongWriterFormat(t *testing.T) {
	t.Parallel()
	db := database(t)
	startMigration(t, db, "v2")
	exec(t, db, `INSERT INTO certificates VALUES ('a', 'certificate.private_key:old')`)
	stats, err := runPass(t, db, &backend{writer: "v2", wrongKey: true})
	require.Error(t, err)
	assert.Equal(t, Stats{Scanned: 1}, stats)
	check(t, db, `SELECT encrypted_ssl_private_key = 'certificate.private_key:old' FROM certificates`)
}

func TestRun_RejectInvalidAsanaSecret(t *testing.T) {
	t.Parallel()
	db := database(t)
	startMigration(t, db, "v2")
	exec(t, db, `INSERT INTO connectors VALUES ('a', 'ASANA', '', '{"webhooks":{"1":{"secret":"sensitive!"}}}')`)
	_, err := runPass(t, db, &backend{writer: "v2"})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "sensitive")
	check(t, db, `SELECT settings#>>'{webhooks,1,secret}' = 'sensitive!' FROM connectors`)
}
