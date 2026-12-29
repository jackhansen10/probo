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
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"go.gearno.de/kit/log"
	"go.gearno.de/kit/pg"
	"go.gearno.de/kit/worker"
)

type (
	handler struct {
		db     *pg.Client
		target Keyring
		logger *log.Logger
	}

	cursor struct {
		id, sub *string
	}

	claim struct {
		cursor
		generation int64
		source     int
	}
)

func NewWorker(db *pg.Client, target Keyring, logger *log.Logger, opts ...worker.Option) *worker.Worker[claim] {
	h := &handler{db: db, target: target, logger: logger}

	opts = append(opts, worker.WithMaxConcurrency(1), worker.WithInterval(time.Second))

	return worker.New("encryption-migration", h, logger, opts...)
}

// Claim a single page globally. A crashed or failed worker leaves its cursor
// unchanged and the lease becomes claimable again after two minutes. Switching
// direction starts a fresh scan and requires the previous worker to be quiet.
func (h *handler) Claim(ctx context.Context) (claim, error) {
	const query = `
UPDATE encryption_migration
SET target = $1,
    generation = generation + 1,
    source_index = CASE WHEN target = $1 THEN source_index ELSE 0 END,
    last_id = CASE WHEN target = $1 THEN last_id END,
    last_sub = CASE WHEN target = $1 THEN last_sub END,
    available_at = now() + interval '2 minutes',
    updated_at = now()
WHERE singleton IN (
    SELECT singleton FROM encryption_migration
    WHERE available_at <= now()
        AND (target = $1 OR updated_at <= now() - interval '2 minutes')
    FOR UPDATE SKIP LOCKED
)
RETURNING generation, source_index, last_id, last_sub`

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var task claim

	err := h.db.WithTx(ctx, func(ctx context.Context, tx pg.Tx) error {
		return tx.QueryRow(ctx, query, h.target.WriteKey()).Scan(&task.generation, &task.source, &task.id, &task.sub)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return claim{}, worker.ErrNoTask
	}

	if err != nil {
		return claim{}, fmt.Errorf("cannot claim encryption migration: %w", err)
	}

	return task, nil
}

// Recheck ownership inside every write transaction. A paused process must
// never commit a stale replacement after a takeover, even on rollback.
func (c claim) lock(ctx context.Context, tx pg.Tx) error {
	const query = `
SELECT generation FROM encryption_migration
WHERE generation = $1 AND available_at > clock_timestamp()
FOR UPDATE`

	if err := tx.QueryRow(ctx, query, c.generation).Scan(&c.generation); err != nil {
		return fmt.Errorf("cannot confirm encryption migration lease: %w", err)
	}

	return nil
}

func (h *handler) Process(ctx context.Context, task claim) error {
	stats, done, err := h.process(ctx, task)
	if h.logger != nil && (done || stats.Conflicts > 0 || stats.Migrated > 0) {
		h.logger.InfoCtx(ctx, "encryption migration batch",
			log.Int("scanned", stats.Scanned),
			log.Int("migrated", stats.Migrated),
			log.Int("conflicts", stats.Conflicts),
			log.Bool("pass_complete", done && err == nil),
		)
	}

	return err
}

func (h *handler) process(ctx context.Context, task claim) (Stats, bool, error) {
	// The polling kit detaches in-flight contexts on shutdown. Bound the
	// whole page, not just each individual request to a remote provider.
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	if task.source < 0 || task.source > len(sources) {
		return Stats{}, false, errors.New("invalid encryption migration cursor")
	}

	m := migration{db: h.db, target: h.target, claim: &task}
	if task.source < len(sources) {
		src := sources[task.source]

		more, err := m.page(ctx, src)
		if err != nil {
			return m.stats, false, fmt.Errorf("cannot migrate %s: %w", src.name, err)
		}

		if !more {
			task.source++
			task.cursor = cursor{}
		}
	}

	var done bool

	err := h.db.WithTx(ctx, func(ctx context.Context, tx pg.Tx) error {
		if err := task.lock(ctx, tx); err != nil {
			return err
		}

		if task.source == len(sources) {
			// Old replicas could have repopulated this plaintext cache during
			// the initial deployment. Only encrypted certificates are authoritative.
			const purge = `
DELETE FROM cached_certificates
WHERE domain IN (SELECT domain FROM cached_certificates ORDER BY domain LIMIT $1)`

			result, err := tx.Exec(ctx, purge, batchSize)
			if err != nil {
				return errors.New("cannot purge cached_certificates")
			}

			if result.RowsAffected() < batchSize {
				task.source = 0
				done = true
			}
		}

		// Invalidate the claim immediately and pace the cluster as a whole.
		// Repeat passes catch CAS conflicts and writes behind the cursor.
		const checkpoint = `
UPDATE encryption_migration
SET generation = generation + 1, source_index = $1, last_id = $2, last_sub = $3,
    available_at = now() + CASE WHEN $4 THEN interval '2 minutes' ELSE interval '1 second' END,
    updated_at = now()
WHERE singleton`

		_, err := tx.Exec(ctx, checkpoint, task.source, task.id, task.sub, done)

		return err
	})
	if err != nil {
		return m.stats, false, fmt.Errorf("cannot checkpoint encryption migration: %w", err)
	}

	return m.stats, done, nil
}
