-- Copyright (c) 2026 Probo Inc <hello@probo.com>.
--
-- Permission is hereby granted, free of charge, to any person obtaining a copy
-- of this software and associated documentation files (the "Software"), to deal
-- in the Software without restriction, including without limitation the rights
-- to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
-- copies of the Software, and to permit persons to whom the Software is
-- furnished to do so, subject to the following conditions:
--
-- The above copyright notice and this permission notice shall be included in
-- all copies or substantial portions of the Software.
--
-- THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
-- IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
-- FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
-- AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
-- LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
-- OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
-- SOFTWARE.

-- Neither the original placeholder nor a config-driven checkpoint is an
-- operator request. Keep already migrated ciphertext; a new scan skips it.
LOCK TABLE encryption_migration IN ACCESS EXCLUSIVE MODE;
DELETE FROM encryption_migration;

-- Operators insert only a logical key ID. The first matching worker sets
-- the cursor and takes a fresh lease, including after a delete/reinsert.
ALTER TABLE encryption_migration
    DROP COLUMN singleton,
    ADD COLUMN singleton BOOLEAN GENERATED ALWAYS AS (TRUE) STORED PRIMARY KEY,
    ALTER COLUMN target TYPE TEXT COLLATE "C",
    ADD CHECK (target ~ '^[A-Za-z0-9_.-]{1,64}$'),
    DROP COLUMN generation,
    ADD COLUMN lease_id UUID,
    ALTER COLUMN source_index DROP NOT NULL,
    ALTER COLUMN available_at DROP NOT NULL,
    ALTER COLUMN updated_at DROP NOT NULL,
    ADD COLUMN last_pass_at TIMESTAMPTZ;
