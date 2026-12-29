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

-- Only certificates.encrypted_ssl_private_key is authoritative. Keep the
-- cache table available to older replicas during the rolling upgrade.
DELETE FROM cached_certificates;

-- Existing callbacks have no durable owner. A workspace can be reinstalled
-- elsewhere, so do not backfill from the current installation.
ALTER TABLE slackbot_bind_callbacks
    ADD COLUMN tenant_id TEXT,
    ADD COLUMN organization_id TEXT,
    ADD CONSTRAINT slackbot_bind_callbacks_owner_pair
        CHECK ((tenant_id IS NULL) = (organization_id IS NULL));

-- Match PayloadTenant before queue mutations, including retention. Released
-- commands can have a global ID but must still have a verifiable owner.
-- GID types: organization = 0, interactive command = 122. AAAAAAAAAAA is
-- the zero tenant. Resolve GID helpers even when restoring partial indexes.
CREATE FUNCTION slackbot_encryption_owner_valid(tenant TEXT, organization TEXT, command_id TEXT DEFAULT NULL)
RETURNS BOOLEAN LANGUAGE plpgsql IMMUTABLE SET search_path FROM CURRENT AS $$
BEGIN
    IF tenant IS NULL OR tenant = 'AAAAAAAAAAA'
        OR organization IS NULL OR organization !~ '^[A-Za-z0-9_-]{32}$'
        OR (command_id IS NOT NULL AND command_id !~ '^[A-Za-z0-9_-]{32}$') THEN
        RETURN FALSE;
    END IF;

    RETURN extract_entity_type(parse_gid(organization)) = 0
        AND tenant_id_to_string(extract_tenant_id(parse_gid(organization))) = tenant
        AND (command_id IS NULL OR (
            extract_entity_type(parse_gid(command_id)) = 122
            AND tenant_id_to_string(extract_tenant_id(parse_gid(command_id))) IN (tenant, 'AAAAAAAAAAA')
        ));
END;
$$;

CREATE INDEX slackbot_bind_callbacks_unresolved
    ON slackbot_bind_callbacks (team_id, user_id)
    WHERE NOT slackbot_encryption_owner_valid(tenant_id, organization_id);

CREATE INDEX slackbot_interactive_commands_unresolved
    ON slackbot_interactive_commands (id)
    WHERE NOT slackbot_encryption_owner_valid(tenant_id, organization_id, id);

-- An empty table disables backfill. Operators insert only the logical key
-- ID; one matching replica at a time leases the shared cursor.
CREATE TABLE encryption_migration (
    singleton BOOLEAN GENERATED ALWAYS AS (TRUE) STORED PRIMARY KEY,
    target TEXT COLLATE "C" NOT NULL CHECK (target ~ '^[A-Za-z0-9_.-]{1,64}$'),
    lease_id UUID,
    source_index INTEGER,
    last_id TEXT,
    last_sub TEXT,
    available_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ,
    last_pass_at TIMESTAMPTZ
);
