-- Tenants (#479, docs/design/multi-tenancy.md §4): one instance, several isolated spaces of identities.
--
-- Today's deployment becomes the system tenant, with a fixed id and no slug: its hosts are the instance's
-- own (`auth.{root}`), named by configuration. Every other tenant has a slug, the DNS label of its hosts
-- (`auth.{slug}.{root}`), unique and never changed. The tables that a tenant owns gain `tenant_id` in the
-- slices that follow; this one only brings the tenants in.
CREATE TABLE tenants (
    id         uuid        PRIMARY KEY,
    slug       text        CONSTRAINT uq_tenants_slug UNIQUE,
    name       text        NOT NULL,
    is_system  boolean     NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL,
    -- The system tenant, and only it, has no slug, and its id is the fixed one.
    CONSTRAINT ck_tenants_system CHECK (
        is_system = (slug IS NULL)
        AND is_system = (id = '00000000-0000-4000-8000-000000000000')
    ),
    -- A DNS label (TenantSlug holds the whole rule, the reserved labels included).
    CONSTRAINT ck_tenants_slug CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$'),
    CONSTRAINT ck_tenants_name CHECK (char_length(name) BETWEEN 1 AND 100)
);

CREATE UNIQUE INDEX uq_tenants_system ON tenants (is_system) WHERE is_system;

INSERT INTO tenants (id, slug, name, is_system, created_at)
VALUES ('00000000-0000-4000-8000-000000000000', NULL, 'System', true, now());

-- The tenant the connection works for: set by the application for each scope
-- (`set_config('clavia.tenant_id', …)`), null when none is, so that a policy comparing with it matches
-- no row. `current_setting(…, true)` answers null for a setting never set and '' for one reset.
CREATE FUNCTION clavia_current_tenant() RETURNS uuid
    LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(current_setting('clavia.tenant_id', true), '')::uuid $$;

-- Row-level security on the tenants themselves. Every tenant is readable, since a request's host is
-- resolved before any tenant is in scope; only the system tenant's scope writes them. Owners and
-- superusers bypass policies: they bite once the application connects as a role of its own (#481).
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenants_read ON tenants FOR SELECT USING (true);

CREATE POLICY tenants_insert ON tenants FOR INSERT
    WITH CHECK (clavia_current_tenant() = '00000000-0000-4000-8000-000000000000');

CREATE POLICY tenants_update ON tenants FOR UPDATE
    USING (clavia_current_tenant() = '00000000-0000-4000-8000-000000000000')
    WITH CHECK (clavia_current_tenant() = '00000000-0000-4000-8000-000000000000');

CREATE POLICY tenants_delete ON tenants FOR DELETE
    USING (clavia_current_tenant() = '00000000-0000-4000-8000-000000000000');
