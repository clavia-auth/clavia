-- Organisations and their members (#511, docs/design/multi-tenancy-organisations.md §2, §4): companies an
-- application serves, inside a tenant. A tenant's rows like every other (docs/design/multi-tenancy.md §3): the
-- tenant leads every key, every foreign key names it, and row-level security keeps each tenant's own.

CREATE TABLE organizations (
    tenant_id uuid NOT NULL DEFAULT clavia_current_tenant()
        CONSTRAINT fk_organizations_tenant REFERENCES tenants (id) ON DELETE CASCADE,
    id varchar(20) NOT NULL CHECK (id ~ '^org_[A-Za-z0-9]{16}$'),
    -- What a person or a link types: a lower-case label, unique in the tenant (`OrganizationName`).
    name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,49}$'),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 255),
    -- Operators' facts, a JSON object (`OrganizationMetadata`).
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
    created_at timestamptz NOT NULL,
    CONSTRAINT organizations_pkey PRIMARY KEY (tenant_id, id),
    CONSTRAINT uq_organizations_name UNIQUE (tenant_id, name)
);

-- Who belongs: any person of the tenant, to any number of organisations. Deleting either side takes the
-- membership along.
CREATE TABLE organization_members (
    tenant_id uuid NOT NULL DEFAULT clavia_current_tenant()
        CONSTRAINT fk_organization_members_tenant REFERENCES tenants (id) ON DELETE CASCADE,
    organization_id varchar(20) NOT NULL,
    user_id uuid NOT NULL,
    joined_at timestamptz NOT NULL,
    CONSTRAINT organization_members_pkey PRIMARY KEY (tenant_id, organization_id, user_id),
    CONSTRAINT organization_members_organization_id_fkey
        FOREIGN KEY (tenant_id, organization_id) REFERENCES organizations (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT organization_members_user_id_fkey
        FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

-- A person's organisations, and an organisation's newest members first.
CREATE INDEX ix_organization_members_user ON organization_members (tenant_id, user_id);
CREATE INDEX ix_organization_members_joined ON organization_members (tenant_id, organization_id, joined_at DESC);

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON organizations
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE organization_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON organization_members
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
