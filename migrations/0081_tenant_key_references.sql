-- KMS keys for every tenant (#519, docs/design/multi-tenancy-organisations.md §2, *Keys for tenants other than the
-- system one*, §5.5): the keys a tenant other than the system one keeps at the instance's provider, named by their
-- references. A reference is a setting of the provider account every tenant shares: the system tenant's scope alone
-- writes them, so no tenant's operators can name a key of the account, and a tenant reads its own. One reference,
-- one key of one tenant, across the instance; and since a provider takes several spellings of one key (AWS a key's id
-- or its ARN), a key is known by its public half's RFC 7638 thumbprint, one tenant's too. The system tenant's are its
-- settings (`CLAVIA_SIGNING_KEY_REF`…).

CREATE TABLE tenant_key_references (
    tenant_id uuid NOT NULL
        CONSTRAINT fk_tenant_key_references_tenant REFERENCES tenants (id) ON DELETE CASCADE,
    usage text NOT NULL CONSTRAINT ck_tenant_key_references_usage
        CHECK (usage IN ('signing', 'encryption', 'saml_signing', 'saml_encryption')),
    state text NOT NULL CONSTRAINT ck_tenant_key_references_state CHECK (state IN ('active', 'next', 'retired')),
    -- A retired key's place among its usage's, newest first; the active and next keys are one each.
    position smallint NOT NULL DEFAULT 0,
    reference text NOT NULL CONSTRAINT ck_tenant_key_references_reference
        CHECK (char_length(reference) BETWEEN 1 AND 512 AND reference ~ '^[!-~]+$'),
    -- The key itself: its public half's RFC 7638 thumbprint, which the check read before the row was written.
    thumbprint text NOT NULL CONSTRAINT ck_tenant_key_references_thumbprint CHECK (thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
    CONSTRAINT ck_tenant_key_references_position CHECK (position >= 0 AND (state = 'retired' OR position = 0)),
    CONSTRAINT ck_tenant_key_references_not_system
        CHECK (tenant_id <> '00000000-0000-4000-8000-000000000000'),
    CONSTRAINT tenant_key_references_pkey PRIMARY KEY (tenant_id, usage, state, position)
);

CREATE UNIQUE INDEX uq_tenant_key_references_reference ON tenant_key_references (reference);
CREATE UNIQUE INDEX uq_tenant_key_references_key ON tenant_key_references (thumbprint);

ALTER TABLE tenant_key_references ENABLE ROW LEVEL SECURITY;

-- A tenant reads its own keys, which it signs and decrypts with; the system tenant's scope reads every tenant's.
CREATE POLICY tenant_key_references_read ON tenant_key_references FOR SELECT
    USING (tenant_id = clavia_current_tenant() OR clavia_current_tenant() = '00000000-0000-4000-8000-000000000000');

-- Only the system tenant's scope writes them.
CREATE POLICY tenant_key_references_write ON tenant_key_references
    USING (clavia_current_tenant() = '00000000-0000-4000-8000-000000000000')
    WITH CHECK (clavia_current_tenant() = '00000000-0000-4000-8000-000000000000');
