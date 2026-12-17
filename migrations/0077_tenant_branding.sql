-- A tenant's look on its sign-in pages (#515, docs/design/multi-tenancy-organisations.md §2, *Branding*): one
-- row per tenant, its values and its logo. Its own table, not columns of `tenants`: a tenant's operators write it
-- from their scope, and `tenants` is written from the system tenant's alone. A tenant's rows like every other
-- (docs/design/multi-tenancy.md §3): the tenant is the key, and row-level security keeps each tenant's own.

CREATE TABLE tenant_branding (
    tenant_id uuid NOT NULL DEFAULT clavia_current_tenant()
        CONSTRAINT fk_tenant_branding_tenant REFERENCES tenants (id) ON DELETE CASCADE,
    display_name text CONSTRAINT ck_tenant_branding_display_name
        CHECK (char_length(display_name) BETWEEN 1 AND 255),
    -- Written into a stylesheet: six hexadecimal digits and nothing else (`AccentColor`, `PageBackground`).
    accent_color text CONSTRAINT ck_tenant_branding_accent_color CHECK (accent_color ~ '^#[0-9a-f]{6}$'),
    background_light text CONSTRAINT ck_tenant_branding_background_light CHECK (background_light ~ '^#[0-9a-f]{6}$'),
    background_dark text CONSTRAINT ck_tenant_branding_background_dark CHECK (background_dark ~ '^#[0-9a-f]{6}$'),
    -- The logo (`Logo`'s rules): all three, or none.
    logo_media_type text CONSTRAINT ck_tenant_branding_logo_media_type
        CHECK (logo_media_type IN ('image/png', 'image/jpeg', 'image/webp')),
    logo_content bytea CONSTRAINT ck_tenant_branding_logo_size CHECK (octet_length(logo_content) <= 262144),
    logo_version text CONSTRAINT ck_tenant_branding_logo_version CHECK (logo_version ~ '^[0-9a-f]{16}$'),
    CONSTRAINT ck_tenant_branding_logo CHECK (
        (logo_media_type IS NULL) = (logo_content IS NULL) AND (logo_content IS NULL) = (logo_version IS NULL)
    ),
    CONSTRAINT tenant_branding_pkey PRIMARY KEY (tenant_id)
);

ALTER TABLE tenant_branding ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_branding
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
