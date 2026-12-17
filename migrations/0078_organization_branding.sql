-- An organisation's look on the sign-in pages of a request for it (#516, docs/design/multi-tenancy-organisations.md
-- §2, *Branding*): one row per organisation, its colours and its logo, gone with it. Its name is its display name,
-- kept with the organisation. Its own table rather than columns of `organizations`, so that the logo is never read
-- with an organisation: the same shape as the tenant's, `tenant_branding`.

CREATE TABLE organization_branding (
    tenant_id uuid NOT NULL DEFAULT clavia_current_tenant()
        CONSTRAINT fk_organization_branding_tenant REFERENCES tenants (id) ON DELETE CASCADE,
    organization_id varchar(20) NOT NULL,
    -- Written into a stylesheet: six hexadecimal digits and nothing else (`AccentColor`, `PageBackground`).
    accent_color text CONSTRAINT ck_organization_branding_accent_color CHECK (accent_color ~ '^#[0-9a-f]{6}$'),
    background_light text
        CONSTRAINT ck_organization_branding_background_light CHECK (background_light ~ '^#[0-9a-f]{6}$'),
    background_dark text
        CONSTRAINT ck_organization_branding_background_dark CHECK (background_dark ~ '^#[0-9a-f]{6}$'),
    -- The logo (`Logo`'s rules): all three, or none.
    logo_media_type text CONSTRAINT ck_organization_branding_logo_media_type
        CHECK (logo_media_type IN ('image/png', 'image/jpeg', 'image/webp')),
    logo_content bytea CONSTRAINT ck_organization_branding_logo_size CHECK (octet_length(logo_content) <= 262144),
    logo_version text CONSTRAINT ck_organization_branding_logo_version CHECK (logo_version ~ '^[0-9a-f]{16}$'),
    CONSTRAINT ck_organization_branding_logo CHECK (
        (logo_media_type IS NULL) = (logo_content IS NULL) AND (logo_content IS NULL) = (logo_version IS NULL)
    ),
    CONSTRAINT organization_branding_pkey PRIMARY KEY (tenant_id, organization_id),
    CONSTRAINT organization_branding_organization_id_fkey
        FOREIGN KEY (tenant_id, organization_id) REFERENCES organizations (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE organization_branding ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON organization_branding
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
