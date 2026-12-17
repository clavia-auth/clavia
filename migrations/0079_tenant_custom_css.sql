-- A tenant's own stylesheet (#517, docs/design/multi-tenancy-organisations.md §2, *Custom CSS*, §5.3): kept as
-- Clavia wrote it out from its parse, never as it was sent, with the version the pages name it by.

ALTER TABLE tenant_branding
    ADD COLUMN custom_css text,
    ADD COLUMN custom_css_version text CONSTRAINT ck_tenant_branding_custom_css_version
        CHECK (custom_css_version ~ '^[0-9a-f]{16}$'),
    ADD CONSTRAINT ck_tenant_branding_custom_css CHECK ((custom_css IS NULL) = (custom_css_version IS NULL));
