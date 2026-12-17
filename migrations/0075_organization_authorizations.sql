-- Authorizing for an organisation (#513, docs/design/multi-tenancy-organisations.md §2, §5.1).
--
-- Whether a client's requests name an organisation (`organization_usage`): never (`deny`, the default: the parameter
-- is refused), when they like (`allow`), or always (`require`: the person picks one when the request names none).
ALTER TABLE oauth2_clients
    ADD COLUMN organization_usage text NOT NULL DEFAULT 'deny'
        CONSTRAINT ck_oauth2_clients_organization_usage CHECK (organization_usage IN ('deny', 'allow', 'require'));

-- The organisation an authorization is for, on the code, the refresh family and every access token it yields: their
-- tokens name it (`org_id`, `org_name`). Deleting the organisation takes them along, so nothing is issued for one that
-- is gone.
ALTER TABLE oauth2_authorization_codes
    ADD COLUMN organization_id varchar(20),
    ADD CONSTRAINT oauth2_authorization_codes_organization_id_fkey
        FOREIGN KEY (tenant_id, organization_id) REFERENCES organizations (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE oauth2_refresh_tokens
    ADD COLUMN organization_id varchar(20),
    ADD CONSTRAINT oauth2_refresh_tokens_organization_id_fkey
        FOREIGN KEY (tenant_id, organization_id) REFERENCES organizations (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE oauth2_access_tokens
    ADD COLUMN organization_id varchar(20),
    ADD CONSTRAINT oauth2_access_tokens_organization_id_fkey
        FOREIGN KEY (tenant_id, organization_id) REFERENCES organizations (tenant_id, id) ON DELETE CASCADE;

-- A consent is given for an organisation, or for none: one given for Initech does not cover Globex.
ALTER TABLE user_consents
    ADD COLUMN organization_id varchar(20),
    ADD CONSTRAINT user_consents_organization_id_fkey
        FOREIGN KEY (tenant_id, organization_id) REFERENCES organizations (tenant_id, id) ON DELETE CASCADE,
    DROP CONSTRAINT uq_user_consents,
    ADD CONSTRAINT uq_user_consents
        UNIQUE NULLS NOT DISTINCT (tenant_id, user_id, client_id, resource_server_id, organization_id);
