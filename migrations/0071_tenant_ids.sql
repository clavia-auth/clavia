-- Tenant ids on every table a tenant owns (#482 to #486, docs/design/multi-tenancy.md §2, §4, §7).
--
-- Each table gains `tenant_id`, filled with the system tenant's id for the rows there are (a constant
-- default is a catalogue change, so no row is rewritten), then defaulting to the tenant the connection
-- works for (`clavia_current_tenant()`, null outside a scope, so an insert there fails its NOT NULL). It
-- references `tenants` and goes with it: deleting a tenant deletes every row of it.
--
-- Every primary key, unique constraint and unique index is rebuilt with `tenant_id` first, under its
-- own name: no constraint answers "taken" for another tenant's address, client id or role name, and
-- "one active key" becomes one per tenant. Every foreign key between these tables is rebuilt with
-- `tenant_id` first on both sides, so no row references another tenant's (a key that sets null on
-- delete nulls its own columns only). Then row-level security, and one policy per table: a row is
-- seen, written and kept only in its tenant's scope. The application's role is bound by it; the owner,
-- who runs this, is not (TenantIsolationSchemaTest holds every table to these rules).
--
-- Written out from the catalogue as it stood after 0070, one statement per change.

-- 1. The column, the system tenant's for the rows there are.

ALTER TABLE audit_events ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_audit_events_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE authorization_clients ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_authorization_clients_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE client_connections ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_client_connections_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE client_grants ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_client_grants_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE client_logos ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_client_logos_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE client_registrations ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_client_registrations_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE connections ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_connections_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE external_identities ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_external_identities_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE fga_outbox ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_fga_outbox_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE initial_access_tokens ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_initial_access_tokens_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE mfa_factors ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_mfa_factors_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE mfa_recovery_codes ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_mfa_recovery_codes_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE oauth2_access_tokens ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_oauth2_access_tokens_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE oauth2_authorization_codes ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_oauth2_authorization_codes_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE oauth2_clients ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_oauth2_clients_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE oauth2_refresh_tokens ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_oauth2_refresh_tokens_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE oidc_encryption_keys ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_oidc_encryption_keys_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE oidc_signing_key_certificates ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_oidc_signing_key_certificates_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE oidc_signing_keys ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_oidc_signing_keys_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE passkeys ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_passkeys_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE permissions ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_permissions_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE provisioned_accounts ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_provisioned_accounts_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE provisioning_tokens ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_provisioning_tokens_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE resource_servers ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_resource_servers_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE role_permissions ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_role_permissions_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE roles ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_roles_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE saml_remote_certificates ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_saml_remote_certificates_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE saml_service_provider_keys ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_saml_service_provider_keys_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE scim_group_members ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_scim_group_members_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE scim_groups ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_scim_groups_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE user_consents ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_user_consents_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE user_job_outputs ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_user_job_outputs_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE user_jobs ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_user_jobs_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE user_roles ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_user_roles_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE users ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_users_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE webhook_deliveries ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_webhook_deliveries_tenant REFERENCES tenants (id) ON DELETE CASCADE;
ALTER TABLE webhook_endpoints ADD COLUMN tenant_id uuid NOT NULL DEFAULT '00000000-0000-4000-8000-000000000000'
    CONSTRAINT fk_webhook_endpoints_tenant REFERENCES tenants (id) ON DELETE CASCADE;

-- 2. The foreign keys between them go, to be rebuilt once the keys they reference lead with tenant_id.

ALTER TABLE authorization_clients DROP CONSTRAINT authorization_clients_client_id_fkey;
ALTER TABLE authorization_clients DROP CONSTRAINT authorization_clients_resource_server_id_fkey;
ALTER TABLE client_connections DROP CONSTRAINT client_connections_client_id_fkey;
ALTER TABLE client_connections DROP CONSTRAINT client_connections_connection_name_fkey;
ALTER TABLE client_grants DROP CONSTRAINT client_grants_client_id_fkey;
ALTER TABLE client_grants DROP CONSTRAINT client_grants_resource_server_id_fkey;
ALTER TABLE client_logos DROP CONSTRAINT client_logos_client_id_fkey;
ALTER TABLE client_registrations DROP CONSTRAINT client_registrations_client_id_fkey;
ALTER TABLE client_registrations DROP CONSTRAINT client_registrations_initial_access_token_id_fkey;
ALTER TABLE external_identities DROP CONSTRAINT external_identities_user_id_fkey;
ALTER TABLE external_identities DROP CONSTRAINT fk_external_identities_provider;
ALTER TABLE fga_outbox DROP CONSTRAINT fga_outbox_resource_server_id_fkey;
ALTER TABLE mfa_factors DROP CONSTRAINT mfa_factors_user_id_fkey;
ALTER TABLE mfa_recovery_codes DROP CONSTRAINT mfa_recovery_codes_user_id_fkey;
ALTER TABLE oauth2_access_tokens DROP CONSTRAINT oauth2_access_tokens_authorization_code_id_fkey;
ALTER TABLE oauth2_access_tokens DROP CONSTRAINT oauth2_access_tokens_client_id_fkey;
ALTER TABLE oauth2_access_tokens DROP CONSTRAINT oauth2_access_tokens_user_id_fkey;
ALTER TABLE oauth2_authorization_codes DROP CONSTRAINT oauth2_authorization_codes_client_id_fkey;
ALTER TABLE oauth2_authorization_codes DROP CONSTRAINT oauth2_authorization_codes_user_id_fkey;
ALTER TABLE oauth2_refresh_tokens DROP CONSTRAINT oauth2_refresh_tokens_authorization_code_id_fkey;
ALTER TABLE oauth2_refresh_tokens DROP CONSTRAINT oauth2_refresh_tokens_client_id_fkey;
ALTER TABLE oauth2_refresh_tokens DROP CONSTRAINT oauth2_refresh_tokens_user_id_fkey;
ALTER TABLE passkeys DROP CONSTRAINT passkeys_user_id_fkey;
ALTER TABLE permissions DROP CONSTRAINT permissions_resource_server_id_fkey;
ALTER TABLE provisioned_accounts DROP CONSTRAINT provisioned_accounts_connection_fkey;
ALTER TABLE provisioned_accounts DROP CONSTRAINT provisioned_accounts_user_id_fkey;
ALTER TABLE provisioning_tokens DROP CONSTRAINT provisioning_tokens_connection_fkey;
ALTER TABLE role_permissions DROP CONSTRAINT fk_role_permissions_permission;
ALTER TABLE role_permissions DROP CONSTRAINT role_permissions_role_id_fkey;
ALTER TABLE scim_group_members DROP CONSTRAINT scim_group_members_group_id_fkey;
ALTER TABLE scim_group_members DROP CONSTRAINT scim_group_members_user_id_fkey;
ALTER TABLE scim_groups DROP CONSTRAINT scim_groups_connection_fkey;
ALTER TABLE user_consents DROP CONSTRAINT user_consents_client_id_fkey;
ALTER TABLE user_consents DROP CONSTRAINT user_consents_resource_server_id_fkey;
ALTER TABLE user_consents DROP CONSTRAINT user_consents_user_id_fkey;
ALTER TABLE user_job_outputs DROP CONSTRAINT user_job_outputs_job_id_fkey;
ALTER TABLE user_jobs DROP CONSTRAINT user_jobs_connection_fkey;
ALTER TABLE user_roles DROP CONSTRAINT user_roles_role_id_fkey;
ALTER TABLE user_roles DROP CONSTRAINT user_roles_user_id_fkey;
ALTER TABLE users DROP CONSTRAINT fk_users_connection;
ALTER TABLE webhook_deliveries DROP CONSTRAINT webhook_deliveries_audit_event_id_fkey;
ALTER TABLE webhook_deliveries DROP CONSTRAINT webhook_deliveries_endpoint_id_fkey;

-- 3. Every key and unique constraint, tenant_id first.

ALTER TABLE audit_events DROP CONSTRAINT audit_events_pkey;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE authorization_clients DROP CONSTRAINT authorization_clients_pkey;
ALTER TABLE authorization_clients ADD CONSTRAINT authorization_clients_pkey PRIMARY KEY (tenant_id, client_id);
ALTER TABLE client_connections DROP CONSTRAINT client_connections_pkey;
ALTER TABLE client_connections ADD CONSTRAINT client_connections_pkey PRIMARY KEY (tenant_id, client_id, connection_name);
ALTER TABLE client_grants DROP CONSTRAINT client_grants_pkey;
ALTER TABLE client_grants ADD CONSTRAINT client_grants_pkey PRIMARY KEY (tenant_id, client_id, resource_server_id, subject_type);
ALTER TABLE client_logos DROP CONSTRAINT client_logos_pkey;
ALTER TABLE client_logos ADD CONSTRAINT client_logos_pkey PRIMARY KEY (tenant_id, client_id);
ALTER TABLE client_registrations DROP CONSTRAINT client_registrations_access_token_hash_key;
ALTER TABLE client_registrations ADD CONSTRAINT client_registrations_access_token_hash_key UNIQUE (tenant_id, access_token_hash);
ALTER TABLE client_registrations DROP CONSTRAINT client_registrations_pkey;
ALTER TABLE client_registrations ADD CONSTRAINT client_registrations_pkey PRIMARY KEY (tenant_id, client_id);
ALTER TABLE connections DROP CONSTRAINT connections_pkey;
ALTER TABLE connections ADD CONSTRAINT connections_pkey PRIMARY KEY (tenant_id, name);
ALTER TABLE external_identities DROP CONSTRAINT pk_external_identities;
ALTER TABLE external_identities ADD CONSTRAINT pk_external_identities PRIMARY KEY (tenant_id, provider, subject);
ALTER TABLE fga_outbox DROP CONSTRAINT fga_outbox_pkey;
ALTER TABLE fga_outbox ADD CONSTRAINT fga_outbox_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE fga_outbox DROP CONSTRAINT uq_fga_outbox_subject;
ALTER TABLE fga_outbox ADD CONSTRAINT uq_fga_outbox_subject UNIQUE (tenant_id, resource_server_id, subject);
ALTER TABLE initial_access_tokens DROP CONSTRAINT initial_access_tokens_pkey;
ALTER TABLE initial_access_tokens ADD CONSTRAINT initial_access_tokens_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE initial_access_tokens DROP CONSTRAINT initial_access_tokens_token_hash_key;
ALTER TABLE initial_access_tokens ADD CONSTRAINT initial_access_tokens_token_hash_key UNIQUE (tenant_id, token_hash);
ALTER TABLE mfa_factors DROP CONSTRAINT mfa_factors_pkey;
ALTER TABLE mfa_factors ADD CONSTRAINT mfa_factors_pkey PRIMARY KEY (tenant_id, user_id, type);
ALTER TABLE mfa_recovery_codes DROP CONSTRAINT mfa_recovery_codes_pkey;
ALTER TABLE mfa_recovery_codes ADD CONSTRAINT mfa_recovery_codes_pkey PRIMARY KEY (tenant_id, user_id, code_hash);
ALTER TABLE oauth2_access_tokens DROP CONSTRAINT oauth2_access_tokens_pkey;
ALTER TABLE oauth2_access_tokens ADD CONSTRAINT oauth2_access_tokens_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE oauth2_access_tokens DROP CONSTRAINT uq_oauth2_access_tokens_token_hash;
ALTER TABLE oauth2_access_tokens ADD CONSTRAINT uq_oauth2_access_tokens_token_hash UNIQUE (tenant_id, token_hash);
ALTER TABLE oauth2_authorization_codes DROP CONSTRAINT oauth2_authorization_codes_pkey;
ALTER TABLE oauth2_authorization_codes ADD CONSTRAINT oauth2_authorization_codes_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE oauth2_authorization_codes DROP CONSTRAINT uq_oauth2_authorization_codes_code_hash;
ALTER TABLE oauth2_authorization_codes ADD CONSTRAINT uq_oauth2_authorization_codes_code_hash UNIQUE (tenant_id, code_hash);
ALTER TABLE oauth2_clients DROP CONSTRAINT oauth2_clients_pkey;
ALTER TABLE oauth2_clients ADD CONSTRAINT oauth2_clients_pkey PRIMARY KEY (tenant_id, client_id);
ALTER TABLE oauth2_refresh_tokens DROP CONSTRAINT oauth2_refresh_tokens_pkey;
ALTER TABLE oauth2_refresh_tokens ADD CONSTRAINT oauth2_refresh_tokens_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE oauth2_refresh_tokens DROP CONSTRAINT uq_oauth2_refresh_tokens_token_hash;
ALTER TABLE oauth2_refresh_tokens ADD CONSTRAINT uq_oauth2_refresh_tokens_token_hash UNIQUE (tenant_id, token_hash);
ALTER TABLE oidc_encryption_keys DROP CONSTRAINT oidc_encryption_keys_pkey;
ALTER TABLE oidc_encryption_keys ADD CONSTRAINT oidc_encryption_keys_pkey PRIMARY KEY (tenant_id, kid);
ALTER TABLE oidc_signing_key_certificates DROP CONSTRAINT oidc_signing_key_certificates_pkey;
ALTER TABLE oidc_signing_key_certificates ADD CONSTRAINT oidc_signing_key_certificates_pkey PRIMARY KEY (tenant_id, kid);
ALTER TABLE oidc_signing_keys DROP CONSTRAINT oidc_signing_keys_pkey;
ALTER TABLE oidc_signing_keys ADD CONSTRAINT oidc_signing_keys_pkey PRIMARY KEY (tenant_id, kid);
ALTER TABLE passkeys DROP CONSTRAINT passkeys_pkey;
ALTER TABLE passkeys ADD CONSTRAINT passkeys_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE passkeys DROP CONSTRAINT uq_passkeys_credential_id;
ALTER TABLE passkeys ADD CONSTRAINT uq_passkeys_credential_id UNIQUE (tenant_id, credential_id);
ALTER TABLE permissions DROP CONSTRAINT permissions_pkey;
ALTER TABLE permissions ADD CONSTRAINT permissions_pkey PRIMARY KEY (tenant_id, resource_server_id, value);
ALTER TABLE provisioned_accounts DROP CONSTRAINT provisioned_accounts_external_id_key;
ALTER TABLE provisioned_accounts ADD CONSTRAINT provisioned_accounts_external_id_key UNIQUE (tenant_id, connection, external_id);
ALTER TABLE provisioned_accounts DROP CONSTRAINT provisioned_accounts_pkey;
ALTER TABLE provisioned_accounts ADD CONSTRAINT provisioned_accounts_pkey PRIMARY KEY (tenant_id, user_id);
ALTER TABLE provisioned_accounts DROP CONSTRAINT provisioned_accounts_user_name_key;
ALTER TABLE provisioned_accounts ADD CONSTRAINT provisioned_accounts_user_name_key UNIQUE (tenant_id, connection, user_name_key);
ALTER TABLE provisioning_tokens DROP CONSTRAINT provisioning_tokens_pkey;
ALTER TABLE provisioning_tokens ADD CONSTRAINT provisioning_tokens_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE provisioning_tokens DROP CONSTRAINT provisioning_tokens_token_hash_key;
ALTER TABLE provisioning_tokens ADD CONSTRAINT provisioning_tokens_token_hash_key UNIQUE (tenant_id, token_hash);
ALTER TABLE resource_servers DROP CONSTRAINT resource_servers_pkey;
ALTER TABLE resource_servers ADD CONSTRAINT resource_servers_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE resource_servers DROP CONSTRAINT uq_resource_servers_identifier;
ALTER TABLE resource_servers ADD CONSTRAINT uq_resource_servers_identifier UNIQUE (tenant_id, identifier);
ALTER TABLE role_permissions DROP CONSTRAINT role_permissions_pkey;
ALTER TABLE role_permissions ADD CONSTRAINT role_permissions_pkey PRIMARY KEY (tenant_id, role_id, resource_server_id, value);
ALTER TABLE roles DROP CONSTRAINT roles_pkey;
ALTER TABLE roles ADD CONSTRAINT roles_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE roles DROP CONSTRAINT uq_roles_name;
ALTER TABLE roles ADD CONSTRAINT uq_roles_name UNIQUE (tenant_id, name);
ALTER TABLE saml_remote_certificates DROP CONSTRAINT saml_remote_certificates_pkey;
ALTER TABLE saml_remote_certificates ADD CONSTRAINT saml_remote_certificates_pkey PRIMARY KEY (tenant_id, reference);
ALTER TABLE saml_service_provider_keys DROP CONSTRAINT saml_service_provider_keys_pkey;
ALTER TABLE saml_service_provider_keys ADD CONSTRAINT saml_service_provider_keys_pkey PRIMARY KEY (tenant_id, kid);
ALTER TABLE scim_group_members DROP CONSTRAINT scim_group_members_pkey;
ALTER TABLE scim_group_members ADD CONSTRAINT scim_group_members_pkey PRIMARY KEY (tenant_id, group_id, user_id);
ALTER TABLE scim_groups DROP CONSTRAINT scim_groups_display_name_key;
ALTER TABLE scim_groups ADD CONSTRAINT scim_groups_display_name_key UNIQUE (tenant_id, connection, display_name_key);
ALTER TABLE scim_groups DROP CONSTRAINT scim_groups_external_id_key;
ALTER TABLE scim_groups ADD CONSTRAINT scim_groups_external_id_key UNIQUE (tenant_id, connection, external_id);
ALTER TABLE scim_groups DROP CONSTRAINT scim_groups_pkey;
ALTER TABLE scim_groups ADD CONSTRAINT scim_groups_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE user_consents DROP CONSTRAINT uq_user_consents;
ALTER TABLE user_consents ADD CONSTRAINT uq_user_consents UNIQUE NULLS NOT DISTINCT (tenant_id, user_id, client_id, resource_server_id);
ALTER TABLE user_job_outputs DROP CONSTRAINT user_job_outputs_pkey;
ALTER TABLE user_job_outputs ADD CONSTRAINT user_job_outputs_pkey PRIMARY KEY (tenant_id, job_id);
ALTER TABLE user_jobs DROP CONSTRAINT user_jobs_pkey;
ALTER TABLE user_jobs ADD CONSTRAINT user_jobs_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE user_roles DROP CONSTRAINT user_roles_pkey;
ALTER TABLE user_roles ADD CONSTRAINT user_roles_pkey PRIMARY KEY (tenant_id, user_id, role_id);
ALTER TABLE users DROP CONSTRAINT uq_users_connection_email;
ALTER TABLE users ADD CONSTRAINT uq_users_connection_email UNIQUE (tenant_id, connection, email);
ALTER TABLE users DROP CONSTRAINT users_pkey;
ALTER TABLE users ADD CONSTRAINT users_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE webhook_deliveries DROP CONSTRAINT webhook_deliveries_pkey;
ALTER TABLE webhook_deliveries ADD CONSTRAINT webhook_deliveries_pkey PRIMARY KEY (tenant_id, id);
ALTER TABLE webhook_endpoints DROP CONSTRAINT webhook_endpoints_pkey;
ALTER TABLE webhook_endpoints ADD CONSTRAINT webhook_endpoints_pkey PRIMARY KEY (tenant_id, id);

-- 4. The unique indexes (one active key, one next…), per tenant.

DROP INDEX ux_oidc_encryption_keys_active;
CREATE UNIQUE INDEX ux_oidc_encryption_keys_active ON oidc_encryption_keys USING btree (tenant_id) WHERE (status = 'active'::text);
DROP INDEX ux_oidc_encryption_keys_next;
CREATE UNIQUE INDEX ux_oidc_encryption_keys_next ON oidc_encryption_keys USING btree (tenant_id) WHERE (status = 'next'::text);
DROP INDEX uq_oidc_signing_keys_one_active;
CREATE UNIQUE INDEX uq_oidc_signing_keys_one_active ON oidc_signing_keys USING btree (tenant_id) WHERE ((status)::text = 'active'::text);
DROP INDEX uq_oidc_signing_keys_one_next;
CREATE UNIQUE INDEX uq_oidc_signing_keys_one_next ON oidc_signing_keys USING btree (tenant_id) WHERE ((status)::text = 'next'::text);
DROP INDEX saml_sp_keys_one_current;
CREATE UNIQUE INDEX saml_sp_keys_one_current ON saml_service_provider_keys USING btree (tenant_id, usage) WHERE ((status)::text = 'current'::text);
DROP INDEX saml_sp_keys_one_next;
CREATE UNIQUE INDEX saml_sp_keys_one_next ON saml_service_provider_keys USING btree (tenant_id, usage) WHERE ((status)::text = 'next'::text);

-- 5. The foreign keys, tenant_id first on both sides.

ALTER TABLE authorization_clients ADD CONSTRAINT authorization_clients_client_id_fkey
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth2_clients (tenant_id, client_id) ON DELETE CASCADE;
ALTER TABLE authorization_clients ADD CONSTRAINT authorization_clients_resource_server_id_fkey
    FOREIGN KEY (tenant_id, resource_server_id) REFERENCES resource_servers (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE client_connections ADD CONSTRAINT client_connections_client_id_fkey
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth2_clients (tenant_id, client_id) ON DELETE CASCADE;
ALTER TABLE client_connections ADD CONSTRAINT client_connections_connection_name_fkey
    FOREIGN KEY (tenant_id, connection_name) REFERENCES connections (tenant_id, name) ON DELETE CASCADE;
ALTER TABLE client_grants ADD CONSTRAINT client_grants_client_id_fkey
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth2_clients (tenant_id, client_id) ON DELETE CASCADE;
ALTER TABLE client_grants ADD CONSTRAINT client_grants_resource_server_id_fkey
    FOREIGN KEY (tenant_id, resource_server_id) REFERENCES resource_servers (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE client_logos ADD CONSTRAINT client_logos_client_id_fkey
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth2_clients (tenant_id, client_id) ON DELETE CASCADE;
ALTER TABLE client_registrations ADD CONSTRAINT client_registrations_client_id_fkey
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth2_clients (tenant_id, client_id) ON DELETE CASCADE;
ALTER TABLE client_registrations ADD CONSTRAINT client_registrations_initial_access_token_id_fkey
    FOREIGN KEY (tenant_id, initial_access_token_id) REFERENCES initial_access_tokens (tenant_id, id) ON DELETE SET NULL (initial_access_token_id);
ALTER TABLE external_identities ADD CONSTRAINT external_identities_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE external_identities ADD CONSTRAINT fk_external_identities_provider
    FOREIGN KEY (tenant_id, provider) REFERENCES connections (tenant_id, name);
ALTER TABLE fga_outbox ADD CONSTRAINT fga_outbox_resource_server_id_fkey
    FOREIGN KEY (tenant_id, resource_server_id) REFERENCES resource_servers (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE mfa_factors ADD CONSTRAINT mfa_factors_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE mfa_recovery_codes ADD CONSTRAINT mfa_recovery_codes_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE oauth2_access_tokens ADD CONSTRAINT oauth2_access_tokens_authorization_code_id_fkey
    FOREIGN KEY (tenant_id, authorization_code_id) REFERENCES oauth2_authorization_codes (tenant_id, id) ON DELETE SET NULL (authorization_code_id);
ALTER TABLE oauth2_access_tokens ADD CONSTRAINT oauth2_access_tokens_client_id_fkey
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth2_clients (tenant_id, client_id) ON DELETE CASCADE;
ALTER TABLE oauth2_access_tokens ADD CONSTRAINT oauth2_access_tokens_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE oauth2_authorization_codes ADD CONSTRAINT oauth2_authorization_codes_client_id_fkey
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth2_clients (tenant_id, client_id) ON DELETE CASCADE;
ALTER TABLE oauth2_authorization_codes ADD CONSTRAINT oauth2_authorization_codes_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE oauth2_refresh_tokens ADD CONSTRAINT oauth2_refresh_tokens_authorization_code_id_fkey
    FOREIGN KEY (tenant_id, authorization_code_id) REFERENCES oauth2_authorization_codes (tenant_id, id) ON DELETE SET NULL (authorization_code_id);
ALTER TABLE oauth2_refresh_tokens ADD CONSTRAINT oauth2_refresh_tokens_client_id_fkey
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth2_clients (tenant_id, client_id) ON DELETE CASCADE;
ALTER TABLE oauth2_refresh_tokens ADD CONSTRAINT oauth2_refresh_tokens_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE passkeys ADD CONSTRAINT passkeys_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE permissions ADD CONSTRAINT permissions_resource_server_id_fkey
    FOREIGN KEY (tenant_id, resource_server_id) REFERENCES resource_servers (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE provisioned_accounts ADD CONSTRAINT provisioned_accounts_connection_fkey
    FOREIGN KEY (tenant_id, connection) REFERENCES connections (tenant_id, name);
ALTER TABLE provisioned_accounts ADD CONSTRAINT provisioned_accounts_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE provisioning_tokens ADD CONSTRAINT provisioning_tokens_connection_fkey
    FOREIGN KEY (tenant_id, connection) REFERENCES connections (tenant_id, name) ON DELETE CASCADE;
ALTER TABLE role_permissions ADD CONSTRAINT fk_role_permissions_permission
    FOREIGN KEY (tenant_id, resource_server_id, value) REFERENCES permissions (tenant_id, resource_server_id, value) ON DELETE CASCADE;
ALTER TABLE role_permissions ADD CONSTRAINT role_permissions_role_id_fkey
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE scim_group_members ADD CONSTRAINT scim_group_members_group_id_fkey
    FOREIGN KEY (tenant_id, group_id) REFERENCES scim_groups (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE scim_group_members ADD CONSTRAINT scim_group_members_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE scim_groups ADD CONSTRAINT scim_groups_connection_fkey
    FOREIGN KEY (tenant_id, connection) REFERENCES connections (tenant_id, name) ON DELETE CASCADE;
ALTER TABLE user_consents ADD CONSTRAINT user_consents_client_id_fkey
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth2_clients (tenant_id, client_id) ON DELETE CASCADE;
ALTER TABLE user_consents ADD CONSTRAINT user_consents_resource_server_id_fkey
    FOREIGN KEY (tenant_id, resource_server_id) REFERENCES resource_servers (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE user_consents ADD CONSTRAINT user_consents_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE user_job_outputs ADD CONSTRAINT user_job_outputs_job_id_fkey
    FOREIGN KEY (tenant_id, job_id) REFERENCES user_jobs (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE user_jobs ADD CONSTRAINT user_jobs_connection_fkey
    FOREIGN KEY (tenant_id, connection) REFERENCES connections (tenant_id, name) ON DELETE CASCADE;
ALTER TABLE user_roles ADD CONSTRAINT user_roles_role_id_fkey
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE user_roles ADD CONSTRAINT user_roles_user_id_fkey
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE users ADD CONSTRAINT fk_users_connection
    FOREIGN KEY (tenant_id, connection) REFERENCES connections (tenant_id, name);
ALTER TABLE webhook_deliveries ADD CONSTRAINT webhook_deliveries_audit_event_id_fkey
    FOREIGN KEY (tenant_id, audit_event_id) REFERENCES audit_events (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE webhook_deliveries ADD CONSTRAINT webhook_deliveries_endpoint_id_fkey
    FOREIGN KEY (tenant_id, endpoint_id) REFERENCES webhook_endpoints (tenant_id, id) ON DELETE CASCADE;

-- 6. From now on, a row is the tenant's whose scope writes it.

ALTER TABLE audit_events ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE authorization_clients ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE client_connections ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE client_grants ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE client_logos ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE client_registrations ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE connections ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE external_identities ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE fga_outbox ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE initial_access_tokens ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE mfa_factors ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE mfa_recovery_codes ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE oauth2_access_tokens ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE oauth2_authorization_codes ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE oauth2_clients ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE oauth2_refresh_tokens ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE oidc_encryption_keys ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE oidc_signing_key_certificates ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE oidc_signing_keys ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE passkeys ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE permissions ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE provisioned_accounts ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE provisioning_tokens ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE resource_servers ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE role_permissions ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE roles ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE saml_remote_certificates ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE saml_service_provider_keys ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE scim_group_members ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE scim_groups ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE user_consents ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE user_job_outputs ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE user_jobs ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE user_roles ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE users ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE webhook_deliveries ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();
ALTER TABLE webhook_endpoints ALTER COLUMN tenant_id SET DEFAULT clavia_current_tenant();

-- 7. Row-level security, one policy per table: a row is read, written and kept in its tenant's scope.

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_events
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE authorization_clients ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON authorization_clients
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE client_connections ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON client_connections
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE client_grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON client_grants
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE client_logos ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON client_logos
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE client_registrations ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON client_registrations
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE connections ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON connections
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE external_identities ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON external_identities
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE fga_outbox ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON fga_outbox
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE initial_access_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON initial_access_tokens
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE mfa_factors ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mfa_factors
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE mfa_recovery_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mfa_recovery_codes
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE oauth2_access_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oauth2_access_tokens
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE oauth2_authorization_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oauth2_authorization_codes
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE oauth2_clients ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oauth2_clients
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE oauth2_refresh_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oauth2_refresh_tokens
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE oidc_encryption_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oidc_encryption_keys
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE oidc_signing_key_certificates ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oidc_signing_key_certificates
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE oidc_signing_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oidc_signing_keys
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE passkeys ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON passkeys
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE permissions ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON permissions
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE provisioned_accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON provisioned_accounts
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE provisioning_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON provisioning_tokens
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE resource_servers ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON resource_servers
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE role_permissions ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON role_permissions
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON roles
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE saml_remote_certificates ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON saml_remote_certificates
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE saml_service_provider_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON saml_service_provider_keys
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE scim_group_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scim_group_members
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE scim_groups ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scim_groups
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE user_consents ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_consents
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE user_job_outputs ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_job_outputs
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE user_jobs ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_jobs
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE user_roles ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_roles
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON users
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON webhook_deliveries
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
ALTER TABLE webhook_endpoints ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON webhook_endpoints
    USING (tenant_id = clavia_current_tenant()) WITH CHECK (tenant_id = clavia_current_tenant());
