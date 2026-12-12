-- User grants and an API's user access policy (docs/design/user-grants.md §4).
--
-- A client grant now says whom it lets the client act as: itself ('client', every grant until now), or a
-- person it acts for ('user'). The two are different statements about the same pair, so the subject type
-- joins the key. The default only fills the existing rows: every write names the subject type.
ALTER TABLE client_grants ADD COLUMN subject_type varchar(6) NOT NULL DEFAULT 'client';

ALTER TABLE client_grants ALTER COLUMN subject_type DROP DEFAULT;

ALTER TABLE client_grants
    ADD CONSTRAINT ck_client_grants_subject_type CHECK (subject_type IN ('client', 'user'));

ALTER TABLE client_grants DROP CONSTRAINT client_grants_pkey;
ALTER TABLE client_grants ADD PRIMARY KEY (client_id, resource_server_id, subject_type);

-- An API's grants of one subject type, oldest first.
DROP INDEX ix_client_grants_resource_server_id;
CREATE INDEX ix_client_grants_resource_server_id
    ON client_grants (resource_server_id, subject_type, created_at, client_id);

-- Which applications may act for people on the API. 'all' is how every API behaved until now, system ones
-- included, so no token changes until an operator switches one.
ALTER TABLE resource_servers ADD COLUMN user_access varchar(7) NOT NULL DEFAULT 'all';

ALTER TABLE resource_servers
    ADD CONSTRAINT ck_resource_servers_user_access CHECK (user_access IN ('all', 'granted'));
