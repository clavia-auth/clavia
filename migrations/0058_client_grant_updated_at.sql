-- When a client grant was last written (docs/design/client-grants.md §4): a replacement keeps the first
-- grant's creation date and moves this one. Existing grants were last written when they were created, as far
-- as anything recorded says.
ALTER TABLE client_grants ADD COLUMN updated_at timestamptz;

UPDATE client_grants SET updated_at = created_at;

ALTER TABLE client_grants ALTER COLUMN updated_at SET NOT NULL;

-- An API's grants, oldest first (listResourceServerGrants). A client's are read through the primary key, whose
-- first column is the client.
DROP INDEX ix_client_grants_resource_server_id;
CREATE INDEX ix_client_grants_resource_server_id ON client_grants (resource_server_id, created_at, client_id);
