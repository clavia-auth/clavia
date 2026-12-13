-- Where a client publishes its public keys instead of registering them (#384,
-- docs/design/signed-authorization-requests.md §5.5): `jwks_uri` (RFC 7591 §2), an https URL as JwksUri keeps
-- it. Never beside `jwks` (§2: "MUST NOT both be present"), and either one is keys enough for a client that
-- must sign its requests.

ALTER TABLE oauth2_clients
    ADD COLUMN jwks_uri text
        CONSTRAINT ck_oauth2_clients_jwks_uri CHECK (jwks_uri LIKE 'https://%'),
    ADD CONSTRAINT ck_oauth2_clients_one_key_source CHECK (jwks IS NULL OR jwks_uri IS NULL),
    DROP CONSTRAINT ck_oauth2_clients_signed_request_object_keys,
    ADD CONSTRAINT ck_oauth2_clients_signed_request_object_keys
        CHECK (NOT require_signed_request_object OR jwks IS NOT NULL OR jwks_uri IS NOT NULL);
