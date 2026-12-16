-- Client authentication by key (#509, docs/design/multi-tenancy-organisations.md §2, §5.6): `private_key_jwt`
-- (OIDC Core §9, RFC 7523 §2.2). A confidential client proves itself with a secret it holds or with a key it
-- registered; one that authenticates by key needs its keys (`jwks` or `jwks_uri`), and needs no secret. A
-- secret it kept from before it moved to its key proves nothing: a client authenticates with its own method.

ALTER TABLE oauth2_clients
    DROP CONSTRAINT ck_oauth2_clients_secret,
    ADD CONSTRAINT ck_oauth2_clients_secret CHECK (
        (client_type = 'public' AND client_secret_hash IS NULL AND token_endpoint_auth_method = 'none')
        OR (
            client_type = 'confidential'
            AND token_endpoint_auth_method IN ('client_secret_basic', 'client_secret_post')
            AND client_secret_hash IS NOT NULL
        )
        OR (
            client_type = 'confidential'
            AND token_endpoint_auth_method = 'private_key_jwt'
            AND (jwks IS NOT NULL OR jwks_uri IS NOT NULL)
        )
    );
