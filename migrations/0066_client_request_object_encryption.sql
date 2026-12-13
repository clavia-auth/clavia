-- What a client declared it encrypts its request objects with (#398, docs/design/encrypted-request-objects.md §5.3;
-- OpenID Connect Dynamic Client Registration §2): `request_object_encryption_alg` and `request_object_encryption_enc`,
-- each null or one of the values this server decrypts, and `enc` only beside `alg` (§2). The default `enc` for an `alg`
-- given alone, A128CBC-HS256, is applied when an object is read, never stored.

ALTER TABLE oauth2_clients
    ADD COLUMN request_object_encryption_alg varchar(16)
        CONSTRAINT ck_oauth2_clients_request_object_encryption_alg
            CHECK (request_object_encryption_alg IN ('RSA-OAEP-256')),
    ADD COLUMN request_object_encryption_enc varchar(16)
        CONSTRAINT ck_oauth2_clients_request_object_encryption_enc
            CHECK (request_object_encryption_enc IN ('A256GCM', 'A128GCM', 'A256CBC-HS512', 'A128CBC-HS256')),
    ADD CONSTRAINT ck_oauth2_clients_request_object_encryption_pair
        CHECK (request_object_encryption_enc IS NULL OR request_object_encryption_alg IS NOT NULL);
