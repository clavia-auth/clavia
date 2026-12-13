-- The public keys a client registers to sign its authorization requests with (#381,
-- docs/design/signed-authorization-requests.md §4): `jwks` (RFC 7591 §2), a JSON Web Key Set as
-- ClientJwks keeps it; `request_object_signing_alg`, the one algorithm its request objects use (null for
-- any its keys suit); `require_signed_request_object` (RFC 9101 §10.5), which needs keys to verify with.

ALTER TABLE oauth2_clients
    ADD COLUMN jwks jsonb
        CONSTRAINT ck_oauth2_clients_jwks CHECK (jsonb_typeof(jwks) = 'object' AND jsonb_typeof(jwks -> 'keys') = 'array'),
    ADD COLUMN request_object_signing_alg varchar(16)
        CONSTRAINT ck_oauth2_clients_request_object_signing_alg
            CHECK (request_object_signing_alg IN ('ES256', 'Ed25519', 'EdDSA', 'RS256')),
    ADD COLUMN require_signed_request_object boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT ck_oauth2_clients_signed_request_object_keys
        CHECK (NOT require_signed_request_object OR jwks IS NOT NULL);
