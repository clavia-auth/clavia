-- The keys clients encrypt request objects to (#395, docs/design/encrypted-request-objects.md): RSA 3072 for
-- RSA-OAEP-256, rotated next -> active -> retired like the signing keys, in a table of their own so that no query
-- of the signing keys can ever reach one. The private half is sealed with the server's secret cipher under
-- `encryption-key:<kid>`; only the key's own decryption opens it. A retired key still decrypts until
-- `decrypts_until`, and is never published.

CREATE TABLE oidc_encryption_keys (
    kid                   text PRIMARY KEY,
    public_jwk            jsonb NOT NULL,
    private_key_encrypted text NOT NULL,
    status                text NOT NULL CONSTRAINT ck_oidc_encryption_keys_status
        CHECK (status IN ('next', 'active', 'retired')),
    created_at            timestamptz NOT NULL,
    activated_at          timestamptz,
    retired_at            timestamptz,
    decrypts_until        timestamptz,
    CONSTRAINT ck_oidc_encryption_keys_dates CHECK (
        (status = 'next' AND activated_at IS NULL AND retired_at IS NULL AND decrypts_until IS NULL)
        OR (status = 'active' AND activated_at IS NOT NULL AND retired_at IS NULL AND decrypts_until IS NULL)
        OR (status = 'retired' AND activated_at IS NOT NULL AND retired_at IS NOT NULL AND decrypts_until IS NOT NULL)
    )
);

-- At most one active key and one next key.
CREATE UNIQUE INDEX ux_oidc_encryption_keys_active ON oidc_encryption_keys ((true)) WHERE status = 'active';
CREATE UNIQUE INDEX ux_oidc_encryption_keys_next ON oidc_encryption_keys ((true)) WHERE status = 'next';
