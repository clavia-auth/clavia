-- Revoked signing keys (#371, docs/design/signing-key-rotation.md §2, §5.2, §5.3): a key withdrawn at
-- once, for one that may be compromised. A revoked key leaves the JWKS the moment it is revoked
-- (published_until becomes revoked_at) and is never published again; its row is kept, as a retired
-- key's is, so the list can still say which key a stored token named.

ALTER TABLE oidc_signing_keys ADD COLUMN revoked_at timestamptz;

ALTER TABLE oidc_signing_keys DROP CONSTRAINT ck_oidc_signing_keys_status;
ALTER TABLE oidc_signing_keys ADD CONSTRAINT ck_oidc_signing_keys_status
    CHECK (status IN ('next', 'active', 'retired', 'revoked'));

-- A revoked key may have been next (it never signed), active or retired when it was revoked, so its
-- activation and retirement are what they were; it always has its revocation, and its publication
-- ended then.
ALTER TABLE oidc_signing_keys DROP CONSTRAINT ck_oidc_signing_keys_dates;
ALTER TABLE oidc_signing_keys ADD CONSTRAINT ck_oidc_signing_keys_dates CHECK (
    (status = 'next' AND activated_at IS NULL AND retired_at IS NULL AND published_until IS NULL
        AND revoked_at IS NULL)
    OR (status = 'active' AND activated_at IS NOT NULL AND retired_at IS NULL AND published_until IS NULL
        AND revoked_at IS NULL)
    OR (status = 'retired' AND activated_at IS NOT NULL AND retired_at IS NOT NULL AND published_until IS NOT NULL
        AND revoked_at IS NULL)
    OR (status = 'revoked' AND revoked_at IS NOT NULL AND published_until = revoked_at)
);

-- The key that signed a JWT access token, so revoking the key revokes what it signed. Null for an
-- opaque token, which nothing signs, and for JWTs recorded before this column: those are found by the
-- key's active window instead.
ALTER TABLE oauth2_access_tokens ADD COLUMN signing_kid varchar(64);
CREATE INDEX ix_oauth2_access_tokens_signing_kid ON oauth2_access_tokens (signing_kid)
    WHERE signing_kid IS NOT NULL;
