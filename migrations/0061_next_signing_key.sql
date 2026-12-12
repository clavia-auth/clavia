-- A next signing key (#369, docs/design/signing-key-rotation.md): made ahead of a rotation and
-- published in the JWKS with its certificate, so relying parties that pin keys can add it first, but
-- never used to sign a token. A rotation promotes it: next, then active, then retired.

ALTER TABLE oidc_signing_keys ADD COLUMN activated_at timestamptz;

-- Every key so far was created active.
UPDATE oidc_signing_keys SET activated_at = created_at;

ALTER TABLE oidc_signing_keys DROP CONSTRAINT ck_oidc_signing_keys_status;
ALTER TABLE oidc_signing_keys ADD CONSTRAINT ck_oidc_signing_keys_status
    CHECK (status IN ('next', 'active', 'retired'));

-- The dates each place has: a next key none but its creation; an active key its activation; a
-- retired key its activation, its retirement and the end of its publication.
ALTER TABLE oidc_signing_keys DROP CONSTRAINT ck_oidc_signing_keys_retirement;
ALTER TABLE oidc_signing_keys ADD CONSTRAINT ck_oidc_signing_keys_dates CHECK (
    (status = 'next' AND activated_at IS NULL AND retired_at IS NULL AND published_until IS NULL)
    OR (status = 'active' AND activated_at IS NOT NULL AND retired_at IS NULL AND published_until IS NULL)
    OR (status = 'retired' AND activated_at IS NOT NULL AND retired_at IS NOT NULL AND published_until IS NOT NULL)
);

-- At most one next key, as at most one active key: a rotation has one key to promote.
CREATE UNIQUE INDEX uq_oidc_signing_keys_one_next ON oidc_signing_keys ((true)) WHERE status = 'next';
