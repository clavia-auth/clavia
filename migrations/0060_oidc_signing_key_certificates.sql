-- A self-signed X.509 certificate for each token signing key (#364), for every backend: relying
-- parties that verify with a certificate read it as the JWKS's `x5c`, and operators copy it from the
-- Management API. A certificate needs a signature from its own key, which signs only while it is the
-- active one, so it is built through the signer the first time it is asked for and kept here, by the
-- key's kid (its RFC 7638 thumbprint, the same for a key in this database or at a provider). It never
-- changes afterwards. No foreign key: a remote key has no row in oidc_signing_keys. Nothing private
-- is kept: the certificate holds the public key the JWKS publishes anyway.
CREATE TABLE oidc_signing_key_certificates (
    kid          varchar(64) PRIMARY KEY,
    -- The certificate, DER in base64.
    certificate  text NOT NULL,
    -- Its notAfter, so it is read without parsing the certificate.
    valid_until  timestamptz NOT NULL
);
